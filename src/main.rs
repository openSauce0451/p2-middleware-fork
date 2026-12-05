#![cfg_attr(windows, windows_subsystem = "windows")]
use eframe::egui::{self, Color32, RichText};
use p2_bridge_core::gateway::Authorization;
#[cfg(target_os = "linux")]
use p2_middleware::tunnel_setup;
use p2_middleware::{
    approval::{ApprovalEvent, PendingApproval},
    bridge::{launch_error_message, Bridge},
    config::Settings,
    network::{self, Adapter},
    RouteClient,
};
use qrcode::{render::unicode, QrCode};
use std::{
    sync::mpsc::{self, Receiver},
    sync::Arc,
    time::{Duration, Instant},
};

const GREEN: Color32 = Color32::from_rgb(34, 160, 80);
const RED: Color32 = Color32::from_rgb(210, 50, 50);
const AMBER: Color32 = Color32::from_rgb(220, 150, 20);
const GRAY: Color32 = Color32::from_rgb(150, 150, 150);

/// Render a QR code as half-block Unicode art, sized for the terminal.
fn qr_ascii(url: &str) -> Result<String, Box<dyn std::error::Error>> {
    let code = QrCode::new(url.as_bytes())?;
    Ok(code.render::<unicode::Dense1x2>().quiet_zone(true).build())
}

fn status(ui: &mut egui::Ui, color: Color32, name: &str, value: &str) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 6.0, color);
        ui.label(RichText::new(name).strong());
        ui.label(value);
    });
}

// ---------------------------------------------------------------------------
// Headless LAN detection.
//
// `network::adapters()` returns an empty list on this host, so the headless
// path resolves the LAN interface itself: whichever UP, non-loopback
// interface holds an IPv4 address in the *same subnet as the PS3*.
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
fn detect_lan_adapter(ps3_ip: &str) -> Option<(String, String, u8)> {
    use std::net::Ipv4Addr;

    let ps3: Ipv4Addr = ps3_ip.trim().parse().ok()?;

    let out = std::process::Command::new("ip")
        .args(["-br", "addr", "show"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);

    for line in text.lines() {
        let mut fields = line.split_whitespace();

        let name = match fields.next() {
            Some(n) => n,
            None => continue,
        };
        let state = match fields.next() {
            Some(s) => s,
            None => continue,
        };

        if state != "UP" || name == "lo" {
            continue;
        }

        for field in fields {
            let addr = match field.split('/').next() {
                Some(a) => a,
                None => continue,
            };
            let ip: Ipv4Addr = match addr.parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let prefix: u8 = field
                .split('/')
                .nth(1)
                .and_then(|p| p.parse().ok())
                .unwrap_or(24);

            // Same subnet as the PS3? This is the test for_console() is
            // supposed to perform, and it naturally excludes the VPN
            // interfaces (100.85.0.0/24 and 10.2.0.2/32).
            let bits = prefix.min(32) as u32;
            let mask: u32 = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            if (u32::from(ip) & mask) == (u32::from(ps3) & mask) {
                return Some((name.to_string(), ip.to_string(), prefix));
            }
        }
    }
    None
}

#[cfg(windows)]
fn detect_lan_adapter(_ps3_ip: &str) -> Option<(String, String, u8)> {
    None
}

/// Kernel interface index, needed by `RouteClient::apply`.
#[cfg(not(windows))]
fn iface_index(name: &str) -> Option<u32> {
    let out = std::process::Command::new("ip")
        .args(["-o", "link", "show", name])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // "2: enp39s0: <BROADCAST,MULTICAST,UP,LOWER_UP> ..."
    text.split(':').next()?.trim().parse::<u32>().ok()
}

#[cfg(windows)]
fn iface_index(_name: &str) -> Option<u32> {
    None
}

/// Last-resort router lookup: the default route on the LAN interface.
/// Note the PS3 is on-link, so `ip route get <ps3>` yields no `via` clause.
#[cfg(not(windows))]
fn default_router_for(iface: &str) -> Option<String> {
    let out = std::process::Command::new("ip")
        .args(["route", "show", "default", "dev", iface])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let pos = tokens.iter().position(|t| *t == "via")?;
    tokens.get(pos + 1).map(|s| s.to_string())
}

#[cfg(windows)]
fn default_router_for(_iface: &str) -> Option<String> {
    None
}

/// Tiered LAN-gateway resolution for Linux. A single `ip route show default
/// dev <iface>` is NOT sufficient while a VPN owns the default route
/// (wg-quick removes the LAN's default from the main table): the dropdown
/// came back empty and confirm_headless() died on "Router unknown".
/// Tiers, most trustworthy first:
///   1. the interface's own default route (`ip route show default dev X`);
///   2. any default route in the main table whose device is this iface
///      (covers metric-split setups where several defaults coexist);
///   3. NetworkManager's stored DHCP lease for this interface
///      ("option routers <ip>" in /var/lib/NetworkManager/internal/*.lease)
///      — the router the DHCP server actually handed out, which stays
///      valid regardless of the VPN hijacking the default route.
#[cfg(target_os = "linux")]
fn lan_gateway_for(iface: &str) -> Option<String> {
    // Tier 1: the existing check.
    if let Some(gw) = default_router_for(iface) {
        return Some(gw);
    }
    // Tier 2: all default routes, matched by device.
    let out = std::process::Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(via) = tokens.iter().position(|t| *t == "via") else {
            continue; // malformed/unusual line — try the next one
        };
        let Some(dev) = tokens.iter().position(|t| *t == "dev") else {
            continue;
        };
        if tokens.get(dev + 1).copied() == Some(iface) {
            if let Some(gw) = tokens.get(via + 1) {
                return Some((*gw).to_string());
            }
        }
    }
    // Tier 3: NetworkManager DHCP leases.
    if let Ok(entries) = std::fs::read_dir("/var/lib/NetworkManager/internal") {
        for entry in entries.flatten() {
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let is_this_iface = text
                .lines()
                .any(|l| l.trim_start_matches("interface ").trim() == iface);
            if !is_this_iface {
                continue;
            }
            for line in text.lines() {
                // lease lines look like:
                //   option routers 192.168.1.1;
                //   option domain-name-servers ...
                if let Some(rest) = line.strip_prefix("option routers ") {
                    if let Some(ip) = rest.trim_end_matches(';').trim().split_whitespace().next() {
                        return Some(ip.to_string());
                    }
                }
            }
        }
    }
    // Tier 4 (non-sudo fix): /proc/net/route — world-readable, so it works
    // even when the elevated helper never started. VPN route surgery can
    // hide the LAN's default from `ip route show`, but /proc reflects the
    // kernel's full table. Device-matched default route, same shape as the
    // tiers above.
    if let Ok(proc_route) = std::fs::read_to_string("/proc/net/route") {
        for line in proc_route.lines().skip(1) {
            let col: Vec<&str> = line.split_whitespace().collect();
            // Iface Destination Gateway ... Metric
            if col.len() >= 8 && col[0] == iface && col[1] == "00000000" {
                let Ok(raw) = u32::from_str_radix(col[2], 16) else { continue };
                let gw = std::net::Ipv4Addr::from(raw.swap_bytes());
                if !gw.is_unspecified() {
                    return Some(gw.to_string());
                }
            }
        }
    }
    None
}

/// Linux adapter discovery for the GUI dropdown: enumerate every UP,
/// non-loopback interface holding an IPv4 address, each paired with its
/// default-route gateway (the same field semantics as the Windows
/// PowerShell discovery: index = kernel ifindex, address/prefix = the
/// interface's IPv4, gateway = the interface's default route).
/// VPN tunnels (wg/tun/tap) intentionally appear like any other NIC —
/// the same "select the right network" responsibility as on Windows;
/// validity is judged later by for_console()/validate().
#[cfg(target_os = "linux")]
fn discover_adapters_linux() -> Result<Vec<Adapter>, String> {
    let out = std::process::Command::new("ip")
        .args(["-br", "addr", "show"])
        .output()
        .map_err(|e| format!("Could not run `ip` for network discovery: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);

    let mut adapters = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(state)) = (fields.next(), fields.next()) else {
            continue;
        };
        if state != "UP" || name == "lo" {
            continue;
        }
        // First IPv4 address on the interface (form "a.b.c.d/prefix").
        let Some(field) = fields.clone().find(|f| f.contains('.')) else {
            continue;
        };
        let Some(addr) = field.split('/').next() else {
            continue;
        };
        let prefix: u8 = field
            .split('/')
            .nth(1)
            .and_then(|p| p.parse().ok())
            .unwrap_or(24);

        let index = iface_index(name).unwrap_or(0);
        // Gateway: tiered lookup (direct default route > any main-table
        // default matched by device > NetworkManager DHCP lease). A VPN
        // owning the default route must not blank out the LAN's gateway —
        // that previously emptied the dropdown entirely on VPN hosts.
        #[cfg(target_os = "linux")]
        let gateway = lan_gateway_for(name).unwrap_or_default();
        #[cfg(not(target_os = "linux"))]
        let gateway = default_router_for(name).unwrap_or_default();

        adapters.push(Adapter {
            index,
            name: name.to_string(),
            address: addr.to_string(),
            prefix,
            gateway,
        });
    }
    // Interfaces with no gateway cannot serve as the PS3's home network;
    // dropping them mirrors the Windows filter (Where-Object IPv4DefaultGateway).
    // FALLBACK (non-sudo Linux fix): when EVERY candidate lacks a gateway
    // (typically a VPN owning the default route while the DHCP lease is
    // unreadable), an empty list left the GUI with no dropdown at all and a
    // dead Confirm button. Keep the unfiltered candidates instead — the
    // blank gateway surfaces through validate()'s router complaint, the
    // --router override, or the confirm() /proc fallback — but the user can
    // at least SEE and pick their network. Normal hosts (some gateway
    // present) are unaffected.
    let with_gateways: Vec<Adapter> = adapters
        .iter()
        .filter(|a| !a.gateway.is_empty())
        .cloned()
        .collect();
    if with_gateways.is_empty() {
        if adapters.is_empty() {
            return Err("No suitable network interface found.".into());
        }
        // All gateway-less: show them anyway rather than nothing.
        return Ok(adapters);
    }
    Ok(with_gateways)
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
fn discover_adapters_linux() -> Result<Vec<Adapter>, String> {
    unreachable!("only compiled on Linux")
}

/// Best-effort initial dropdown selection (user-friendliness): with only
/// one interface there is nothing to choose; with a typed PS3 IP the
/// interface sharing its subnet wins; otherwise the interface that owns
/// the system's default route (the "current Internet" adapter) is the most
/// likely home network. Any miss returns None — the user picks manually,
/// and an existing explicit selection is never overridden.
fn auto_select_adapter(adapters: &[Adapter], ps3_ip: &str) -> Option<u32> {
    if adapters.len() == 1 {
        return Some(adapters[0].index);
    }
    // Subnet match against the typed PS3 address (may still be blank — skip).
    if let Ok(ps3) = ps3_ip.trim().parse::<std::net::Ipv4Addr>() {
        let matches: Vec<&Adapter> = adapters
            .iter()
            .filter(|a| {
                let Ok(addr) = a.address.trim().parse::<std::net::Ipv4Addr>() else {
                    return false;
                };
                let bits = a.prefix.min(31) as u32;
                let mask: u32 = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                u32::from(addr) & mask == u32::from(ps3) & mask
            })
            .collect();
        match matches.as_slice() {
            [one] => return Some(one.index),
            _ => {}
        }
    }
    // Default-route owner: parse the main routing table's default routes
    // and match by interface name. Purely heuristic — Confirm still
    // validates everything.
    if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
        let mut best: Option<(u64, u32)> = None; // (lowest metric, index)
        for line in text.lines().skip(1) {
            let col: Vec<&str> = line.split_whitespace().collect();
            // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
            if col.len() >= 8 && col[1] == "00000000" {
                let Ok(metric) = col[7].parse::<u64>() else { continue };
                if let Some(a) = adapters.iter().find(|a| a.name == col[0]) {
                    if best.map(|(m, _)| metric < m).unwrap_or(true) {
                        best = Some((metric, a.index));
                    }
                }
            }
        }
        if let Some((_, index)) = best {
            return Some(index);
        }
    }
    // Windows-safe fallback (the /proc read fails there): first adapter
    // with a gateway — identical to no selection otherwise.
    adapters.iter().find(|a| !a.gateway.is_empty()).map(|a| a.index)
}

struct App {
    settings: Settings,
    adapters: Vec<Adapter>,
    selected: Option<u32>,
    discovery: Option<Receiver<Result<Vec<Adapter>, String>>>,
    approval: Option<PendingApproval>,
    cancelling: bool,
    authorization: Option<Authorization>,
    qr: Option<egui::TextureHandle>,
    bridge: Option<Bridge>,
    route: Option<RouteClient>,
    confirmed: bool,
    applying: bool,
    closing: bool,
    close_failed: bool,
    notice: String,
    steam_failed: bool,
    gateway_failed: bool,
    smoke_deadline: Option<Instant>,
    headless: bool,
    last_qr: Option<String>,
    router_override: Option<String>,
    /// (interface name, kernel index) resolved by headless detection.
    headless_iface: Option<(String, u32)>,
    // --- SPAKE2 pairing (GUI) ---
    pair_role_host: bool,
    pair_internet: bool,
    /// NEW three-way transport: 0 = LAN, 1 = Internet, 2 = Via Steam.
    /// pair_internet is kept in sync for the existing LAN/Internet paths.
    pair_transport: u8,
    pair_code: String,
    pair_relay: String,
    pair_rx: Option<std::sync::mpsc::Receiver<p2_middleware::pairing_app::PairMsg>>,
    pair_busy: bool,
    pair_log: Vec<String>,
    pair_summary: Option<p2_middleware::pairing_app::PairingSummary>,
    /// Embedded rendezvous relay: set-stop handle and bound port when the
    /// host runs the relay itself ("host machine = relay").
    relay_stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    relay_port: u16,
    /// Bind result from the embedded relay thread (drained in
    /// refresh_pair_context; None = not in flight).
    relay_bind_rx: Option<std::sync::mpsc::Receiver<Result<(), String>>>,
    /// Suggested joiner address (our public IP:relay port), shown in the log.
    relay_hint: Option<String>,
    /// Cached raw public IP (no port) — used to build the host's
    /// self-reported public wire endpoint for the encrypted payload.
    public_ip: Option<String>,
    /// Receiver for the best-effort public-IP lookup.
    relay_hint_rx: Option<std::sync::mpsc::Receiver<Option<String>>>,
    /// Live pairing code while the host waits (big display).
    pair_code_live: Option<String>,
    /// Traffic-light pairing status: None = idle, Some(true) = paired (green),
    /// Some(false) = failed (red); amber derives from pair_busy at draw time.
    pair_lights_up: Option<bool>,
    /// Cancellation flag shared with the background pairing thread.
    pair_cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// True once the public-IP lookup failed (no curl/offline) — stops retrying.
    relay_hint_failed: bool,
    /// Previous (Host, Internet, transport) toggle state — a change clears
    /// stale log lines ("Hosting on your LAN" etc.) so each mode's hints
    /// match its state. The transport discriminates LAN vs Steam even when
    /// pair_internet coincides.
    pair_last_toggles: Option<(bool, bool, u8)>,
    /// Joiner's consecutive failed pairing attempts. The third closes the
    /// tunnel (lenient mode: one/two failures keep the previous tunnel).
    pair_attempt: u8,
    /// Honest-outcome banner: persists after the tunnel was closed by the
    /// 3-strike rule, until the next pairing run replaces it.
    pair_outcome: Option<(bool, String)>, // (was_success, message)
    // --- Friends-list dropdown (Joiner + Via Steam) ---
    /// Fetched friend list (names + Portal 2 tag from persona pushes).
    friends: Vec<p2_bridge_core::steam_chat::FriendEntry>,
    /// Index into `friends` the user picked (None = manual entry).
    friend_sel: Option<usize>,
    /// True = show only friends currently playing Portal 2 in the dropdown.
    friends_p2_only: bool,
    /// In-flight fetch receiver; None = idle.
    friends_rx: Option<std::sync::mpsc::Receiver<
        Result<Vec<p2_bridge_core::steam_chat::FriendEntry>, String>,
    >>,
    /// True once a fetch failed this toggle-session (stops retry loops).
    friends_failed: bool,
    /// When the last fetch attempt started — debounces double-spawns and
    /// spaces retries (a fetch fired before the Steam CM bypass route
    /// exists is doomed; retrying once the bypass is up recovers it).
    friends_last_try: Option<std::time::Instant>,
}

impl App {
    fn new(
        cc: &eframe::CreationContext<'_>,
        smoke: bool,
        headless: bool,
        ps3: Option<String>,
        router_override: Option<String>,
    ) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::light());
        let mut style = (*cc.egui_ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(10.0, 10.0);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);
        // Item 4: the default "small" text (~9 pt) is hard to read. Raise it
        // globally to 13 pt — clearly below the 34 pt headline fields but
        // comfortable for the average user. Applies to every ui.small()
        // call, so hints/statuses grow consistently (item 5).
        style.text_styles.insert(
            egui::TextStyle::Small,
            egui::FontId::proportional(13.0),
        );
        cc.egui_ctx.set_style(style);

        // Splice 1: Module import already added above (use p2_middleware::tunnel_setup;)

        let mut app = Self {
            settings: Settings::load().unwrap_or_else(|e| {
                eprintln!(
                    "[settings] LOAD FAILED: {e:?} — falling back to defaults (tunnel disabled)"
                );
                Settings::default()
            }),
            adapters: vec![],
            selected: None,
            discovery: None,
            approval: None,
            cancelling: false,
            authorization: None,
            qr: None,
            bridge: None,
            route: None,
            confirmed: false,
            applying: false,
            closing: false,
            close_failed: false,
            notice: String::new(),
            steam_failed: false,
            gateway_failed: false,
            smoke_deadline: smoke.then(|| Instant::now() + Duration::from_secs(15)),
            headless,
            last_qr: None,
            router_override,
            headless_iface: None,
            pair_role_host: true,
            pair_internet: false,
            pair_transport: 0,
            pair_code: String::new(),
            pair_relay: String::new(),
            pair_rx: None,
            pair_busy: false,
            pair_log: Vec::new(),
            pair_summary: None,
            relay_stop: None,
            relay_port: p2_bridge_core::rendezvous::DEFAULT_RELAY_PORT,
            relay_bind_rx: None,
            relay_hint: None,
            public_ip: None,
            relay_hint_rx: None,
            pair_code_live: None,
            pair_lights_up: None,
            pair_cancel: None,
            relay_hint_failed: false,
            pair_last_toggles: None,
            pair_attempt: 0,
            pair_outcome: None,
            friends: Vec::new(),
            friend_sel: None,
            friends_p2_only: false,
            friends_rx: None,
            friends_failed: false,
            friends_last_try: None,
        };

        if let Some(ip) = ps3 {
            app.settings.ps3_ip = ip;
        }

        // Splice 2: Orphan recovery for crashed previous sessions (Linux-only)
        #[cfg(target_os = "linux")]
        {
            use std::path::Path;
            if Path::new(tunnel_setup::STATE).exists() {
                eprintln!("[startup] recovering stale tunnel alias from previous session");
                tunnel_setup::remove_steam_bypass();
                tunnel_setup::remove_journalled();
            }
            // A stranded Steam-bypass journal can exist WITHOUT the alias
            // journal (e.g. a root-run crash during the friends-fetch's
            // temporary bypass) — clean it unconditionally on startup.
            if Path::new(tunnel_setup::STEAM_STATE).exists() {
                eprintln!("[startup] recovering stale Steam CM bypass route");
                tunnel_setup::remove_steam_bypass();
            }
        }

        app.discover();

        // Explicit smoke mode never requests elevation or performs network cleanup.
        if !smoke {
            app.start_session();
        }
        app
    }

    fn note(&mut self, text: impl Into<String>) {
        self.notice = text.into();
    }

    /// Relaxed persistence: write the in-memory Settings to disk WITHOUT
    /// the full validate() gate of Settings::save(). Used for remembering
    /// the typed PS3 IP across restarts — the user's one typed value must
    /// not be lost just because pc_ip/router are still blank and confirm()
    /// hasn't completed. Never used for anything the strict path saves.
    fn persist_settings_relaxed(&mut self) {
        let Ok(path) = Settings::path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match toml::to_string_pretty(&self.settings) {
            Ok(text) => {
                let _ = std::fs::write(&path, text);
            }
            Err(e) => eprintln!("[settings] relaxed save failed: {e}"),
        }
    }

    // ---------------------------------------------------------------
    // Embedded rendezvous relay (host machine = relay)
    // ---------------------------------------------------------------

    /// Start the embedded relay on a background thread. The host's pairing
    /// flow then uses 127.0.0.1:<relay_port> as its rendezvous address.
    /// REV 2: the bind RESULT is reported back through a channel — previously
    /// a failed bind (e.g. a live tunnel wire holding UDP 27050) died
    /// silently in the detached thread, and the user saw only the
    /// downstream "no ACK from server" a few seconds later. Now the host
    /// gets the actionable cause immediately.
    fn start_embedded_relay(&mut self) {
        if self.relay_stop.is_some() {
            return; // already running
        }
        let port = self.relay_port;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_thread = stop.clone();
        let (bind_tx, bind_rx) = mpsc::channel::<Result<(), String>>();
        std::thread::spawn(move || {
            // Bind failures carry an actionable message: a live wire holding
            // the port means "Disconnect the tunnel first", not a mystery.
            if let Err(e) = p2_bridge_core::rendezvous::serve_relay_until(port, &stop_thread) {
                let hint = if e.kind() == std::io::ErrorKind::AddrInUse {
                    format!(
                        "Port {port} is already in use — an active tunnel wire \
                         holds it. Disconnect the tunnel, then pair again."
                    )
                } else {
                    format!("Relay could not bind port {port}: {e}")
                };
                let _ = bind_tx.send(Err(hint));
            } else {
                let _ = bind_tx.send(Ok(()));
            }
        });
        self.relay_stop = Some(stop);
        self.relay_bind_rx = Some(bind_rx);
        // Public-IP hint is kicked off separately (see refresh_pair_context)
        // so it also works BEFORE the Pair button is pressed.
        self.pair_log
            .push(format!("Relay listening locally on port {port} (host mode)."));
    }

    /// Spawn the best-effort public-IP lookup (idempotent per run). The
    /// result is CACHED: while `relay_hint` holds an address, no new lookup
    /// is started — flipping toggles never re-triggers curl.
    fn spawn_public_ip_lookup(&mut self) {
        if self.relay_hint_rx.is_some()
            || self.relay_hint_failed
            || self.relay_hint.is_some()
        {
            return;
        }
        let (hint_tx, hint_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let out = std::process::Command::new("curl")
                .args(["-4", "-s", "--max-time", "5", "https://api.ipify.org"])
                .output()
                .ok();
            let ip = out
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            hint_tx.send(ip).ok();
        });
        self.relay_hint_rx = Some(hint_rx);
    }

    /// Friends-list fetch trigger (idempotent per toggle-session): a fresh
    /// CM logon takes seconds, so at most one fetch is ever in flight and
    /// a cached list or recorded failure stops further attempts. Clears
    /// when the (role, transport) toggles move away from Joiner+Steam.
    fn maybe_spawn_friends_fetch(&mut self) {
        if self.friends_rx.is_some() || !self.friends.is_empty() {
            return; // already fetching / already have a list
        }
        // Debounce + retry pacing. A fetch that starts BEFORE the Steam CM
        // bypass route exists (VPN still owning the default route) is
        // doomed to starve — the field-test log showed exactly that, and
        // the old permanent `friends_failed` sticker then killed the
        // dropdown for the whole toggle-session even after the bypass
        // came up. Now: space attempts 15 s apart instead. It also fixes
        // the observed double-spawn (two fetch threads 3 ms apart).
        if let Some(last) = self.friends_last_try {
            if last.elapsed() < std::time::Duration::from_secs(15) {
                return;
            }
        }
        // Needs the same sign-in credential as Steam pairing itself.
        let Some(auth) = &self.authorization else {
            return; // dropdown simply stays empty until signed in
        };
        self.friends_last_try = Some(std::time::Instant::now());
        self.friends_failed = false; // a fresh attempt clears the sticker
        self.friends_rx = Some(p2_middleware::pairing_app::start_fetch_friends(auth));
    }

    /// Per-frame context refresh (item 1+2): keep the displayed joiner
    /// address in sync with the Host/Internet toggles. Runs in the UI
    /// thread before draw; safe because it only spawns a lookup when the
    /// toggle combination demands one and none is in flight.
    fn refresh_pair_context(&mut self) {
        // The PUBLIC port the joiner must dial: the VPN/router mapping's
        // public side ([tunnel].advertised_port) when configured — it maps
        // to local 27050 — otherwise 27050 itself (clean port-forward).
        // The relay binds LOCAL 27050 either way; only the dial-side port
        // differs. Read fresh each use so a post-pairing settings reload
        // is reflected.
        // The PUBLIC dial-side port is computed where it is used (the hint
        // display and start_pairing both derive it from [tunnel].advertised_port).

        if (self.pair_role_host && self.pair_internet)
            || self.pair_transport == 2
        {
            // Host/Internet: the joiner needs our public ip:PUBLIC port.
            // Steam mode: BOTH sides need their public endpoint stated
            // (chat carries no observed address), so fetch it regardless
            // of role.
            // The PUBLIC port is the VPN's advertised_port (the mapping's
            // public side -> local 27050) when a tunnel config exists;
            // 27050 itself only for clean, port-forwarded Internet hosts.
            self.spawn_public_ip_lookup();
        }
        // Friends-list dropdown: only the JOINER in Steam mode needs it,
        // and only once per toggle-session (cached list, one fetch).
        if !self.pair_role_host && self.pair_transport == 2 && !self.pair_busy {
            self.maybe_spawn_friends_fetch();
        }
        // The PUBLIC dial-side port (see start_pairing for rationale).
        let advertised_public_port = self
            .settings
            .tunnel
            .as_ref()
            .and_then(|t| t.advertised_port)
            .unwrap_or(p2_bridge_core::rendezvous::DEFAULT_RELAY_PORT);
        // A toggle change switches MODE: every message, log line, code and
        // leftover state from the previous mode is stale and must not leak
        // into the new one ("Hosting on your LAN", relay notes, banners …).
        let toggles_now = (self.pair_role_host, self.pair_internet, self.pair_transport);
        if self.pair_last_toggles.is_some_and(|prev| prev != toggles_now) && !self.pair_busy {
            self.pair_log.clear();
            self.pair_code_live = None;
            self.pair_summary = None;
            self.pair_lights_up = None;
            self.pair_attempt = 0; // mode switch = fresh slate, no carried strikes
            self.pair_outcome = None; // outcome banner never crosses toggle states
            self.notice.clear(); // the notice bar is mode-chatter too
            self.relay_hint_failed = false; // a failed lookup deserves a retry in a new mode
            // CACHE FIX (2026-12-04, user-requested): the friends list is
            // NOT mode-state — it is a per-sign-in fact (who your Steam
            // friends are does not change when you flip Host/Joiner or
            // LAN/Internet/Steam). Previously every toggle change wiped it
            // and re-ran the whole fetch cascade — wasteful and slow. Now
            // the list survives toggle changes; it is cleared ONLY on sign-
            // out (forget()) or app restart. friend_sel/friends_p2_only
            // likewise persist as the user's viewing preferences.
            //
            // IN-FLIGHT RECEIVER FIX (same day, field-found): friends_rx is
            // deliberately NOT cleared here anymore. Clearing it killed the
            // fetch spawned THIS VERY FRAME by the block above (spawn runs
            // before the toggle-change branch), so switching to Joiner+
            // Steam produced 15 s of spinner-less dead air (debounce),
            // then a pointless second full cascade — and the first worker's
            // result was lost entirely when its receiver dropped. The
            // fetch's outcome is wanted in every mode; only forget() drops it.
            self.friends_failed = false; // a cached list exists: no failure state either
            // Role change swaps the input fields' meaning (code vs. host
            // address): a remembered joiner entry is meaningless for a host
            // and vice versa.
            // TRANSPORT CHANGE (leak fix, 2026-12-04): the relay field's
            // MEANING changes with the transport — SteamID (Steam) vs
            // ip:port (Internet) vs host LAN IP (LAN). A value carried
            // across modes is wrong there (field-reported: the picked
            // SteamID showed up in the "Host:" field after toggling to
            // LAN/Internet). Role switches keep the full wipe; transport
            // switches clear the destination field so nothing crosses.
            if let Some((prev_host, _, prev_transport)) = self.pair_last_toggles {
                if prev_host != self.pair_role_host {
                    self.pair_code.clear();
                    self.pair_relay.clear();
                } else if prev_transport != self.pair_transport {
                    self.pair_relay.clear();
                }
            }
        }
        self.pair_last_toggles = Some(toggles_now);
        // Drain the embedded relay's bind result: on AddrInUse the user
        // must know WHY pairing will die in ~5 s (wire holds the port).
        if self.relay_bind_rx.is_some() {
            let rx = self.relay_bind_rx.take().unwrap();
            match rx.try_recv() {
                Ok(Ok(())) => {
                    self.relay_bind_rx = None; // bind succeeded — done
                }
                Ok(Err(hint)) => {
                    self.relay_bind_rx = None;
                    self.pair_log.push(hint.clone());
                    self.pair_outcome = Some((false, hint));
                    self.note("Relay failed to start — see the pairing log.");
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.relay_bind_rx = Some(rx); // still starting up
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.relay_bind_rx = None; // thread died without reporting
                }
            }
        }
        if self.relay_hint_rx.is_some() {
            // take() avoids borrowing self.relay_hint_rx across the match.
            let rx = self.relay_hint_rx.take().unwrap();
            match rx.try_recv() {
                Ok(Some(ip)) => {
                    self.relay_hint = Some(format!(
                        "{ip}:{advertised_public_port}"
                    ));
                    // Also cache the raw public IP: the host self-reports
                    // its FULL public wire endpoint inside the encrypted
                    // payload (loopback-poisoning fix), and that report
                    // must use the same public port as the display.
                    self.public_ip = Some(ip);
                }
                Ok(None) => {
                    // Lookup thread finished without a usable IP (no curl?).
                    self.relay_hint_failed = true;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    // Still in flight: put the receiver back and wait.
                    self.relay_hint_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.relay_hint_failed = true;
                }
            }
        }
        // Leaving Host/Internet (or reaching it later): nothing to retract
        // here — draw() renders the address only in that toggle state.

        // Friends-list fetch drain: same receive discipline as the public-
        // IP lookup — take() the receiver, match once, put back on Empty.
        if self.friends_rx.is_some() {
            let rx = self.friends_rx.take().unwrap();
            match rx.try_recv() {
                Ok(Ok(list)) => {
                    self.friends = list;
                    if self.friends.is_empty() {
                        self.friends_failed = true; // don't refetch an empty list forever
                    }
                    // ONE-SHOT WINDOW GROW — RETIRED (two-column layout,
                    // 2026-12-04): the pairing column is now a fixed-width
                    // panel beside the network column, so the friends
                    // dropdown can never overflow the window and no resize
                    // is ever needed. window_grown is kept (unused) so the
                    // struct field stays meaningful if layout changes again.                    // Success: drop any earlier fetch-error lines — the
                    // dropdown works now, stale complaints would only confuse.
                    self.pair_log.retain(|l| !l.contains("friends list"));
                }
                Ok(Err(hint)) => {
                    self.friends_failed = true;
                    // REPLACE, never accumulate: retries are expected
                    // (pre-bypass attempts are doomed by design), so
                    // exactly ONE current error line must show.
                    self.pair_log.retain(|l| !l.contains("friends list"));
                    self.pair_log.push(hint);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.friends_rx = Some(rx); // still fetching
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.friends_failed = true; // worker died without reporting
                }
            }
        }
    }

    fn stop_embedded_relay(&mut self) {
        if let Some(stop) = self.relay_stop.take() {
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            self.pair_log.push("Relay stopped.".into());
        }
        self.relay_bind_rx = None; // no longer interested in the bind result
        self.relay_hint_rx = None;
        // relay_hint is deliberately KEPT: it is a cached fact about this
        // machine's public IP, not relay-lifecycle state. Clearing it would
        // force a fresh curl lookup on every toggle flip.
    }

    // ---------------------------------------------------------------
    // SPAKE2 pairing (GUI)
    // ---------------------------------------------------------------

    /// Start the pairing background thread (non-blocking for the UI).
    fn start_pairing(&mut self) {
        if self.pair_busy {
            return;
        }
        self.pair_log.clear();
        self.pair_summary = None;
        let (tx, rx) = mpsc::channel();
        let reach = match self.pair_transport {
            2 => {
                // Steam mode: chat carries no observed peer address, so BOTH
                // sides must state their own public endpoint — kick the
                // lookup regardless of role.
                self.spawn_public_ip_lookup();
                p2_middleware::pairing_app::Reach::Steam
            }
            1 => p2_middleware::pairing_app::Reach::Internet,
            _ => p2_middleware::pairing_app::Reach::Lan,
        };
        let role = if self.pair_role_host {
            p2_middleware::pairing_app::Role::Host
        } else {
            p2_middleware::pairing_app::Role::Joiner
        };
        // Host + Internet: the host machine IS the relay ("host machine =
        // relay"): the embedded relay binds 0.0.0.0:<relay_port> and the
        // host's own rendezvous traffic loops through 127.0.0.1. The joiner
        // dials the host's PUBLIC ip:port (router port-forward needed).
        if role == p2_middleware::pairing_app::Role::Host
            && reach == p2_middleware::pairing_app::Reach::Internet
        {
            self.start_embedded_relay();
        }
        let code_input = if self.pair_role_host {
            None
        } else {
            Some(self.pair_code.trim().to_string())
        };
        // On the LAN-join path this field carries the host PC's LAN IP
        // instead of a relay address — one field, context-dependent label.
        let mut relay = self.pair_relay.trim().to_string();
        if role == p2_middleware::pairing_app::Role::Host
            && reach == p2_middleware::pairing_app::Reach::Internet
            && self.relay_stop.is_some()
        {
            // Host machine = relay: the embedded relay is local, so the
            // host's own rendezvous traffic loops through loopback.
            relay = format!("127.0.0.1:{}", self.relay_port);
        }
        // REV 3 loopback fix: the host self-reports its TRUE public wire
        // endpoint inside the encrypted payload. Without this, the relay's
        // MATCH tells the joiner "host is at 127.0.0.1" (the host REGISTERed
        // over loopback) and the joiner's wire_peer would point at itself.
        // The hint must have been fetched (relay_hint) — if curl failed we
        // still pair, but log loudly that the joiner's tunnel may misdirect.
        // The PUBLIC port the joiner must dial: the VPN/router mapping's
        // public side ([tunnel].advertised_port) when configured — it maps
        // to local 27050 — otherwise 27050 itself (clean port-forward).
        // The relay binds LOCAL 27050 either way; only the dial-side port
        // differs. Read fresh each use so a post-pairing settings reload
        // is reflected.
        let advertised_public_port = self
            .settings
            .tunnel
            .as_ref()
            .and_then(|t| t.advertised_port)
            .unwrap_or(p2_bridge_core::rendezvous::DEFAULT_RELAY_PORT);

        let public_hint = if (role == p2_middleware::pairing_app::Role::Host
            && reach == p2_middleware::pairing_app::Reach::Internet)
            || reach == p2_middleware::pairing_app::Reach::Steam
        {
            match &self.public_ip {
                Some(ip) => Some(format!("{ip}:{advertised_public_port}")),
                None => {
                    self.pair_log.push(
                        "WARNING: public IP unknown — the joiner's tunnel may \
                         point at a wrong address. Ensure the public-IP lookup \
                         succeeded before pairing."
                            .into(),
                    );
                    None
                }
            }
        } else {
            None
        };
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.pair_cancel = Some(cancel.clone());
        // Steam mode: own sign-in credential for the standalone chat session.
        // Authorization intentionally lacks Clone (zeroizes on drop), so the
        // snapshot travels by hardened duplication — its supported path;
        // duplicate_hardened() wraps the round-trip buffer in Zeroizing so
        // BOTH tokens are wiped after deserialization.
        let steam_auth = if reach == p2_middleware::pairing_app::Reach::Steam {
            match &self.authorization {
                Some(a) => Some(a.duplicate_hardened()),
                None => {
                    self.pair_log
                        .push("Cannot pair via Steam: not signed in.".into());
                    return;
                }
            }
        } else {
            None
        };
        p2_middleware::pairing_app::start_pairing(
            role,
            reach,
            code_input,
            relay,
            public_hint,
            steam_auth,
            self.settings.clone(),
            cancel,
            tx,
        );
        self.pair_rx = Some(rx);
        self.pair_busy = true;
        self.pair_code_live = None;
        self.pair_lights_up = None;
        self.note("Pairing started…");
    }

    fn cancel_pairing(&mut self) {
        // Real cancellation: set the flag the background thread polls in its
        // accept/recv loops, then detach. The thread returns Cancelled and
        // its channel is dropped unheard.
        if let Some(flag) = &self.pair_cancel {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.pair_cancel = None;
        // Host+Internet pairing cancelled: also tear down the embedded relay.
        self.stop_embedded_relay();
        self.pair_rx = None;
        self.pair_busy = false;
        // Reset the big display fields so a cancelled run leaves no stale
        // code/address on screen (item 2).
        self.pair_code_live = None;
        self.pair_lights_up = None;
        self.pair_outcome =
            Some((false, "Cancelled.".into()));
        self.note("Pairing cancelled.");
    }

    /// Drain PairMsgs from the background thread into the UI log.
    fn poll_pairing(&mut self) {
        // Per-frame toggle-driven context refresh (public IP etc.).
        self.refresh_pair_context();

        // Legacy hint-drain path is superseded by refresh_pair_context; the
        // log note about the joiner address moves to draw() text.

        let Some(rx) = &self.pair_rx else { return };
        let mut done: Option<p2_middleware::pairing_app::PairMsg> = None;
        for msg in rx.try_iter() {
            match msg {
                p2_middleware::pairing_app::PairMsg::Progress(line) => {
                    self.pair_log.push(line);
                    if self.pair_log.len() > 12 {
                        self.pair_log.remove(0);
                    }
                }
                p2_middleware::pairing_app::PairMsg::Code(c) => {
                    self.pair_code_live = Some(c);
                }
                other @ p2_middleware::pairing_app::PairMsg::Done(_) => done = Some(other),
            }
        }
        if let Some(p2_middleware::pairing_app::PairMsg::Done(result)) = done {
            self.pair_rx = None;
            self.pair_busy = false;
            // The embedded relay's job ends with the pairing either way; the
            // tunnel itself does not use it.
            self.stop_embedded_relay();
            match result {
                Ok(summary) => {
                    self.pair_attempt = 0; // fresh success forgives past strikes
                    self.pair_lights_up = Some(true);
                    self.pair_outcome =
                        Some((true, "Paired — tunnel active, fresh key.".into()));
                    // The notice bar must not keep saying "Pairing started…"
                    // after the outcome is final: refresh it to match.
                    self.note("Paired. The tunnel is active.");
                    // The outcome banner carries the success message; the log
                    // only held interim status ("waiting for the joiner…"),
                    // which is stale and confusing once pairing has SUCCEEDED.
                    self.pair_log.clear();
                    self.pair_summary = Some(summary);
                    // Reload settings so the new [tunnel] section shows up /
                    // takes effect on the next Bridge::start.
                    match Settings::load() {
                        Ok(s) => self.settings = s,
                        Err(e) => self.note(format!("Reload settings failed: {e}")),
                    }
                }
                Err(e) => {
                    self.pair_lights_up = Some(false);
                    // The banner (pair_outcome) and the notice bar carry the
                    // result; the log must not repeat the error text.
                    self.note(e);
                    // 3-strike rule (JOINER only): the third consecutive
                    // failure closes the tunnel. Hosts wait rather than
                    // retry, so strikes don't apply to them.
                    if !self.pair_role_host {
                        self.pair_attempt += 1;
                        if self.pair_attempt >= 3 {
                            let _ = p2_middleware::pairing_app::invalidate_tunnel_settings();
                            self.pair_attempt = 0;
                            self.pair_outcome = Some((
                                false,
                                "Third attempt failed — tunnel CLOSED. \
                                 Pair successfully with the host to re-establish it."
                                    .into(),
                            ));
                            // The banner carries the consequence; the log only
                            // the raw fact. One line each, no repetition.
                            self.pair_log.push(
                                "Tunnel closed after 3 failed attempts.".into(),
                            );
                            match Settings::load() {
                                Ok(s) => self.settings = s,
                                Err(e2) => {
                                    self.note(format!("Reload settings failed: {e2}"))
                                }
                            }
                        } else {
                            self.pair_outcome = Some((
                                false,
                                format!("Attempt {}/3 failed.", self.pair_attempt),
                            ));
                            // The banner shows the count; the log line is the
                            // practical guidance only, no repetition.
                            self.pair_log.push(
                                "The previous tunnel keeps working. \
                                 Retry with the correct code from the host."
                                    .into(),
                            );
                        }
                    }
                    // Lenient mode: in-memory settings stay untouched on
                    // failures below the strike limit.
                }
            }
        }
    }

    /// Print the Steam Guard QR to stdout. Deduplicated: Challenge fires again on
    /// every refresh, and reprinting each time would flood the terminal.
    fn print_qr(&mut self, url: &str) {
        if self.last_qr.as_deref() == Some(url) {
            return;
        }
        self.last_qr = Some(url.to_owned());

        let bar = "=".repeat(72);
        match qr_ascii(url) {
            Ok(art) => {
                println!("\n{bar}");
                println!("  Steam Guard — scan with the Steam mobile app");
                println!("{bar}");
                println!("{art}");
                println!("{bar}");
                println!("  Steam app -> Steam Guard -> Scan QR code\n");
            }
            Err(err) => eprintln!("[headless] QR render failed: {err}"),
        }
    }

    fn start_session(&mut self) {
        match RouteClient::session() {
            Ok(route) => {
                self.route = Some(route);
                self.note("Cleaning up the app's previous network settings.");
            }
            Err(e) => self.note(launch_error_message(&e)),
        }
    }

    fn discover(&mut self) {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            // Linux: the PowerShell adapter discovery is Windows-only and
            // returns an error here, which left the adapter dropdown absent
            // (the GUI hid it whenever the list was empty). Detect via the
            // same `ip` plumbing the headless path uses, producing the same
            // Adapter shape so the dropdown and for_console() work as on
            // Windows: every UP, non-loopback interface with an IPv4
            // address and a default route (its "gateway").
            #[cfg(target_os = "linux")]
            {
                let _ = tx.send(discover_adapters_linux());
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = tx
                    .send(network::adapters().map_err(|_| "Could not detect the home network.".into()));
            }
        });
        self.discovery = Some(rx);
    }

    fn stop_bridge(&mut self) {
        self.confirmed = false;
        self.applying = false;
        if let Some(mut bridge) = self.bridge.take() {
            bridge.stop();
        }
    }

    fn reset(&mut self) {
        self.stop_bridge();
        if let Some(route) = &mut self.route {
            route.reset();
        }
        // Splice 4a: Teardown tunnel alias on reset
        #[cfg(target_os = "linux")]
        tunnel_setup::remove_steam_bypass();
        #[cfg(target_os = "linux")]
        tunnel_setup::remove_journalled();
    }

    fn forget(&mut self) {
        self.reset();
        self.authorization = None;
        self.qr = None;
        if let Some(pending) = &self.approval {
            pending.cancel();
            self.cancelling = true;
        }
    }

    fn approve(&mut self) {
        self.cancelling = false;
        self.steam_failed = false;
        self.approval = Some(PendingApproval::start());
        self.note("Scan the Steam Guard code to connect your account.");
    }

    /// Resolve the LAN interface without going through `network::for_console`.
    /// Sets `pc_ip`, `router_ip`, `prefix_len` and records the kernel index.
    fn confirm_headless(&mut self) -> bool {
        let ps3 = self.settings.ps3_ip.clone();

        let Some((iface, pc_ip, prefix)) = detect_lan_adapter(&ps3) else {
            eprintln!(
                "[headless] no interface shares a subnet with PS3 {ps3}. \
Check the PS3 address, or pass --iface explicitly."
            );
            self.note("No LAN interface matches the PS3 address.");
            return false;
        };

        let router = self
            .router_override
            .clone()
            .or_else(|| {
                #[cfg(target_os = "linux")]
                {
                    lan_gateway_for(&iface)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    default_router_for(&iface)
                }
            });

        let Some(router) = router else {
            eprintln!(
                "[headless] could not determine a router for {iface}; pass --router <LAN_ROUTER_IP>"
            );
            self.note("Router unknown. Pass --router.");
            return false;
        };

        self.settings.pc_ip = pc_ip.clone();
        self.settings.router_ip = router.clone();
        self.settings.prefix_len = prefix;

        if let Err(e) = self.settings.validate() {
            eprintln!("[headless] settings rejected: {e}");
            self.note(e);
            return false;
        }
        // SPAKE2 ORDER OF OPERATIONS (reconciliation of the manual-setup-era
        // gate): the [tunnel] section is written BY PAIRING — its absence
        // at bridge start is the NORMAL pre-pairing state, not an error.
        // The bridge comes up fully (relay + gateway + Steam sign-in +
        // pairing + friends dropdown); the gameplay tunnel activates on the
        // next Bridge::start after a successful pair writes the section.
        // The old code hard-failed here ("Add a [tunnel] section") and left
        // the whole app unusable until the user hand-edited settings.toml.
        if self.settings.tunnel.is_none() {
            println!(
                "[headless] no [tunnel] section yet — relay-only mode. \
                 Steam sign-in and pairing are available; the gameplay \
                 tunnel activates after pairing succeeds."
            );
        }
        if let Err(e) = Settings::load() {
            eprintln!("[headless] refusing to save over unreadable settings: {e}");
            self.note("Existing settings are invalid; fix the file before continuing.");
            return false;
        }
        if let Err(e) = self.settings.save_ignoring_invalid_tunnel() {
            self.note(format!("Could not save the PS3 address: {e}"));
            return false;
        }

        match iface_index(&iface) {
            Some(idx) => {
                println!(
                    "[headless] interface {iface} (index {idx}), {pc_ip}/{prefix}, router {router}"
                );
                self.headless_iface = Some((iface.clone(), idx));
            }
            None => {
                eprintln!("[headless] could not read the kernel index for {iface}");
                self.note("Could not resolve the interface index.");
                return false;
            }
        }

        let ok = self.setup_tunnel_networking(&iface, &router);
        if !ok {
            // NON-SUDO FIX: headless runs often launch without privileges.
            // The manual sudo command is already printed above by
            // setup_tunnel_networking. Degrade loudly instead of dying:
            // Steam sign-in and pairing proceed, the PS3 tunnel stays
            // unprovisioned until the sudo step is run or the app is
            // restarted elevated. A privileged run never reaches this arm.
            eprintln!(
                "[headless] DEGRADED: proceeding without the PS3 gateway tunnel — \
                 run the sudo command above (or restart with sudo) to enable it."
            );
        }

        self.confirmed = true;
        self.gateway_failed = false;
        true
    }

    /// Linux-only network surgery shared by BOTH confirm paths (headless and
    /// GUI): Steam CM bypass route, tunnel alias, TPROXY divert, divert gate.
    /// Previously this lived only inside confirm_headless(), so the GUI
    /// confirm resolved the settings but never provisioned the alias/divert
    /// — the gateway stayed grey because the helper had nothing to serve.
    #[cfg(target_os = "linux")]
    fn setup_tunnel_networking(&mut self, iface: &str, router: &str) -> bool {
        // Steam CM bypass: Valve traffic exits via the ISP, not the VPN.
        match tunnel_setup::ensure_steam_bypass(router, iface) {            Ok(true) => println!(
                "[tunnel-setup] Steam CM bypass active: {} via {} dev {}",
                tunnel_setup::STEAM_CM_PREFIX,
                router,
                iface
            ),
            Ok(false) => {} // already present (idempotent)
            Err(e) => {
                // Same policy as the alias: non-fatal, name the manual fix.
                let manual = format!(
                    "sudo ip route add {} via {} dev {}",
                    tunnel_setup::STEAM_CM_PREFIX,
                    router,
                    iface
                );
                eprintln!("[headless] Steam bypass route failed: {e}. Manual: {manual}");
                self.note(format!("Steam bypass unavailable. Manual: {manual}"));
            }
        }

        // Create tunnel alias if [tunnel] config exists
        if let Some(ref t) = self.settings.tunnel {
            let remote = match t.remote_ps3.parse::<std::net::Ipv4Addr>() {
                Ok(ip) => ip,
                Err(_) => {
                    eprintln!(
                        "[headless] invalid remote_ps3 in settings: '{}' — \
check [tunnel] in settings.toml",
t.remote_ps3
                    );
                    self.note(format!(
                        "Tunnel config invalid: remote_ps3 '{}' is not an IPv4 address.",
                        t.remote_ps3
                    ));
                    return false;
                }
            };

            let alias_err = match tunnel_setup::ensure_alias(remote, iface) {
                Ok(()) => {
                    println!(
                        "[headless] tunnel alias created: {}/32 on {}",
                        t.remote_ps3, iface
                    );
                    None
                }
                Err(e) => Some(e),
            };

            // REV 3: the TPROXY divert makes unbound alias ports reach the
            // catch-all instead of dying as ICMP port-unreachable. Now
            // attempted unconditionally: ensure_tproxy_divert itself
            // refuses when the alias isn't assigned, which converts an
            // alias failure from "silent degrade" into a loud abort.
            let catch_all = t.catch_all_port.unwrap_or(27051);
            match tunnel_setup::ensure_tproxy_divert(remote, iface, catch_all) {
                Ok(()) => println!(
                    "[headless] tproxy divert active: udp to {remote} -> :{catch_all}"
                ),
                Err(e) => {
                    let manual = format!(
                        "sudo iptables -t mangle -A PREROUTING -p udp -d {alias} \
-j TPROXY --on-port {catch_all} --tproxy-mark 0x1",
alias = t.remote_ps3,
                    );
                    eprintln!(
                        "[headless] tproxy divert failed: {e} (alias step: {:?}). Manual: {manual}",
                              alias_err
                    );
                    self.note(format!("Tproxy divert unavailable ({e}). Manual: {manual}"));
                    return false;
                }
            }

            // POINT A GATE — single source: bridge-core's ps3_tunnel.
            if !p2_bridge_core::ps3_tunnel::await_divert(remote, catch_all, 3) {
                self.note("Divert gate failed: alias/divert not verifiably up. Aborting apply.");
                return false;
            }
        }
        true
    }

    /// Windows: the alias/TPROXY/Steam-bypass provisioning does not apply
    /// (no TPROXY on Windows; the tunnel uses the win_catch_all path).
    /// Return true so confirm_headless() proceeds exactly as before this
    /// method was extracted.
    #[cfg(not(target_os = "linux"))]
    fn setup_tunnel_networking(&mut self, _iface: &str, _router: &str) -> bool {
        true
    }

    fn confirm(&mut self) {
        // Headless: the adapter list is empty on this host, so resolve the
        // interface directly rather than relying on for_console().
        if self.headless && self.adapters.is_empty() {
            if self.confirm_headless() && self.authorization.is_none() && self.approval.is_none() {
                self.approve();
            }
            return;
        }

        // GUI on Linux: network::adapters() can come back EMPTY (the
        // PowerShell-based discovery this port relies on is Windows-only),
        // leaving the user stuck at "Enter a valid PS3 address" with no way
        // forward. Fall back to the headless detector — it only needs the
        // PS3 IP typed in the field and resolves iface/pc/router itself,
        // exactly like the working headless flow. Applies only when the
        // formal adapter list has nothing to offer.
        if self.adapters.is_empty() {
            if self.confirm_headless()
                && self.authorization.is_none()
                && self.approval.is_none()
            {
                self.approve();
            }
            return;
        }

        let chosen = network::for_console(&self.adapters, &self.settings.ps3_ip)
            .ok()
            .or_else(|| {
                self.adapters
                    .iter()
                    .find(|a| Some(a.index) == self.selected)
            });

        let Some(adapter) = chosen else {
            if self.headless {
                eprintln!(
                    "[headless] no adapter matches PS3 {}; pass --ps3 with the correct address",
                    self.settings.ps3_ip
                );
            }
            self.note("Enter a valid PS3 address and select its home network if needed.");
            return;
        };

        self.settings.pc_ip = adapter.address.clone();
        self.settings.router_ip = adapter.gateway.clone();
        self.settings.prefix_len = adapter.prefix;

        // The adapter's gateway is unreliable while a VPN is up; an explicit
        // --router wins over it.
        if let Some(forced) = self.router_override.clone() {
            self.settings.router_ip = forced;
        }

        if let Err(e) = self.settings.validate() {
            if self.headless {
                eprintln!("[headless] settings rejected: {e}");
            }
            self.note(e);
            return;
        }
        if let Err(e) = self.settings.save_ignoring_invalid_tunnel() {
            // Surface the OS reason (permission denied, path, ...) — a bare
            // "could not save" left the non-sudo/root-owned-file case
            // undiagnosable (issue 2).
            eprintln!("[confirm] settings save failed: {e}");
            self.note(format!("Could not save the PS3 address: {e}"));
            return;
        }

        // Linux: the dropdown's adapter name is the kernel interface; run the
        // same alias/divert/Steam-bypass provisioning the headless path
        // performs, or the helper starts with nothing to serve and the
        // gateway status never leaves grey.
        // NON-SUDO FIX: when the provisioning fails because this process has
        // no privileges (no elevated helper session), we no longer abort the
        // whole confirm — Steam sign-in and player pairing never needed
        // root. The manual sudo commands are surfaced (via note()) and the
        // user proceeds in DEGRADED mode: confirmed=true, but the PS3
        // gateway/tunnel stays down until they run the manual step or
        // restart the app with sudo. Privileged runs succeed here and are
        // entirely unaffected. Bridge::start is separately gated on the
        // route helper being clean, so nothing privileged runs by accident.
        #[cfg(target_os = "linux")]
        {
            let iface = adapter.name.clone();
            self.headless_iface = Some((iface.clone(), adapter.index));
            if !self.setup_tunnel_networking(&iface, &self.settings.router_ip.clone()) {
                // Non-root: degrade instead of dying. The notice from
                // setup_tunnel_networking already carries the manual command;
                // add the mode explanation and fall through to confirmed=true.
                self.note(
                    "Proceeding WITHOUT the PS3 gateway (needs sudo): sign-in \
                     and pairing work; run the sudo command above (or restart \
                     the app with sudo) before using the PS3 tunnel."
                );
            }
        }

        self.confirmed = true;
        self.gateway_failed = false;

        if self.authorization.is_none() && self.approval.is_none() {
            self.approve();
        }
    }

    fn begin_close(&mut self) {
        if self.closing {
            return;
        }
        self.closing = true;
        self.close_failed = false;
        self.stop_bridge();
        self.authorization = None;
        self.qr = None;
        if let Some(pending) = &self.approval {
            pending.cancel();
            self.cancelling = true;
        }
        if let Some(route) = &mut self.route {
            route.request_stop();
        }
        self.note("Cleaning up before closing...");
    }

    fn poll(&mut self, ctx: &egui::Context) {
        self.poll_pairing();

        if let Some(result) = self.discovery.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.discovery = None;
            match result {
                Ok(a) => {
                    self.adapters = a;
                    // USER-FRIENDLINESS: pre-select a sensible adapter so the
                    // dropdown opens with the right network highlighted.
                    // Only ever fills a MISSING selection — an explicit user
                    // pick is never overwritten.
                    if self.selected.is_none() {
                        self.selected = auto_select_adapter(&self.adapters, &self.settings.ps3_ip);
                    }
                }
                Err(e) => self.note(e),
            }
            // Headless mode has no Confirm button, so drive it as soon as the
            // adapter list lands. Fires exactly once, when discovery completes.
            if self.headless && !self.confirmed {
                self.confirm();
            }
        }

        let events: Vec<_> = self
            .approval
            .as_ref()
            .map(|p| p.events.try_iter().collect())
            .unwrap_or_default();
        for event in events {
            match event {
                ApprovalEvent::Challenge(url) if !self.cancelling && !self.closing => {
                    if self.headless {
                        self.print_qr(&url);
                    } else {
                        match qr_image(&url) {
                            Ok(image) => {
                                self.qr = Some(ctx.load_texture(
                                    "steam-guard",
                                    image,
                                    egui::TextureOptions::NEAREST,
                                ))
                            }
                            Err(_) => {
                                self.forget();
                                self.note("Could not display Steam Guard. Please retry.");
                            }
                        }
                    }
                }
                ApprovalEvent::Challenge(_) => {}
                ApprovalEvent::Complete(result) => {
                    self.approval = None;
                    self.qr = None;
                    if self.cancelling || self.closing {
                        self.cancelling = false;
                    } else {
                        match result {
                            Ok(auth) => {
                                self.authorization = Some(auth);
                                self.note("Steam approved.");
                                if self.headless {
                                    println!(
                                        "\n[headless] Steam approved — launch Portal 2 on the PS3.\n"
                                    );
                                }
                            }
                            Err(e) => {
                                self.confirmed = false;
                                self.steam_failed = true;
                                self.note(e);
                            }
                        }
                    }
                }
            }
        }

        let events: Vec<_> = self
            .route
            .as_ref()
            .map(|r| r.events.try_iter().collect())
            .unwrap_or_default();
        for message in events {
            eprintln!("[route] {message}"); // add this line, unconditional
            if self.headless {
                eprintln!("[headless] {message}");
            }
            self.note(message);
        }

        match self.route.as_mut().map(|r| r.finished()) {
            Some(Ok(Some(success))) => {
                self.route = None;
                self.stop_bridge();
                if !success {
                    self.close_failed = self.closing;
                    self.closing = false;
                }
                // Preserve the specific error rather than replacing it with a generic failure.
                if success {
                    self.note("App network settings cleaned up.");
                }
            }
            Some(Err(_)) => {
                self.route = None;
                self.stop_bridge();
                self.close_failed = self.closing;
                self.closing = false;
                self.note("Lost the network helper. Cleanup could not be confirmed. Retry to finish cleanup.");
            }
            _ => {}
        }

        let events: Vec<_> = self
            .bridge
            .as_ref()
            .map(|b| b.events.try_iter().collect())
            .unwrap_or_default();
        for message in events {
            if self.headless {
                eprintln!("[headless] {message}");
            }
            self.note(message);
        }

        if self
            .bridge
            .as_mut()
            .is_some_and(|b| !matches!(b.finished(), Ok(false)))
        {
            self.reset();
            self.gateway_failed = true;
            self.note("Bridge stopped. Network settings restored.");
        }

        if self.applying && self.route.as_ref().is_some_and(|r| r.clean()) {
            self.stop_bridge();
        }

        if self.confirmed
            && !self.closing
            && self.authorization.is_some()
            && self.bridge.is_none()
            && self.route.as_ref().is_some_and(|r| r.clean())
        {
            match Bridge::start(&self.settings, self.authorization.as_ref().unwrap()) {
                Ok(b) => {
                    if self.headless {
                        eprintln!("[headless] Bridge::start OK — waiting for ready()");
                    }
                    self.bridge = Some(b);
                    self.note("Connecting the gateway...");
                }
                Err(e) => {
                    eprintln!("[headless] Bridge::start FAILED: {e:?}");
                    self.confirmed = false;
                    self.gateway_failed = true;
                    self.note(launch_error_message(&e));
                }
            }
        }

        if self.confirmed && !self.applying && self.bridge.as_ref().is_some_and(|b| b.ready()) {
            let index = self
                .adapters
                .iter()
                .find(|a| a.address == self.settings.pc_ip)
                .map(|a| a.index)
                .or_else(|| self.headless_iface.as_ref().map(|(_, i)| *i))
                .unwrap_or(0);

            match self
                .route
                .as_mut()
                .ok_or(())
                .and_then(|r| r.apply(self.settings.clone(), index).map_err(|_| ()))
            {
                Ok(()) => self.applying = true,
                Err(_) => {
                    self.reset();
                    self.gateway_failed = true;
                    self.note("Could not apply network settings.");
                }
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
        ctx.request_repaint_after(Duration::from_millis(100));

        if ctx.input(|i| i.viewport().close_requested())
            || self.smoke_deadline.is_some_and(|d| Instant::now() >= d)
        {
            self.begin_close();
        }

        if self.closing {
            if self.route.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            } else {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        } else if self.close_failed {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }

        let active = self.route.as_ref().is_some_and(|r| r.active());
        let clean = self.route.as_ref().is_some_and(|r| r.clean());

        egui::SidePanel::left("network-panel")
            .resizable(false)
            .default_width(430.0)
            .show(ctx, |ui| {
            // One scroll area for the whole body: the Steam-Guard QR (200 px)
            // plus the pairing section can exceed a small window without
            // anything clipping or overlapping (observed on Windows).
            let _ = _frame;
            egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("P2 middleware");
            ui.add_space(4.0);

            let (color, value) = if self.closing {
                (AMBER, "Cleaning up")
            } else if active || clean {
                (GREEN, "Ready")
            } else if self.route.is_some() {
                (AMBER, "Starting")
            } else {
                (RED, "Stopped")
            };
            status(ui, color, "Network helper", value);

            let (color, value) = if self.authorization.is_some() {
                (GREEN, "Signed in")
            } else if self.approval.is_some() {
                (AMBER, "Waiting for approval")
            } else if self.steam_failed {
                (RED, "Sign-in failed")
            } else {
                (GRAY, "Signed out")
            };
            status(ui, color, "Steam", value);

            let (color, value) = if active {
                (GREEN, "Active")
            } else if self.confirmed {
                (AMBER, "Connecting")
            } else if self.gateway_failed {
                (RED, "Failed")
            } else {
                (GRAY, "Off")
            };
            status(ui, color, "Gateway", value);

            if !self.notice.is_empty() {
                ui.small(&self.notice);
            }

            if self.route.is_none() && !self.closing && ui.button("Retry").clicked() {
                self.close_failed = false;
                self.start_session();
            }

            ui.separator();
            ui.label("PS3 gateway");
            ui.label(
                RichText::new(if active {
                    self.settings.pc_ip.as_str()
                } else {
                    "--"
                })
                .size(28.0)
                .strong()
                .color(if active { GREEN } else { GRAY }),
            );
            ui.small("Set this as the PS3's gateway while the app is open. Restore it afterwards.");

            ui.separator();
            ui.label("PS3 IP address");
            ui.small("PS3: Network Settings > Settings and Connection Status List.");
            // REV (non-sudo Linux fix): the field/button used to wait for the
            // network helper to report clean — but when the helper cannot be
            // started without elevation consent, `clean` never became true and
            // Confirm was permanently dead. Typing an IP and saving settings
            // needs no privileges; every privileged step further down
            // (route.apply, Bridge::start) is STILL gated on clean(). So the
            // gate here is only confirmed/closing — identical semantics on
            // Windows, where the helper session is normally up instantly.
            ui.add_enabled_ui(!self.confirmed && !self.closing, |ui| {
                ui.horizontal(|ui| {
                    // Remember the typed PS3 IP across restarts (relaxed save,
                    // no validate()): persist on lost_focus so closing the app
                    // without a successful Confirm never loses the input.
                    let response = ui.add(
                        egui::TextEdit::singleline(&mut self.settings.ps3_ip).desired_width(180.0),
                    );
                    if response.lost_focus() {
                        self.persist_settings_relaxed();
                    }
                    if ui.button("Confirm").clicked() {
                        self.confirm();
                    }
                });
                // Network interface dropdown: ALWAYS visible when we have a
                // list — previously it appeared only when auto-detection
                // (for_console) FAILED, so on hosts where detection succeeds
                // it looked "absent" (issue 1b). Auto-detection still takes
                // precedence in confirm(); the dropdown is the explicit
                // override. Identical behavior on Windows.
                if !self.adapters.is_empty() {
                    egui::ComboBox::from_id_salt("adapter")
                        .selected_text(
                            self.selected
                                .and_then(|id| self.adapters.iter().find(|a| a.index == id))
                                .map(|a| a.name.as_str())
                                .unwrap_or("Select home network"),
                        )
                        .show_ui(ui, |ui| {
                            for a in &self.adapters {
                                ui.selectable_value(
                                    &mut self.selected,
                                    Some(a.index),
                                    format!("{} ({})", a.name, a.address),
                                );
                            }
                        });
                }
            });

            if self.confirmed && ui.button("Disconnect").clicked() {
                self.reset();
            }

            ui.separator();
            ui.label("Steam account");
            // FIXED LAYOUT: the toggle always occupies the right side of the
            // section, QR or not, so nothing shifts when the QR appears or
            // disappears. The QR column reserves its exact 200x200 rect
            // unconditionally; with no QR it renders empty space instead.
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    // FIXED GEOMETRY (same trick as the pairing code cell):
                    // reserve the exact QR rect unconditionally so the row
                    // height never changes between QR-absent and QR-present,
                    // then drop the image into the reserved space when one
                    // arrives. Nothing on screen moves, ever.
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(200.0, 200.0), egui::Sense::hover());
                    if let Some(qr) = &self.qr {
                        ui.put(
                            rect,
                            egui::Image::new(qr).fit_to_exact_size(egui::vec2(200.0, 200.0)),
                        );
                    }
                    ui.small("Steam app > Steam Guard > Scan QR code");
                });
                ui.vertical(|ui| {
                    // Signed-out = approval finished and no authorization.
                    let signed_out = self.approval.is_none() && self.authorization.is_none();
                    let mut engine = self.settings.sync_engine;
                    ui.add_enabled_ui(signed_out, |ui| {
                        if ui
                            .checkbox(&mut engine, "Enable Steam Cloud sync (alpha)")
                            .changed()
                        {
                            self.settings.sync_engine = engine;
                            // Persist when the basic settings are complete
                            // (save() runs validate()). While the PS3/LAN
                            // fields are still blank the in-memory value
                            // simply rides along and is written by the next
                            // confirm() save — no nagging mid-setup.
                            let _ = self.settings.save();
                        }
                    });
                    if !signed_out {
                        ui.small("sign out to change");
                    }
                });
            });
            ui.horizontal(|ui| {
                if let Some(auth) = &self.authorization {
                    ui.label(auth.account_name.as_str());
                    if ui.button("Forget").clicked() {
                        self.forget();
                    }
                } else if self.approval.is_some() {
                    if ui.button("Cancel").clicked() {
                        self.forget();
                    }
                } else if ui
                    .add_enabled(!self.closing, egui::Button::new("Sign in"))
                    .clicked()
                {
                    self.approve();
                }
            });

            // TWO-COLUMN LAYOUT (user-requested 2026-12-04): the left column
            // ends here; the entire SPAKE2 pairing section is now the central
            // panel on the right, so the window never needs to grow when the
            // friends dropdown or QR appears.
            }); // ScrollArea (left/network panel)
            }); // SidePanel::left

        // RIGHT COLUMN (central): Player pairing (SPAKE2) — Steam sign-in and
        // pairing inputs side by side with the network/gateway column.
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                // Traffic-light circle: gray idle, amber busy, green paired,
                // red failed — same visual grammar as the other status rows.
                let (color, label) = match self.pair_lights_up {
                    Some(true) => (GREEN, "Paired"),
                    Some(false) => (RED, "Failed"),
                    None if self.pair_busy => (AMBER, "Pairing…"),
                    None => (GRAY, "Idle"),
                };
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 6.0, color);
                ui.strong("Player pairing (SPAKE2)");
                ui.label(RichText::new(label).color(color));
            });
            ui.small(
                "Exchange a 6-digit code with the other player. \
                 Pairing fills the [tunnel] section of settings.toml and \
                 takes effect immediately — no app restart needed.",
            );

            // Item 5: while pairing (amber) or paired (green) the inputs are
            // frozen — toggling mid-run would tangle the background thread.
            // Gray idle and red failed leave them editable.
            let locked = self.pair_busy || self.pair_lights_up == Some(true);

            ui.horizontal(|ui| {
                ui.add_enabled_ui(!locked, |ui| {
                    ui.selectable_value(&mut self.pair_role_host, true, "Host");
                    ui.selectable_value(&mut self.pair_role_host, false, "Joiner");
                    ui.separator();
                    // THREE transport modes (user's six-state matrix:
                    // Host/Joiner x LAN/Internet/Steam). Steam mode needs
                    // a signed-in account — greyed out otherwise with the
                    // reason stated.
                    ui.selectable_value(&mut self.pair_transport, 0, "LAN");
                    ui.selectable_value(&mut self.pair_transport, 1, "Internet");
                    ui.add_enabled_ui(
                        self.authorization.is_some(),
                        |ui| {
                            ui.selectable_value(&mut self.pair_transport, 2, "Via Steam");
                        },
                    );
                });
            });
            if !self.authorization.is_some() && self.pair_transport == 2 {
                // Safety net: selectable_value in a disabled UI can still be
                // selected if it was already 2 when sign-out happened.
                self.pair_transport = 1;
            }
            // Keep the legacy bool in sync for the existing LAN/Internet
            // logic; Steam mode (transport == 2) is handled separately.
            let new_internet = self.pair_transport == 1;
            if new_internet != self.pair_internet {
                self.pair_internet = new_internet;
            }

            match (self.pair_role_host, self.pair_transport) {
                (true, 0) => ui.small(
                    "Hosting on your LAN: press Pair, then tell the other player \
                     the code shown below.",
                ),
                (true, 1) => ui.small(
                    "Hosting over the Internet: this PC runs a small rendezvous \
                     relay on the tunnel wire port (UDP 27050) while pairing. \
                     The relay shares your forwarded port with the wire \
                     (relay first, wire after pairing) — give the joiner the \
                     address shown below plus the code.",
                ),
                (true, 2) => ui.small(
                    "Hosting over Steam chat: your code travels as an encrypted \
                     chat message through Valve's servers — no relay, no port \
                     forwarding, works through any VPN. You must be Steam \
                     friends with the joiner. Press Pair, read the code to them.",
                ),
                (false, 0) => ui.small(
                    "Joining on your LAN: enter the code and the host PC's LAN IP \
                     (shown on the host's screen), then press Pair.",
                ),
                (false, 1) => ui.small(
                    "Joining over the Internet: enter the host's 6-digit code and \
                     the host's public ip:port (from the host screen), then press Pair.",
                ),
                (false, 2) => ui.small(
                    "Joining over Steam chat: enter the host's 6-digit code and \
                     the HOST's SteamID (their Steam profile, e.g. 76561198…), \
                     then press Pair. You must be Steam friends. Both sides \
                     need a Steam sign-in in the middleware.",
                ),
                _ => ui.small(""), // exhaustive at type level; unreachable
            };

            if !self.pair_role_host {
                ui.add_enabled_ui(!locked, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Code:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.pair_code)
                                .desired_width(110.0)
                                .hint_text("6 digits"),
                        );
                    });
                });
            }
            // Joiner always needs a destination; host needs none on LAN
            // (joiner dials the host), none on Internet (embedded relay),
            // and none on Steam (the joiner's SteamID is adopted from the
            // first chat frame).
            if !self.pair_role_host {
                ui.add_enabled_ui(!locked, |ui| {
                    ui.horizontal(|ui| {
                        let (label, hint) = match self.pair_transport {
                            2 => (
                                "Host SteamID:",
                                "76561198…",
                            ),
                            1 => (
                                "Host:",
                                "203.0.113.10:27050",
                            ),
                            _ => (
                                "Host PC LAN IP:",
                                "192.168.1.50",
                            ),
                        };
                        ui.label(label);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.pair_relay)
                                .desired_width(200.0)
                                .hint_text(hint),
                        );
                        // FETCH SPINNER (fix #4, 2026-12-04): visible for
                        // ANY in-flight fetch — live CM, standalone CM or
                        // WebAPI; friends_rx is the single fetch state.
                        // Plus a repaint tick so the spinner actually
                        // animates (egui repaints on interaction only).
                        if self.pair_transport == 2
                            && self.friends_rx.is_some()
                            && self.friends.is_empty()
                        {
                            ui.spinner();
                            ui.ctx()
                                .request_repaint_after(Duration::from_millis(100));
                        }
                    });

                    // JOINER+STEAM BUTTON (fix #3, 2026-12-04): rendered
                    // DIRECTLY under the SteamID field, BEFORE the friends
                    // dropdown — a late-arriving list can never push the
                    // button further down. Fixed position, mirroring the
                    // other joiner states.
                    if self.pair_transport == 2 {
                        if self.pair_busy {
                            if ui.button("Cancel").clicked() {
                                self.cancel_pairing();
                            }
                        } else if ui
                            .add_enabled(!self.closing, egui::Button::new("Pair — join"))
                            .clicked()
                        {
                            self.start_pairing();
                        }
                    }

                    // FRIENDS-LIST DROPDOWN (Steam mode, joiner only):
                    // pick the host instead of typing 17 digits. Names
                    // and the "playing Portal 2" tag come from the
                    // persona pushes; P2 players sort first. Falls
                    // back gracefully — empty list = manual entry, and
                    // the text field stays authoritative either way.
                    // (fix #3: lives BELOW the button, not in the field
                    // row, so the layout below the field is stable.)
                    if self.pair_transport == 2 && !self.friends.is_empty() {
                            let p2_players = self.friends.iter().filter(|f| f.playing_p2).count();
                            // Filter view: "only Portal 2 players" hides the
                            // rest — sensible when the list is long. The
                            // selection is kept only if it survives filtering.
                            let view: Vec<usize> = (0..self.friends.len())
                                .filter(|&i| !self.friends_p2_only || self.friends[i].playing_p2)
                                .collect();
                            let view_labels: Vec<(usize, String)> = view
                                .iter()
                                .map(|&i| (i, self.friends[i].label()))
                                .collect();
                            let selected_label = self
                                .friend_sel
                                .and_then(|i| self.friends.get(i))
                                .map(|f| f.label())
                                .unwrap_or_else(|| "Pick a friend".into());
                            let mut combo_changed = false;
                            ui.vertical(|ui| {
                                // STACKED ROWS (clipping fix #1, 2026-12-04):
                                // checkbox + count shared one horizontal row
                                // and the count text clipped at the 480 px
                                // window width. Stacking guarantees both fit.
                                ui.checkbox(&mut self.friends_p2_only, "Only Portal 2 players");
                                ui.label(
                                    RichText::new(format!(
                                        "{} of {} friends in game",
                                        p2_players,
                                        self.friends.len()
                                    ))
                                    .small()
                                    .color(GRAY),
                                );
                                egui::ComboBox::from_id_salt("host_friend")
                                    .selected_text(selected_label)
                                    .show_ui(ui, |ui| {
                                        for (i, lbl) in &view_labels {
                                            let response = ui.selectable_value(
                                                &mut self.friend_sel,
                                                Some(*i),
                                                lbl.clone(),
                                            );
                                            if response.clicked() {
                                                combo_changed = true;
                                            }
                                        }
                                        if view_labels.is_empty() {
                                            ui.label(
                                                RichText::new(
                                                    "No friends in Portal 2 right now.",
                                                )
                                                .small()
                                                .color(GRAY),
                                            );
                                        }
                                    });
                            });
                            // Selection fills the text field ONLY on a
                            // fresh click — a later manual edit sticks and
                            // deselects (authoritative field, not the combo).
                            if combo_changed {
                                if let Some(f) =
                                    self.friend_sel.and_then(|i| self.friends.get(i))
                                {
                                    self.pair_relay = f.steamid_str();
                                }
                            } else if let Some(i) = self.friend_sel {
                                if let Some(f) = self.friends.get(i) {
                                    if self.pair_relay.trim() != f.steamid_str() {
                                        self.friend_sel = None; // manual edit wins
                                    }
                                }
                            }
                    }
                });
            }

            // Shared button row for every state EXCEPT joiner+Steam (its
            // button was rendered right under the SteamID field above).
            let steam_joiner_inline = !self.pair_role_host && self.pair_transport == 2;
            if !steam_joiner_inline {
                ui.horizontal(|ui| {
                    if self.pair_busy {
                        if ui.button("Cancel").clicked() {
                            self.cancel_pairing();
                        }
                    } else if ui
                        .add_enabled(
                            !self.closing,
                            egui::Button::new(
                                if self.pair_role_host { "Pair — host" } else { "Pair — join" },
                            ),
                        )
                        .clicked()
                    {
                        self.start_pairing();
                    }
                });
            }

            // Item 1: dedicated subtitle between button and code; item 8:
            // code + host address side by side — the two facts the host
            // must hand to the joiner, grouped visually.
            if self.pair_role_host {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    // Uniform traffic-light coloring (item 10): active work
                    // AMBER, success GREEN, idle GRAY — same semantics as the
                    // status circle, the code, and the address below.
                    let state_color = if self.pair_busy {
                        AMBER
                    } else if self.pair_lights_up == Some(true) {
                        GREEN
                    } else {
                        GRAY
                    };
                    // Symmetric cells (item 3): each big value sits in its
                    // own labelled vertical block, so both baselines line up.
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Pairing code").small().color(GRAY));
                        // FIXED GEOMETRY (item 3 rev 2): reserve the exact rect
                        // the widest possible content ("------" at 34 pt) will
                        // occupy, and render whatever we have inside it. The
                        // cell — and therefore the whole row — never resizes
                        // when the real code appears.
                        let (rect, _) = ui.allocate_exact_size(
                            egui::vec2(120.0, 44.0),
                            egui::Sense::hover(),
                        );
                        let painter = ui.painter_at(rect);
                        let text = self
                            .pair_code_live
                            .clone()
                            .or_else(|| self.pair_summary.as_ref().map(|s| s.code.clone()));
                        match &text {
                            Some(code) => {
                                painter.text(
                                    rect.left_top(),
                                    egui::Align2::LEFT_TOP,
                                    code,
                                    egui::FontId::proportional(34.0),
                                    state_color,
                                );
                            }
                            None => {
                                painter.text(
                                    rect.left_top(),
                                    egui::Align2::LEFT_TOP,
                                    "------",
                                    egui::FontId::proportional(34.0),
                                    GRAY,
                                );
                            }
                        }
                        // COPY BUTTON: the big painted code is pixel art, not a
                        // text widget — it can never be mouse-selected. Give it
                        // the selection affordance users expect via the OS
                        // clipboard, shown only when a code actually exists.
                        if let Some(code) = &text {
                            if ui.small_button("Copy code").clicked() {
                                ui.ctx().copy_text(code.clone());
                                self.note("Pairing code copied.");
                            }
                        }
                    });
                    // Host+Internet: the joiner address belongs right next to
                    // the code. Host+LAN: show this PC's LAN IP instead.
                    // Host+Steam: NOTHING — chat needs no address handed
                    // to the joiner (field-requested 2026-12-04; the joiner
                    // picks the host from the friends dropdown instead).
                    // Gate on the toggle (not just presence of a cached hint)
                    // so a remembered public IP never leaks into LAN mode.
                    if self.pair_internet {
                        if let Some(hint) = &self.relay_hint {
                            ui.separator();
                            ui.vertical(|ui| {
                                ui.label(RichText::new("Host address (give to joiner)").small().color(GRAY));
                                ui.label(RichText::new(hint).strong().size(24.0).color(state_color));
                            });
                        }
                    } else if self.pair_transport == 0 {
                        let ip = self.settings.pc_ip.trim();
                        if !ip.is_empty() {
                            ui.separator();
                            ui.vertical(|ui| {
                                ui.label(RichText::new("Host LAN IP (give to joiner)").small().color(GRAY));
                                ui.label(RichText::new(ip).strong().size(24.0).color(state_color));
                            });
                        }
                    }
                });
            }

            if let Some((ok, msg)) = &self.pair_outcome {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(if *ok { format!("✔ {msg}") } else { format!("✖ {msg}") })
                        .strong()
                        .color(if *ok { GREEN } else { RED }),
                );
                ui.add_space(2.0);
            }


            if !self.pair_log.is_empty() {
                egui::ScrollArea::vertical().max_height(90.0).show(ui, |ui| {
                    for line in &self.pair_log {
                        ui.small(line);
                    }
                });
            }
            if let Some(summary) = &self.pair_summary {
                // The key tag is deliberately not shown: it is a hash of the
                // session key — correlatable in screenshots/logs and useless
                // unless compared aloud, which nobody asked for. Only the
                // non-secret connection facts belong on screen.
                ui.small(format!(
                    "Alias {} · peer {}",
                    summary.tunnel_alias, summary.wire_peer
                ));
            }
            }); // ScrollArea (pairing / central column)
        }); // CentralPanel (right column)
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.stop_bridge();
        self.stop_embedded_relay();
        if let Some(route) = &mut self.route {
            route.request_stop();
        }
        if let Some(pending) = &self.approval {
            pending.cancel();
        }
    }
}

include!("qr_image.rs");

fn main() -> eframe::Result {
    // ---- Pairing subcommands: dispatch once and exit before the GUI. ----
    let args_vec: Vec<String> = std::env::args().collect();
    if args_vec.len() > 1 {
        match args_vec[1].as_str() {
            "relay" => {
                // Standalone rendezvous server: `p2-middleware relay [port]`.
                let port = args_vec
                    .get(2)
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(p2_bridge_core::rendezvous::DEFAULT_RELAY_PORT);
                match p2_bridge_core::rendezvous::serve_relay(port) {
                    Ok(()) => std::process::exit(0),
                    Err(e) => {
                        eprintln!("relay failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            _ => {}
        }
    }

    // ---- Original flag parsing, unchanged ----
    let mut smoke = false;
    let mut headless = false;
    let mut ps3: Option<String> = None;
    let mut router: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--smoke-test" => smoke = true,
            "--headless" => headless = true,
            "--ps3" => ps3 = args.next(),
            "--router" => router = args.next(),
            _ => {}
        }
    }

    eframe::run_native(
        "P2 middleware",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                // TWO-COLUMN (2026-12-04): left panel = network/Steam column
                // (430 px), central = pairing column (~460 px) — sized so
                // neither column clips, with margin for window chrome.
                .with_inner_size([920.0, 800.0])
                .with_min_inner_size([760.0, 560.0])
                .with_visible(!headless),
            renderer: eframe::Renderer::Glow,
            ..Default::default()
        },
        Box::new(move |cc| Ok(Box::new(App::new(cc, smoke, headless, ps3, router)))),
    )
}
