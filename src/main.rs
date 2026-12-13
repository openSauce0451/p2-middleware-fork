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

#[derive(Debug, Clone, PartialEq, Eq)]
enum PairLatch {

    None,

    Failed(String),

    Paired,

    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoTransport {

    Unknown,

    Lan,

    Steam,
}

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

#[cfg(not(windows))]
fn iface_index(name: &str) -> Option<u32> {
    let out = std::process::Command::new("ip")
        .args(["-o", "link", "show", name])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);

    text.split(':').next()?.trim().parse::<u32>().ok()
}

#[cfg(windows)]
fn iface_index(_name: &str) -> Option<u32> {
    None
}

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

#[cfg(target_os = "linux")]
fn lan_gateway_for(iface: &str) -> Option<String> {

    if let Some(gw) = default_router_for(iface) {
        return Some(gw);
    }

    let out = std::process::Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(via) = tokens.iter().position(|t| *t == "via") else {
            continue;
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

                if let Some(rest) = line.strip_prefix("option routers ") {
                    if let Some(ip) = rest.trim_end_matches(';').trim().split_whitespace().next() {
                        return Some(ip.to_string());
                    }
                }
            }
        }
    }

    if let Ok(proc_route) = std::fs::read_to_string("/proc/net/route") {
        for line in proc_route.lines().skip(1) {
            let col: Vec<&str> = line.split_whitespace().collect();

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

    let with_gateways: Vec<Adapter> = adapters
        .iter()
        .filter(|a| !a.gateway.is_empty())
        .cloned()
        .collect();
    if with_gateways.is_empty() {
        if adapters.is_empty() {
            return Err("No suitable network interface found.".into());
        }

        return Ok(adapters);
    }
    Ok(with_gateways)
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
fn discover_adapters_linux() -> Result<Vec<Adapter>, String> {
    unreachable!("only compiled on Linux")
}

fn auto_select_adapter(adapters: &[Adapter], ps3_ip: &str) -> Option<u32> {
    if adapters.len() == 1 {
        return Some(adapters[0].index);
    }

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

    if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
        let mut best: Option<(u64, u32)> = None;
        for line in text.lines().skip(1) {
            let col: Vec<&str> = line.split_whitespace().collect();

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

    headless_iface: Option<(String, u32)>,

    #[allow(dead_code)]
    slot_guard: Option<p2_middleware::slot::SlotGuard>,

    #[allow(dead_code)]
    tunnel_claim: Option<p2_middleware::tunnel_claim::TunnelClaim>,

    pair_role_host: bool,
    pair_internet: bool,

    pair_transport: u8,
    pair_code: String,
    pair_relay: String,
    pair_rx: Option<std::sync::mpsc::Receiver<p2_middleware::pairing_app::PairMsg>>,
    pair_busy: bool,
    pair_log: Vec<String>,
    pair_summary: Option<p2_middleware::pairing_app::PairingSummary>,

    relay_stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    relay_port: u16,

    relay_bind_rx: Option<std::sync::mpsc::Receiver<Result<(), String>>>,

    relay_hint: Option<String>,

    public_ip: Option<String>,

    relay_hint_rx: Option<std::sync::mpsc::Receiver<Option<String>>>,

    pair_code_live: Option<String>,

    pair_latch: PairLatch,

    auto_transport: AutoTransport,

    pair_cancel: Option<Arc<std::sync::atomic::AtomicBool>>,

    relay_hint_failed: bool,

    pair_last_toggles: Option<(bool, bool, u8)>,

    pair_attempt: u8,

    pair_outcome: Option<(bool, String)>,

    invite_pair_rx: Option<
        std::sync::mpsc::Receiver<p2_middleware::pairing_app::PairMsg>,
    >,

    invite_seen: bool,

    invite_negotiating: bool,

    invite_blocked_reason: Option<String>,

    manual_expander_open: bool,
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

        style.text_styles.insert(
            egui::TextStyle::Small,
            egui::FontId::proportional(13.0),
        );
        cc.egui_ctx.set_style(style);

        let slot_guard = p2_middleware::slot::acquire();
        let slot = slot_guard.as_ref().map(|g| g.slot()).unwrap_or(0);
        if slot > 0 {
            eprintln!(
                "[startup] instance slot {slot}: settings {}, bridge port {}, relay port {}",
                std::env::var("P2_MIDDLEWARE_SETTINGS").unwrap_or_default(),
                27017 + slot as u16,
                27050 + slot as u16
            );
        }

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
            slot_guard,
            tunnel_claim: None,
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
            relay_port: p2_bridge_core::rendezvous::DEFAULT_RELAY_PORT + u16::from(slot),
            relay_bind_rx: None,
            relay_hint: None,
            public_ip: None,
            relay_hint_rx: None,
            pair_code_live: None,
            pair_latch: PairLatch::None,
            auto_transport: AutoTransport::Unknown,
            pair_cancel: None,
            relay_hint_failed: false,
            pair_last_toggles: None,
            pair_attempt: 0,
            pair_outcome: None,
            invite_pair_rx: None,
            invite_seen: false,
            invite_negotiating: false,
            invite_blocked_reason: None,
            manual_expander_open: false,
        };

        if let Some(ip) = ps3 {
            app.settings.ps3_ip = ip;
        }

        p2_middleware::pairing_app::publish_current_settings(app.settings.clone());

        let startup_tunnel_is_real = app
            .settings
            .tunnel
            .as_ref()
            .is_some_and(|_| app.settings.tunnel_plan().is_ok())
            && {

                let lan_pair = app
                    .settings
                    .tunnel
                    .as_ref()
                    .and_then(|t| t.remote_ps3.trim().parse::<std::net::Ipv4Addr>().ok())
                    .zip(
                        app.settings
                            .ps3_ip
                            .trim()
                            .parse::<std::net::Ipv4Addr>()
                            .ok(),
                    )
                    .is_some_and(|(r, o)| {
                        let (r, o) = (r.octets(), o.octets());
                        (r[0] == 192 && r[1] == 168 && o[0] == 192 && o[1] == 168
                            || r[0] == 172 && (16..=31).contains(&r[1]) && o[0] == 172 && o[1] == r[1]
                            || r[0] == 10 && o[0] == 10)
                            && r[2] == o[2]
                    });
                !lan_pair
            };
        if startup_tunnel_is_real {
            if let Some(claim) = p2_middleware::tunnel_claim::try_claim() {
                eprintln!("[startup] tunnel claim acquired — this instance owns the gameplay tunnel.");
                app.tunnel_claim = Some(claim);
            } else {
                eprintln!(
                    "[startup] [tunnel] present but another instance owns the machine's \
                     tunnel — running direct/LAN this session."
                );
            }
        } else if app.settings.tunnel.is_some() {
            eprintln!(
                "[startup] [tunnel] section is invalid or names a same-LAN console — \
                 LAN-direct session, tunnel machinery not claimed."
            );
        }

        #[cfg(target_os = "linux")]
        {
            use std::path::Path;
            if Path::new(tunnel_setup::STATE).exists() {
                eprintln!("[startup] recovering stale tunnel alias from previous session");
                tunnel_setup::remove_steam_bypass();
                tunnel_setup::remove_journalled();
            }

            if Path::new(tunnel_setup::STEAM_STATE).exists() {
                eprintln!("[startup] recovering stale Steam CM bypass route");
                tunnel_setup::remove_steam_bypass();
            }
        }

        app.discover();

        app.invite_pair_rx =
            Some(p2_middleware::pairing_app::start_invite_auto_pairing(
                app.settings.clone(),
            ));

        if !smoke {
            app.start_session();
        }
        app
    }

    fn note(&mut self, text: impl Into<String>) {
        self.notice = text.into();
    }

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

                p2_middleware::pairing_app::publish_current_settings(
                    self.settings.clone(),
                );
            }
            Err(e) => eprintln!("[settings] relaxed save failed: {e}"),
        }
    }

    fn start_embedded_relay(&mut self) {
        if self.relay_stop.is_some() {
            return;
        }
        let port = self.relay_port;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_thread = stop.clone();
        let (bind_tx, bind_rx) = mpsc::channel::<Result<(), String>>();
        std::thread::spawn(move || {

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

        self.pair_log
            .push(format!("Relay listening locally on port {port} (host mode)."));
    }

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

    fn refresh_pair_context(&mut self) {

        if (self.pair_internet)
            || p2_bridge_core::invite_pairing::pending().is_some()
        {

            self.spawn_public_ip_lookup();
        }

        let advertised_public_port = self
            .settings
            .tunnel
            .as_ref()
            .and_then(|t| t.advertised_port)
            .unwrap_or(self.relay_port);

        let toggles_now = (self.pair_role_host, self.pair_internet, self.pair_transport);
        if self.pair_last_toggles.is_some_and(|prev| prev != toggles_now) && !self.pair_busy {
            self.pair_log.clear();
            self.pair_code_live = None;
            self.pair_summary = None;
            self.pair_latch = PairLatch::None;
            self.pair_attempt = 0;
            self.pair_outcome = None;
            self.notice.clear();
            self.relay_hint_failed = false;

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

        if self.relay_bind_rx.is_some() {
            let rx = self.relay_bind_rx.take().unwrap();
            match rx.try_recv() {
                Ok(Ok(())) => {
                    self.relay_bind_rx = None;
                }
                Ok(Err(hint)) => {
                    self.relay_bind_rx = None;
                    self.pair_log.push(hint.clone());
                    self.pair_outcome = Some((false, hint));
                    self.note("Relay failed to start — see the pairing log.");
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.relay_bind_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.relay_bind_rx = None;
                }
            }
        }
        if self.relay_hint_rx.is_some() {

            let rx = self.relay_hint_rx.take().unwrap();
            match rx.try_recv() {
                Ok(Some(ip)) => {

                    let endpoint = format!("{ip}:{advertised_public_port}");
                    self.relay_hint = Some(endpoint.clone());

                    self.public_ip = Some(ip);

                    p2_middleware::pairing_app::set_invite_auto_hint(Some(endpoint));
                }
                Ok(None) => {

                    self.relay_hint_failed = true;

                    p2_middleware::pairing_app::set_invite_auto_hint(None);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {

                    self.relay_hint_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.relay_hint_failed = true;

                    p2_middleware::pairing_app::set_invite_auto_hint(None);
                }
            }
        }

    }

    fn stop_embedded_relay(&mut self) {
        if let Some(stop) = self.relay_stop.take() {
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            self.pair_log.push("Relay stopped.".into());
        }
        self.relay_bind_rx = None;
        self.relay_hint_rx = None;

    }

    fn start_pairing(&mut self) {
        if self.pair_busy {
            return;
        }
        self.pair_log.clear();
        self.pair_summary = None;
        let (tx, rx) = mpsc::channel();
        let reach = match self.pair_transport {
            2 => {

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

        let mut relay = self.pair_relay.trim().to_string();
        if role == p2_middleware::pairing_app::Role::Host
            && reach == p2_middleware::pairing_app::Reach::Internet
            && self.relay_stop.is_some()
        {

            relay = format!("127.0.0.1:{}", self.relay_port);
        }

        if role == p2_middleware::pairing_app::Role::Joiner
            && reach == p2_middleware::pairing_app::Reach::Internet
        {

            if self.public_ip.is_none() {
                self.pair_log.push(
                    "Public IP still unknown (lookup in flight or failed) — \
                     same-PC host detection is OFF for this attempt. If the \
                     host window runs on THIS PC, pairing may stall; retry \
                     once the public IP shows in the address panel."
                        .into(),
                );
            }
            if let (Some(entered_ip), Some(own_ip), Some(port)) = (
                relay.split(':').next().map(str::trim),
                self.public_ip.as_deref().map(str::trim),
                relay.split(':').nth(1).and_then(|p| p.parse::<u16>().ok()),
            ) {
                if !entered_ip.is_empty() && entered_ip == own_ip {
                    let relay_is_local = std::net::UdpSocket::bind(("127.0.0.1", port))
                        .map(|_| false)
                        .unwrap_or(true);
                    if relay_is_local {
                        self.pair_log.push(format!(
                            "Host address {entered_ip} is this PC's own public \
                             IP and the host relay is local — connecting via \
                             loopback instead of the VPN hairpin."
                        ));
                        relay = format!("127.0.0.1:{port}");
                    } else {
                        self.pair_log.push(format!(
                            "Host address {entered_ip} is shared with this PC \
                             (same NAT) but the host relay is on another \
                             machine — dialing as entered. If pairing stalls, \
                             use the LAN option with the host PC's LAN IP."
                        ));

                    }
                }
            }
        }

        let advertised_public_port = self
            .settings
            .tunnel
            .as_ref()
            .and_then(|t| t.advertised_port)
            .unwrap_or(self.relay_port);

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
        self.pair_latch = PairLatch::None;
        self.note("Pairing started…");
    }

    fn cancel_pairing(&mut self) {

        if let Some(flag) = &self.pair_cancel {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.pair_cancel = None;

        self.stop_embedded_relay();
        self.pair_rx = None;
        self.pair_busy = false;

        self.pair_code_live = None;
        self.pair_latch = PairLatch::Failed("Cancelled.".into());
        self.pair_outcome =
            Some((false, "Cancelled.".into()));
        self.note("Pairing cancelled.");
    }

    fn pair_phase(&self) -> (Color32, &'static str, Option<&str>) {
        use p2_middleware::pairing_app::{
            consoles_connected_pub, lan_direct_active_pub, tunnel_health_alive,
        };
        if tunnel_health_alive() {
            return (GREEN, "Paired — tunnel live", None);
        }
        if lan_direct_active_pub() {
            return (GREEN, "Direct — same LAN", None);
        }
        if consoles_connected_pub() {
            return (GREEN, "Connected — consoles in session", None);
        }
        if self.pair_busy {
            return (AMBER, "Pairing…", None);
        }
        if self.invite_negotiating {
            return (AMBER, "Pairing… (game invite)", None);
        }
        if let Some(reason) = &self.invite_blocked_reason {
            return (AMBER, "Waiting", Some(reason.as_str()));
        }
        if self.invite_seen {
            return (AMBER, "Invite received", None);
        }
        match &self.pair_latch {
            PairLatch::Paired => (GREEN, "Paired", None),
            PairLatch::Failed(_) | PairLatch::Expired => (RED, "Failed", None),
            PairLatch::None => (GRAY, "Idle", None),
        }
    }

    fn pair_in_flight(&self) -> bool {
        self.pair_busy || self.invite_negotiating
    }

    fn detect_auto_transport(&mut self) {
        use p2_middleware::pairing_app::{lan_direct_active_pub, tunnel_health_alive};
        self.auto_transport = if lan_direct_active_pub() {
            AutoTransport::Lan
        } else if tunnel_health_alive() {
            AutoTransport::Steam
        } else {
            match self.auto_transport {

                AutoTransport::Lan | AutoTransport::Steam => self.auto_transport,
                AutoTransport::Unknown => AutoTransport::Steam,
            }
        };
    }

    fn pair_connection_established(&self) -> bool {
        use p2_middleware::pairing_app::{
            consoles_connected_pub, lan_direct_active_pub, tunnel_health_alive,
        };
        tunnel_health_alive()
            || lan_direct_active_pub()
            || consoles_connected_pub()
            || self.pair_latch == PairLatch::Paired
    }

    fn reset_pairing(&mut self) {

        let _ = p2_middleware::pairing_app::invalidate_tunnel_settings();
        if let Some(s) = p2_middleware::pairing_app::current_merged_settings()
            .or_else(|| Settings::load().ok())
        {
            self.settings = s;
        }
        self.pair_latch = PairLatch::None;
        self.pair_outcome = None;
        self.pair_summary = None;
        self.pair_code_live = None;
        self.pair_log.clear();
        self.pair_attempt = 0;
        self.invite_seen = false;
        self.invite_negotiating = false;
        self.invite_blocked_reason = None;
        self.note("Pairing reset. The next game invite pairs freshly.");
    }

    fn poll_pairing(&mut self) {

        self.refresh_pair_context();

        if self.invite_pair_rx.is_some() {
            let rx = self.invite_pair_rx.take().unwrap();
            match rx.try_recv() {
                Ok(msg) => {
                    self.invite_pair_rx = Some(rx);
                    match msg {
                        p2_middleware::pairing_app::PairMsg::Progress(line) => {
                            self.pair_log.push(line.clone());
                            if self.pair_log.len() > 12 {
                                self.pair_log.remove(0);
                            }

                        }
                        p2_middleware::pairing_app::PairMsg::Invite(phase) => {
                            use p2_middleware::pairing_app::InvitePhase;
                            match phase {
                                InvitePhase::Detected(reason) => {
                                    self.invite_seen = true;
                                    self.detect_auto_transport();
                                    self.invite_blocked_reason = reason;
                                    if self.invite_blocked_reason.is_some() {
                                        self.manual_expander_open = true;
                                    }
                                }
                                InvitePhase::Negotiating => {
                                    self.invite_seen = true;
                                    self.invite_negotiating = true;
                                    self.invite_blocked_reason = None;
                                }
                                InvitePhase::Expired => {
                                    self.invite_seen = false;
                                    self.invite_negotiating = false;
                                    self.invite_blocked_reason = None;
                                    self.pair_latch = PairLatch::Expired;
                                    self.manual_expander_open = true;
                                }
                                InvitePhase::SkippedLive => {
                                    self.invite_seen = false;
                                    self.invite_negotiating = false;
                                    self.invite_blocked_reason = None;
                                }
                            }
                        }
                        p2_middleware::pairing_app::PairMsg::Code(c) => {

                            self.pair_code_live = Some(c);
                        }
                        p2_middleware::pairing_app::PairMsg::Done(result) => {

                            self.invite_seen = false;
                            self.invite_negotiating = false;
                            self.invite_blocked_reason = None;
                            match result {
                                Ok(summary) => {
                                    self.pair_attempt = 0;
                                    self.pair_latch = PairLatch::Paired;
                                    self.pair_outcome =
                                        Some((true, "Paired (game invite) — tunnel active.".into()));
                                    self.manual_expander_open = false;
                                    self.note("Paired via game invite. The tunnel is active.");
                                    self.pair_summary = Some(summary);

                                    if let Some(s) =
                                        p2_middleware::pairing_app::current_merged_settings()
                                            .or_else(|| Settings::load().ok())
                                    {
                                        self.settings = s;
                                    }

                                    if self.settings.tunnel.is_some()
                                        && !p2_middleware::tunnel_claim::claimed()
                                    {
                                        match p2_middleware::tunnel_claim::try_claim() {
                                            Some(claim) => {
                                                eprintln!(
                                                    "[invite] tunnel claim acquired — this instance owns the gameplay tunnel."
                                                );
                                                self.tunnel_claim = Some(claim);
                                            }
                                            None => {
                                                self.pair_log.push(if p2_middleware::pairing_app::lan_direct_active_pub() {
                                                    "LAN/direct mode — no tunnel is needed for LAN play.".into()
                                                } else {
                                                    "The other running window owns this PC's \
                                                     single internet-tunnel slot — pair when \
                                                     it disconnects, or run only one window."
                                                        .into()
                                                });
                                            }
                                        }
                                    }
                                }
                                Err(e) => {

                                    let failed_with_live_connection =
                                        self.pair_connection_established();
                                    if failed_with_live_connection {
                                        self.pair_log.push(format!(
                                            "Invite pairing aborted (lobby ended) — connection still working: {e}"
                                        ));
                                        if self.pair_log.len() > 12 {
                                            self.pair_log.remove(0);
                                        }
                                    } else {
                                        self.pair_latch =
                                            PairLatch::Failed(e.clone());

                                        self.manual_expander_open = true;
                                        self.pair_log.push(format!("Invite pairing: {e}"));
                                        if self.pair_log.len() > 12 {
                                            self.pair_log.remove(0);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.invite_pair_rx = Some(rx);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.invite_pair_rx = None;
                }
            }
        }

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

                p2_middleware::pairing_app::PairMsg::Invite(_) => {}
                other @ p2_middleware::pairing_app::PairMsg::Done(_) => done = Some(other),
            }
        }
        if let Some(p2_middleware::pairing_app::PairMsg::Done(result)) = done {
            self.pair_rx = None;
            self.pair_busy = false;

            self.stop_embedded_relay();
            match result {
                Ok(summary) => {
                    self.pair_attempt = 0;
                    self.pair_latch = PairLatch::Paired;
                    self.pair_outcome =
                        Some((true, "Paired — tunnel active, fresh key.".into()));

                    self.note("Paired. The tunnel is active.");

                    self.pair_log.clear();
                    self.pair_summary = Some(summary);

                    match p2_middleware::pairing_app::current_merged_settings()
                        .or_else(|| Settings::load().ok())
                    {
                        Some(s) => self.settings = s,
                        None => self.note("Reload settings failed after pairing."),
                    }

                    if self.settings.tunnel.is_some()
                        && !p2_middleware::tunnel_claim::claimed()
                    {
                        match p2_middleware::tunnel_claim::try_claim() {
                            Some(claim) => {
                                eprintln!("[pairing] tunnel claim acquired — this instance owns the gameplay tunnel.");
                                self.tunnel_claim = Some(claim);
                            }
                            None => {

                                self.pair_log.push(if p2_middleware::pairing_app::lan_direct_active_pub() {
                                    "LAN/direct mode — no tunnel is needed for LAN play.".into()
                                } else {
                                    "The other running window owns this PC's \
                                     single internet-tunnel slot — pair when \
                                     it disconnects, or run only one window."
                                        .into()
                                });
                                eprintln!(
                                    "[pairing] tunnel claim LOST — direct/LAN mode this session."
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    self.pair_latch = PairLatch::Failed(e.clone());

                    self.manual_expander_open = true;

                    self.note(e);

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

                            self.pair_log.push(
                                "Tunnel closed after 3 failed attempts.".into(),
                            );

                            match p2_middleware::pairing_app::current_merged_settings()
                                .or_else(|| Settings::load().ok())
                            {
                                Some(s) => self.settings = s,
                                None => {
                                    self.note("Reload settings failed after tunnel close.")
                                }
                            }
                        } else {
                            self.pair_outcome = Some((
                                false,
                                format!("Attempt {}/3 failed.", self.pair_attempt),
                            ));

                            self.pair_log.push(
                                "The previous tunnel keeps working. \
                                 Retry with the correct code from the host."
                                    .into(),
                            );
                        }
                    }

                }
            }
        }
    }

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

        #[cfg(target_os = "linux")]
        tunnel_setup::remove_steam_bypass();
        #[cfg(target_os = "linux")]
        tunnel_setup::remove_journalled();
    }

    fn forget(&mut self) {
        self.reset();
        self.authorization = None;

        p2_middleware::pairing_app::set_invite_auto_auth(None);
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

            eprintln!(
                "[headless] DEGRADED: proceeding without the PS3 gateway tunnel — \
                 run the sudo command above (or restart with sudo) to enable it."
            );
        }

        self.confirmed = true;
        self.gateway_failed = false;
        true
    }

    #[cfg(target_os = "linux")]
    fn setup_tunnel_networking(&mut self, iface: &str, router: &str) -> bool {

        match tunnel_setup::ensure_steam_bypass(router, iface) {            Ok(true) => println!(
                "[tunnel-setup] Steam CM bypass active: {} via {} dev {}",
                tunnel_setup::STEAM_CM_PREFIX,
                router,
                iface
            ),
            Ok(false) => {}
            Err(e) => {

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

        let no_ufs_endpoint =
            std::env::var("P2M_NO_UFS_ENDPOINT").ok().as_deref() == Some("1");
        if no_ufs_endpoint {
            println!(
                "[tunnel-setup] NO-27056 EXPERIMENT: UFS redirect NOT installed (P2M_NO_UFS_ENDPOINT=1)"
            );
        } else if p2_middleware::slot::current() != 0 {

            println!(
                "[tunnel-setup] secondary instance (slot {}): UFS redirect not installed (primary owns dport 27056)",
                p2_middleware::slot::current()
            );
        } else {
            match tunnel_setup::ensure_ufs_redirect() {
                Ok(true) => println!(
                    "[tunnel-setup] UFS redirect active: PREROUTING tcp --dport 27056 REDIRECT -> :27056"
                ),
                Ok(false) => {}
                Err(e) => {
                    let manual =
                        "sudo iptables -t nat -A PREROUTING -p tcp --dport 27056 -j REDIRECT --to-ports 27056";
                    eprintln!("[headless] UFS redirect failed: {e}. Manual: {manual}");
                    self.note(format!("UFS redirect unavailable. Manual: {manual}"));
                }
            }
        }

        let tunnel_config = if p2_middleware::tunnel_claim::claimed() {
            self.settings.tunnel.as_ref()
        } else {
            if self.settings.tunnel.is_some() {
                eprintln!(
                    "[tunnel-setup] [tunnel] present but UNCLAIMED on this machine — \
                     skipping alias/divert provisioning; running direct/LAN."
                );
                self.note(
                    "Direct/LAN mode: the gameplay tunnel is owned by the other \
                     running instance (or inactive). LAN play needs no tunnel.",
                );
            }
            None
        };

        let same_lan_pair = tunnel_config.is_some_and(|t| {
            let remote = t.remote_ps3.trim();
            let own = self.settings.ps3_ip.trim();
            let (Ok(r), Ok(o)) = (
                remote.parse::<std::net::Ipv4Addr>(),
                own.parse::<std::net::Ipv4Addr>(),
            ) else {
                return false;
            };
            let (r, o) = (r.octets(), o.octets());
            (r[0] == 192 && r[1] == 168 && o[0] == 192 && o[1] == 168
                || r[0] == 172 && (16..=31).contains(&r[1]) && o[0] == 172 && o[1] == r[1]
                || r[0] == 10 && o[0] == 10)
                && r[2] == o[2]
        });
        if same_lan_pair {
            eprintln!(
                "[tunnel-setup] remote PS3 {} shares this LAN with PS3 {} — \
                 LAN-direct mode: alias/TPROXY divert skipped (no tunnel needed).",
                self.settings.tunnel.as_ref().map(|t| t.remote_ps3.clone()).unwrap_or_default(),
                self.settings.ps3_ip
            );
            return true;
        }
        if let Some(ref t) = tunnel_config {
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

            if !p2_bridge_core::ps3_tunnel::await_divert(remote, catch_all, 3) {
                self.note("Divert gate failed: alias/divert not verifiably up. Aborting apply.");
                return false;
            }
        }
        true
    }

    #[cfg(not(target_os = "linux"))]
    fn setup_tunnel_networking(&mut self, _iface: &str, _router: &str) -> bool {
        true
    }

    fn confirm(&mut self) {

        if self.headless && self.adapters.is_empty() {
            if self.confirm_headless() && self.authorization.is_none() && self.approval.is_none() {
                self.approve();
            }
            return;
        }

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

            eprintln!("[confirm] settings save failed: {e}");
            self.note(format!("Could not save the PS3 address: {e}"));
            return;
        }

        #[cfg(target_os = "linux")]
        {
            let iface = adapter.name.clone();
            self.headless_iface = Some((iface.clone(), adapter.index));
            if !self.setup_tunnel_networking(&iface, &self.settings.router_ip.clone()) {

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

        p2_middleware::pairing_app::set_invite_auto_auth(None);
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

                    if self.selected.is_none() {
                        self.selected = auto_select_adapter(&self.adapters, &self.settings.ps3_ip);
                    }
                }
                Err(e) => self.note(e),
            }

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

                                p2_middleware::pairing_app::set_invite_auto_auth(
                                    self.authorization
                                        .as_ref()
                                        .map(|a| a.duplicate_hardened()),
                                );

                                self.spawn_public_ip_lookup();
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
            eprintln!("[route] {message}");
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

            let mut helper_settings = self.settings.clone();
            if helper_settings.tunnel.is_some() && !p2_middleware::tunnel_claim::claimed() {
                helper_settings.tunnel = None;
            }
            match Bridge::start(&helper_settings, self.authorization.as_ref().unwrap()) {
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
                .and_then(|r| {

                    let mut helper_settings = self.settings.clone();
                    if helper_settings.tunnel.is_some()
                        && !p2_middleware::tunnel_claim::claimed()
                    {
                        helper_settings.tunnel = None;
                    }
                    r.apply(helper_settings, index).map_err(|_| ())
                })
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

            let display_ip = if active {
                self.settings.pc_ip.clone()
            } else {

                let idx = self
                    .selected
                    .or_else(|| auto_select_adapter(&self.adapters, &self.settings.ps3_ip))
                    .or_else(|| self.adapters.first().map(|a| a.index));
                self.adapters
                    .iter()
                    .find(|a| Some(a.index) == idx)
                    .map(|a| a.address.clone())
                    .unwrap_or_else(|| {
                        let ip = self.settings.pc_ip.trim().to_string();
                        if ip.is_empty() { "--".into() } else { ip }
                    })
            };
            ui.label(
                RichText::new(display_ip)
                    .size(28.0)
                    .strong()

                    .color(if active {
                        GREEN
                    } else if self.confirmed {
                        AMBER
                    } else if self.gateway_failed {
                        RED
                    } else {
                        GRAY
                    }),
            );
            ui.small(if active {
                "Set this as the PS3's gateway while the app is open. Restore it afterwards."
            } else {
                "Preview from the selected network — set this as the PS3's gateway \
                 (or on Confirm) and restore it afterwards."
            });

            ui.separator();
            ui.label("PS3 IP address");
            ui.small("PS3: Network Settings > Settings and Connection Status List.");

            ui.add_enabled_ui(!self.confirmed && !self.closing, |ui| {
                ui.horizontal(|ui| {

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

            ui.horizontal(|ui| {
                ui.vertical(|ui| {

                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(200.0, 200.0), egui::Sense::hover());
                    if let Some(qr) = &self.qr {
                        ui.put(
                            rect,
                            egui::Image::new(qr).fit_to_exact_size(egui::vec2(200.0, 200.0)),
                        );
                    } else if let Some(auth) = &self.authorization {
                        if !self.closing {

                        let painter = ui.painter_at(rect);
                        painter.rect_filled(rect, 8.0, GREEN);

                        let c = rect.center();
                        let s = 26.0;
                        let stroke = egui::Stroke::new(10.0_f32, Color32::WHITE);

                        let p1 = c + egui::vec2(-1.6 * s, 0.2 * s);
                        let p2 = c + egui::vec2(-0.5 * s, 1.1 * s);
                        let p3 = c + egui::vec2(1.4 * s, -1.0 * s);

                        let r = stroke.width / 2.0;
                        for p in [p1, p2, p3] {
                            painter.circle_filled(p, r, Color32::WHITE);
                        }
                        painter.line_segment([p1, p2], stroke);
                        painter.line_segment([p2, p3], stroke);

                        painter.text(
                            c + egui::vec2(0.0, 62.0),
                            egui::Align2::CENTER_CENTER,
                            "Signed In",
                            egui::FontId::proportional(20.0),
                            Color32::WHITE,
                        );
                        painter.text(
                            c + egui::vec2(0.0, 84.0),
                            egui::Align2::CENTER_CENTER,
                            auth.account_name.as_str(),
                            egui::FontId::proportional(13.0),
                            Color32::WHITE,
                        );
                        }
                    }
                    ui.small(if self.authorization.is_some() {
                        "Connected to Steam"
                    } else {
                        "Steam app > Steam Guard > Scan QR code"
                    });
                });
                ui.vertical(|ui| {

                    let signed_out = self.approval.is_none() && self.authorization.is_none();
                    let mut engine = self.settings.sync_engine;
                    ui.add_enabled_ui(signed_out, |ui| {
                        if ui
                            .checkbox(&mut engine, "Enable Auto-Cloud for Single Player (alpha)")
                            .changed()
                        {
                            self.settings.sync_engine = engine;

                            let _ = self.settings.save();
                        }
                    });
                    if !signed_out {
                        ui.small("sign out to change");
                    }
                });
            });
            ui.horizontal(|ui| {

                if self.authorization.is_some() {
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

            });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {

                let (color, label, extra) = self.pair_phase();
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 6.0, color);
                ui.strong("Player pairing (SPAKE2)");
                ui.label(RichText::new(label).color(color));

                if let Some(reason) = extra {
                    ui.label(RichText::new(format!("— {reason}")).small().color(AMBER));
                }

                if self.pair_connection_established()
                    || matches!(self.pair_latch, PairLatch::Failed(_) | PairLatch::Expired)
                {
                    if ui
                        .button(RichText::new("Reset pairing").small())
                        .on_hover_text(
                            "Clear this pairing and wait for a fresh game invite.",
                        )
                        .clicked()
                    {
                        self.reset_pairing();
                    }
                }
            });

            {
                use p2_middleware::pairing_app::{lan_direct_active_pub, tunnel_health_alive};
                let transport_label = if lan_direct_active_pub() {
                    "Direct — same LAN (auto)"
                } else if tunnel_health_alive() {
                    "Steam invite — internet tunnel (auto)"
                } else if self.invite_seen || self.invite_negotiating {
                    "Steam invite (auto)"
                } else {
                    "Waiting for a game invite…"
                };
                ui.label(
                    RichText::new(format!("Transport: {transport_label}"))
                        .small()
                        .color(GRAY),
                );
            }
            ui.small(
                "In-game invites pair both players automatically — nothing \
                 to type. The status circle reacts to invites on its own. \
                 If pairing fails or you have no Steam sign-in, open \
                 “Advanced — manual pairing” below.",
            );

            let locked = self.pair_in_flight() || self.pair_connection_established();

            let expander =
            egui::CollapsingHeader::new(RichText::new("Advanced — manual pairing").color(
                if self.manual_expander_open { AMBER } else { Color32::from_rgb(90, 90, 90) }
            ))

            .open(Some(self.manual_expander_open))
            .show(ui, |ui| {
                ui.add_enabled_ui(!locked, |ui| {

                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.pair_role_host, true, "Host");
                        ui.selectable_value(&mut self.pair_role_host, false, "Joiner");
                        ui.separator();
                        ui.selectable_value(&mut self.pair_transport, 0, "LAN");
                        ui.selectable_value(&mut self.pair_transport, 1, "Internet");
                    });

                    if self.pair_transport == 2 {
                        self.pair_transport = 0;
                    }

                    self.pair_internet = self.pair_transport == 1;

                    match (self.pair_role_host, self.pair_internet) {
                        (true, true) => ui.small(
                            "Hosting over the Internet: this PC runs a small rendezvous \
                             relay while pairing. Give the joiner the address and code \
                             shown below.",
                        ),
                        (false, true) => ui.small(
                            "Joining over the Internet: enter the host's 6-digit code and \
                             the host's public ip:port (from the host screen), then press Pair.",
                        ),
                        (true, false) => ui.small(
                            "Hosting on your LAN: press Pair, then tell the other player \
                             the code shown below.",
                        ),
                        (false, false) => ui.small(
                            "Joining on your LAN: enter the code and the host PC's LAN IP \
                             (shown on the host's screen), then press Pair.",
                        ),
                    };

                    let joiner_inputs = !self.pair_role_host;
                    if joiner_inputs {
                        ui.horizontal(|ui| {
                            ui.label("Code:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.pair_code)
                                    .desired_width(110.0)
                                    .hint_text("6 digits"),
                            );
                        });
                        ui.horizontal(|ui| {
                            let (label, hint) = if self.pair_internet {
                                ("Host:", "203.0.113.10:27050")
                            } else {
                                ("Host PC LAN IP:", "192.168.1.50")
                            };
                            ui.label(label);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.pair_relay)
                                    .desired_width(200.0)
                                    .hint_text(hint),
                            );
                        });
                    }

                });

                ui.horizontal(|ui| {
                    if self.pair_in_flight() {
                        if ui.button("Cancel").clicked() {
                            if self.pair_busy {
                                self.cancel_pairing();
                            } else {

                                p2_middleware::pairing_app::cancel_invite_pairing();
                            }
                        }
                    } else if ui
                        .add_enabled(
                            !self.closing,
                            egui::Button::new(
                                if self.pair_role_host {
                                    "Pair — host"
                                } else {
                                    "Pair — join"
                                },
                            ),
                        )
                        .clicked()
                    {
                        self.start_pairing();
                    }
                });
            });

            if expander.header_response.clicked() {
                self.manual_expander_open = !self.manual_expander_open;
            }

            if self.pair_connection_established() && self.manual_expander_open {
                self.manual_expander_open = false;
            }

            if self.pair_role_host && self.manual_expander_open {
                ui.add_space(6.0);
                ui.horizontal(|ui| {

                    let state_color = if self.pair_busy {
                        AMBER
                    } else if self.pair_connection_established() {
                        GREEN
                    } else {
                        GRAY
                    };

                    ui.vertical(|ui| {
                        ui.label(RichText::new("Pairing code").small().color(GRAY));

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

                        if let Some(code) = &text {
                            if ui.small_button("Copy code").clicked() {
                                ui.ctx().copy_text(code.clone());
                                self.note("Pairing code copied.");
                            }
                        }
                    });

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

                ui.small(format!(
                    "Alias {} · peer {}",
                    summary.tunnel_alias, summary.wire_peer
                ));
            }
            });
        });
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

    let args_vec: Vec<String> = std::env::args().collect();
    if args_vec.len() > 1 {
        match args_vec[1].as_str() {
            "relay" => {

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

    let title = format!(
        "P2 middleware — {}",
        p2_bridge_core::build_identity_string()
    );
    eframe::run_native(
        title.as_str(),
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()

                .with_inner_size([920.0, 800.0])
                .with_min_inner_size([760.0, 560.0])
                .with_visible(!headless),
            renderer: eframe::Renderer::Glow,
            ..Default::default()
        },
        Box::new(move |cc| Ok(Box::new(App::new(cc, smoke, headless, ps3, router)))),
    )
}
