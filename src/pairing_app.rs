// =============================================================================
// /src/pairing_app.rs — GUI-facing pairing orchestration (app crate).
//
// REV 1. Runs SPAKE2 pairing (LAN TCP or Internet rendezvous relay) on a
// BACKGROUND THREAD so the egui UI never blocks, streaming human-readable
// progress through an mpsc channel — the exact pattern `discover()` /
// `self.discovery: Option<Receiver<..>>` already uses in main.rs.
//
// On success the outcome is merged into Settings (same discipline as
// pairing_cli::merge_into_settings: written through serde, never
// Settings::save(), because ps3_ip may legitimately be blank at pairing
// time and validate() would reject the half-configured file).
// =============================================================================

use p2_bridge_core::pairing::{
    self, PairingError, PairingOutcome, PAIRING_WINDOW_SECS,
};
use p2_bridge_core::steam_chat::{fetch_friends, FriendEntry, FetchFriendsError};
use std::net::Ipv4Addr;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

/// TEMPORARY ROOT-ONLY STEAM CM BYPASS (user-directed 2026-12-04).
///
/// The PS3's CM leg works on VPN networks because the tunnel setup installs
/// a journaled 162.254.192.0/19 route via the LAN router (specificity beats
/// the VPN default). The standalone friends-fetch CM dial has no such help
/// and dies in the VPN tunnel (documented Proton-exit behavior). When this
/// process runs AS ROOT, wrap the standalone attempt in the SAME journaled
/// ensure/remove pair tunnel_setup uses for the real tunnel — so pairing
/// gets a working CM path without permanent route surgery. NON-ROOT runs
/// are unaffected: the ensure call fails its privileged() check and we
/// simply fall through to the WebAPI fallback, exactly as before.
///
/// SAFETY CONTRACT (same as tunnel_setup's own): journal-after-effect,
/// teardown always removes exactly what was journalled, never a foreign or
/// manually-installed route. Transient state lives only in the STEAM_STATE
/// journal file, which the app's startup orphan recovery already knows how
/// to clean (main.rs calls remove_steam_bypass() on stale journals).
#[cfg(target_os = "linux")]
fn with_temporary_steam_bypass<F>(f: F)
where
    F: FnOnce() -> (),
{
    // Router + iface are needed by ensure_steam_bypass. Derive them the
    // same way the confirm flow does: the PS3's home network comes from the
    // loaded settings; fall back to the default route's gateway/device
    // from /proc/net/route (readable without extra privileges).
    let known = std::fs::read_to_string("/proc/net/route").ok().and_then(|text| {
        let mut best: Option<(u64, String, String)> = None;
        for line in text.lines().skip(1) {
            let col: Vec<&str> = line.split_whitespace().collect();
            if col.len() >= 8 && col[1] == "00000000" {
                let Ok(raw) = u32::from_str_radix(col[2], 16) else { continue };
                let gw = std::net::Ipv4Addr::from(raw.swap_bytes());
                if gw.is_unspecified() {
                    continue;
                }
                let Ok(metric) = col[7].parse::<u64>() else { continue };
                // VPN-INTERFACE EXCLUSION (fix, 2026-12-04): the field log
                // showed the wrapper deriving router 100.85.0.1 /
                // pvpnksintrf0 — the VPN's OWN default route — while the
                // real bypass route was already installed by the tunnel
                // setup. Routing Valve traffic "around the VPN" THROUGH the
                // VPN device is meaningless, and logging it as
                // route_already_present misleads diagnosis. Skip the common
                // tunnel-device families; if only they exist, we fall to
                // no_default_route and the pre-existing route keeps serving
                // the fetch untouched.
                let iface_lower = col[0].to_ascii_lowercase();
                if ["tun", "tap", "wg", "ppp", "pvpn"]
                    .iter()
                    .any(|p| iface_lower.starts_with(p))
                {
                    continue;
                }
                if best.as_ref().is_some_and(|(m, _, _)| metric >= *m) {
                    continue;
                }
                best = Some((metric, gw.to_string(), col[0].to_string()));
            }
        }
        best.map(|(_, gw, iface)| (gw, iface))
    });
    let Some((router, iface)) = known else {
        // No default route to bypass through — nothing sensible to install.
        p2_bridge_core::gateway::event(
            "friends_bypass_wrapper",
            serde_json::json!({
                "stage": "no_default_route",
                "note": "no LAN default route in /proc/net/route; fetch runs without bypass",
            }),
        );
        f();
        return;
    };
    // ensure: Ok(true) = we added it (must remove), Ok(false) = it already
    // existed (NOT ours — leave untouched), Err = unprivileged or failure.
    let added = match crate::tunnel_setup::ensure_steam_bypass(&router, &iface) {
        Ok(true) => {
            p2_bridge_core::gateway::event(
                "friends_bypass_wrapper",
                serde_json::json!({
                    "stage": "route_added",
                    "router": router,
                    "iface": iface,
                }),
            );
            true
        }
        Ok(false) => {
            p2_bridge_core::gateway::event(
                "friends_bypass_wrapper",
                serde_json::json!({
                    "stage": "route_already_present",
                    "router": router,
                    "iface": iface,
                    "note": "foreign or live-session route; untouched",
                }),
            );
            false
        }
        Err(e) => {
            p2_bridge_core::gateway::event(
                "friends_bypass_wrapper",
                serde_json::json!({
                    "stage": "ensure_failed",
                    "error": e,
                    "router": router,
                    "iface": iface,
                    "note": "non-root runs land here — expected, WebAPI rescues",
                }),
            );
            false
        }
    };
    f();
    if added {
        crate::tunnel_setup::remove_steam_bypass();
        p2_bridge_core::gateway::event(
            "friends_bypass_wrapper",
            serde_json::json!({"stage": "route_removed"}),
        );
    }
}

/// Windows: no route surgery exists for the Steam CM bypass (the Windows
/// host handles VPN differently and the fetch falls back to WebAPI there).
#[cfg(not(target_os = "linux"))]
fn with_temporary_steam_bypass<F>(f: F)
where
    F: FnOnce() -> (),
{
    f();
}

/// Where the peer should be found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    Lan,
    Internet,
    /// REV: SPAKE2 frames ride Steam friend chat between the two signed-in
    /// accounts. Requires a completed Steam sign-in on BOTH sides.
    Steam,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Host,
    Joiner,
}

/// A progress line or a terminal result, consumed by the GUI's poll().
#[derive(Debug)]
pub enum PairMsg {
    Progress(String),
    /// The host's 6-digit code, emitted as soon as it is generated.
    Code(String),
    Done(Result<PairingSummary, String>),
}

/// What the GUI needs after a successful pairing (PairingOutcome minus the
/// fields already merged into Settings).
#[derive(Debug)]
pub struct PairingSummary {
    pub role: Role,
    pub code: String,
    pub tag: String,
    pub wire_peer: String,
    pub tunnel_alias: String,
}

fn local_context(settings: &crate::config::Settings) -> (Ipv4Addr, u8) {
    // Stored prefix wins when valid; anything else (blank or fat-fingered
    // settings) falls back to a sane /24 so alias selection never derails.
    let prefix = match settings.prefix_len {
        p @ 8..=30 => p,
        _ => 24,
    };
    let pc = settings
        .pc_ip
        .trim()
        .parse::<Ipv4Addr>()
        .ok()
        .or_else(|| pairing::local_ipv4().ok())
        .expect("cannot determine local IPv4");
    (pc, prefix)
}

fn summarize(role: Role, code: String, o: &PairingOutcome) -> PairingSummary {
    PairingSummary {
        role,
        code,
        tag: o.pairing_tag.clone(),
        wire_peer: o.wire_peer.clone(),
        tunnel_alias: o.tunnel_alias.to_string(),
    }
}

/// Parse a SteamID64: decimal ("76561198…") or 0x-hex ("0x01100001000…").
/// Returns None for anything else (vanity names are NOT resolved — no
/// silent ambiguity about whom we just shared a key with).
fn parse_steamid(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    s.parse::<u64>().ok().filter(|v| *v > 76561190000000000)
}

fn describe_err(e: &PairingError) -> String {
    match e {
        PairingError::BadPassword => {
            "Wrong pairing code — the 6-digit codes did not match.".into()
        }
        PairingError::PeerUnreachable => {
            format!(
                "The other player did not connect within {PAIRING_WINDOW_SECS} s."
            )
        }
        PairingError::NotOnLan => {
            "That address is on your own LAN; use the Internet option or \
                 the direct LAN IP of the other PC."
                .into()
        }
        PairingError::Protocol(s) => match *s {
            "steam_logon_failed" => {
                "Steam declined the chat session. Sign out and back in (Steam section), then retry.".into()
            }
            "steam_not_friends" => {
                "Chat with that Steam account failed — you two must be Steam friends first.".into()
            }
            "steam_pairing_needs_public_endpoint" => {
                "The other side did not report a public address — the tunnel \
                 could not be composed. Both sides need their public IP known."
                    .into()
            }
            other => format!("Pairing protocol error: {other}"),
        },
        PairingError::Cancelled => "Pairing cancelled.".into(),
        PairingError::Io(e) => format!("Network error during pairing: {e}"),
    }
}

/// Convenience wrapper for the GUI: start the friends-list fetch on a
/// background thread (never the UI thread — a CM logon takes seconds)
/// and hand back a receiver carrying the resulting friend list (or the
/// error as a friendly one-liner). Mirrors the spawn pattern of
/// spawn_public_ip_lookup: fire once, drain in poll_pairing().
///
/// The GUI drops the receiver when it no longer needs the list (sign-out,
/// transport switch away from Steam) — the detached thread then finishes
/// quietly and its channel is garbage-collected.
pub fn start_fetch_friends(
    steam_auth: &p2_bridge_core::gateway::Authorization,
) -> Receiver<Result<Vec<FriendEntry>, String>> {
    // SINGLE-WORKER GUARD (fix #2, 2026-12-04): the log shows TWO identical
    // cascades racing ~6 ms apart — two full standalone CM attempts, two
    // WebAPI calls, two enrich passes. A process-wide atomic flag makes
    // double-spawning impossible from ANY caller: a second concurrent call
    // gets a closed (immediately-disconnected) channel, which the GUI's
    // drain reads as Disconnected — treated as "fetch ended, keep list as
    // is", never blocking the first worker's result.
    static FETCH_RUNNING: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    if FETCH_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        let (dummy_tx, dummy_rx) = std::sync::mpsc::channel();
        drop(dummy_tx);
        return dummy_rx;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    // Hardened hand-off (SECURITY REV 2026-12-04): the round-trip buffer
    // is wrapped in Zeroizing inside duplicate_hardened(), so BOTH tokens
    // (refresh + access) are wiped after deserialization — the old plain-
    // String buffer freed without erasure.
    let auth = steam_auth.duplicate_hardened();
    std::thread::spawn(move || {
        // Release the flag when this worker finishes (any outcome), so a
        // later fetch (e.g. re-entering the Steam toggle) can run again.
        struct Release<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _release = Release(&FETCH_RUNNING);
        if let Ok(bridge_rx) = p2_bridge_core::gateway::request_friends_via_bridge(500) {
            if let Ok(result) = bridge_rx.recv() {
                let _ = tx.send(result);
                return;
            }
        }
        // STANDALONE CM under the temporary root-only bypass (when this
        // process is privileged, the journaled 162.254.192.0/19 route
        // beats the VPN default for the duration of the attempt; non-root
        // runs fall straight through unchanged).
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let last_err = {
            let mut captured: Option<String> = None;
            with_temporary_steam_bypass(|| {
                match fetch_friends(&auth, cancel, 500) {
                    Ok(list) => {
                        let _ = tx.send(Ok(list));
                        captured = None;
                    }
                    Err(e) => captured = Some(describe_fetch_err(e)),
                }
            });
            match captured {
                Some(e) => e,
                None => return,
            }
        };
        match p2_bridge_core::steam_chat::fetch_friends_webapi(&auth, 500) {
            Ok(list) => {
                let _ = tx.send(Ok(list));
            }
            Err(_) => {
                // All three failed: report the standalone CM failure text —
                // the most diagnosable of the lot.
                let _ = tx.send(Err(last_err));
            }
        }
    });
    rx
}

fn describe_fetch_err(e: FetchFriendsError) -> String {
    match e {
        FetchFriendsError::LoginFailed(_) => {
            "Could not sign in to Steam for the friends list. When a VPN is \
             active, this needs the Steam bypass route — arm a PS3 tunnel \
             (green gateway) or turn the VPN off, then reopen the dropdown."
                .into()
        }
        FetchFriendsError::Timeout => {
            "Steam did not answer the friends-list request in time. If a VPN \
             is active, arm a PS3 tunnel (green gateway) or turn it off, \
             then retry."
                .into()
        }
        FetchFriendsError::Protocol(s) => format!("Friends-list reply was malformed: {s}"),
        FetchFriendsError::Io(e) => format!("Network error fetching the friends list: {e}"),
    }
}

/// Security policy requested explicitly: NO STALE KEYS. A failed or
/// cancelled attempt invalidates the previous [tunnel] section entirely —
/// whatever key sits in settings.toml afterwards is ALWAYS the product of a
/// completed handshake. (The previous file survives in settings.toml.bak
/// for disaster recovery, but the active config never reuses an old key.)
pub fn invalidate_tunnel_settings() -> Result<(), std::io::Error> {
    let mut settings = crate::config::Settings::load().unwrap_or_default();
    settings.tunnel = None;
    let path = crate::config::Settings::path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let bak = path.with_extension("toml.bak");
        let _ = std::fs::copy(&path, &bak);
    }
    let text = toml::to_string_pretty(&settings)
        .map_err(|_| std::io::Error::other("Could not encode settings"))?;
    std::fs::write(&path, text)?;
    Ok(())
}

/// Spawn the whole pairing flow. Fire-and-forget for the GUI thread.
pub fn start_pairing(
    role: Role,
    reach: Reach,
    code_input: Option<String>, // joiner only; host generates
    relay_addr: String,         // relay "ip:port" / host LAN IP / peer SteamID (Steam)
    public_hint: Option<String>, // own public wire endpoint "ip:port" (Internet/Steam)
    steam_auth: Option<p2_bridge_core::gateway::Authorization>, // own sign-in (Steam mode only)
    settings_snapshot: crate::config::Settings,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    tx: Sender<PairMsg>,
) {
    std::thread::spawn(move || {
        let tx_done = tx.clone();
        let run = move || -> Result<PairingSummary, String> {
            let (pc, prefix) = local_context(&settings_snapshot);
            let is_host = role == Role::Host;

            let code = match (&role, code_input) {
                (Role::Host, _) => {
                    let c = pairing::generate_code();
                    // The big code display consumes PairMsg::Code; a duplicate
                    // "Pairing code:" line in the log is noise, so none here.
                    tx.send(PairMsg::Code(c.clone())).ok();
                    c
                }
                (Role::Joiner, Some(c)) if c.len() == 6 && c.chars().all(|ch| ch.is_ascii_digit()) => c,
                (Role::Joiner, other) => {
                    return Err(format!(
                        "Enter the host's 6-digit code{}.",
                        other
                            .filter(|c| !c.is_empty())
                            .map_or(String::new(), |_| " (6 digits)".to_owned())
                    ));
                }
            };

            let outcome = match reach {
                Reach::Lan => {
                    if is_host {
                        tx.send(PairMsg::Progress(format!(
                            "Hosting on your LAN — waiting for the joiner ({} s window)…",
                            PAIRING_WINDOW_SECS
                        )))
                        .ok();
                        pairing::pair_host_with_code(pc, prefix, &code, Some(cancel.clone()))
                    } else {
                        // LAN join dials the host PC directly; the relay field
                        // doubles as "host IP" input on the GUI.
                        let host_ip: std::net::IpAddr = relay_addr
                            .trim()
                            .parse()
                            .map_err(|_| {
                                "Enter the host PC's LAN IP address (e.g. 192.168.1.50)."
                            })?;
                        tx.send(PairMsg::Progress(format!(
                            "Connecting to {host_ip} …"
                        )))
                        .ok();
                        pairing::pair_join_direct(host_ip, pc, prefix, &code)
                    }
                }
                Reach::Internet => {
                    if relay_addr.trim().is_empty() {
                        return Err("Set the rendezvous server address first.".into());
                    }
                    if is_host {
                        tx.send(PairMsg::Progress(format!(
                            "Registering with {relay_addr} — give the joiner the code ({PAIRING_WINDOW_SECS} s window)…"
                        )))
                        .ok();
                        pairing::pair_host_internet(&relay_addr, pc, prefix, &code, Some(cancel.clone()), public_hint)
                    } else {
                        tx.send(PairMsg::Progress(format!(
                            "Looking for the host via {relay_addr} …"
                        )))
                        .ok();
                        pairing::pair_join_internet(&relay_addr, pc, prefix, &code, Some(cancel.clone()))
                    }
                }
                Reach::Steam => {
                    // Preconditions: signed-in credential + a stated public
                    // endpoint (both sides — chat carries no observed
                    // address to fall back on).
                    let Some(auth) = &steam_auth else {
                        return Err("Sign in to Steam first (Steam account section).".into());
                    };
                    let Some(hint) = &public_hint else {
                        return Err(
                            "Public IP unknown — pairing over Steam needs it to build \
                             the tunnel address. Check your connection and retry."
                                .into(),
                        );
                    };
                    // Parse the peer SteamID: decimal ("7656119...") or
                    // 0x-prefixed hex. Host passes an empty field (the
                    // joiner's id is adopted from the first frame).
                    let peer_steamid: u64 = if relay_addr.trim().is_empty() {
                        if is_host {
                            0
                        } else {
                            return Err(
                                "Enter the host's SteamID (their Steam profile, e.g. \
                                 76561198…). Find it via Steam > Profile > Copy ID."
                                    .into(),
                            );
                        }
                    } else {
                        parse_steamid(relay_addr.trim())
                            .ok_or("That does not look like a SteamID (decimal or 0x… hex).")?
                    };
                    if is_host {
                        tx.send(PairMsg::Progress(format!(
                            "Chat session opening — waiting for the joiner ({} s window)…",
                            PAIRING_WINDOW_SECS
                        )))
                        .ok();
                        pairing::pair_host_steam(
                            auth,
                            peer_steamid,
                            pc,
                            prefix,
                            &code,
                            Some(hint.clone()),
                            Some(cancel.clone()),
                        )
                    } else {
                        tx.send(PairMsg::Progress(
                            "Sending the handshake to the host via Steam chat…".into(),
                        ))
                        .ok();
                        pairing::pair_join_steam(
                            auth,
                            peer_steamid,
                            pc,
                            prefix,
                            &code,
                            Some(hint.clone()),
                            Some(cancel.clone()),
                        )
                    }
                }
            };

            // LENIENT POLICY: a failed attempt KEEPS the previous tunnel
            // working. Invalidation happens only on the joiner's THIRD
            // consecutive failed attempt (tracked by the GUI, which knows
            // the role and reloads state) — see main.rs poll_pairing().
            let outcome = outcome.map_err(|e| describe_err(&e))?;

            // Merge + write BEFORE reporting success, so a failed write
            // surfaces as an error rather than a false "Paired!".
            merge_into_settings(&outcome, pc, prefix)
                .map_err(|e| format!("Paired, but settings could not be written: {e}"))?;

            // No extra log line here: the GUI already prints a friendly
            // success summary (alias + peer) from PairingSummary, and the
            // key tag is intentionally NOT displayed — it is a correlatable
            // identifier of this session's key and serves no purpose unless
            // two players compare it by voice, which they never asked for.
            Ok(summarize(role, code, &outcome))
        };

        let result = run();
        tx_done.send(PairMsg::Done(result)).ok();
    });
}

/// Same discipline as pairing_cli::merge_into_settings: direct serde TOML
/// write, backup first, never Settings::save() (ps3_ip may be blank).
fn merge_into_settings(
    outcome: &PairingOutcome,
    pc: Ipv4Addr,
    prefix: u8,
) -> Result<(), std::io::Error> {
    use crate::config::{PortBand, Settings, TunnelSettings};

    let mut settings = Settings::load().unwrap_or_default();

    settings.pc_ip = pc.to_string();
    settings.prefix_len = prefix;
    // Keep a stored router IP; fill only when none is recorded.
    if settings.router_ip.trim().is_empty() {
        if let Some(router) = pairing::default_gateway().ok() {
            settings.router_ip = router.to_string();
        }
    }

    settings.tunnel = Some(TunnelSettings {
        remote_ps3: outcome.tunnel_alias.to_string(),
        remote_port: outcome.remote_port,
        wire_port: 27050,
        wire_peer: outcome.wire_peer.clone(),
        key: outcome.key_b64.clone(),
        port_band: Some(PortBand {
            first: 61700,
            last: 61800,
        }),
        catch_all_port: Some(27051),
        advertised_port: outcome.advertised_port,
        stun_advertise: None,
    });

    let path = Settings::path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let bak = path.with_extension("toml.bak");
        let _ = std::fs::copy(&path, &bak);
    }
    let text = toml::to_string_pretty(&settings)
        .map_err(|_| std::io::Error::other("Could not encode settings"))?;
    // Non-sudo fix: after a sudo run the settings file can be root-owned;
    // go through the same permission-healing write Settings::save() uses.
    crate::config::write_settings_resilient(&path, &text)?;
    // Field-test tap: what actually landed in settings.toml. Non-secret
    // facts only — the key, the pairing code and the key tag NEVER appear.
    eprintln!(
        "{{\"event\":\"pairing_settings_written\",\"data\":{{\"path\":{:?},\"remote_ps3\":\"{}\",\"remote_port\":{},\"wire_port\":{},\"wire_peer\":\"{}\",\"port_band\":\"61700-61800\",\"catch_all_port\":27051,\"advertised_port\":{:?}}}}}",
        path.display(),
        outcome.tunnel_alias,
        outcome.remote_port,
        27050,
        outcome.wire_peer,
        outcome.advertised_port,
    );
    Ok(())
}
