use p2_bridge_core::pairing::{
    self, PairingError, PairingOutcome, PAIRING_WINDOW_SECS,
};
use p2_bridge_core::steam_chat::{fetch_friends, FriendEntry, FetchFriendsError};
use std::net::Ipv4Addr;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

fn host_addr_is_rfc1918(spec: &str) -> bool {
    spec.split(':')
        .next()
        .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
        .is_some_and(is_private_v4)
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

#[cfg(target_os = "linux")]
fn with_temporary_steam_bypass<F>(f: F)
where
    F: FnOnce() -> (),
{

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

#[cfg(not(target_os = "linux"))]
fn with_temporary_steam_bypass<F>(f: F)
where
    F: FnOnce() -> (),
{
    f();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    Lan,
    Internet,

    Steam,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Host,
    Joiner,
}

#[derive(Debug)]
pub enum PairMsg {
    Progress(String),

    Code(String),
    Done(Result<PairingSummary, String>),

    Invite(InvitePhase),
}

#[derive(Debug, Clone)]
pub enum InvitePhase {

    Detected(Option<String>),

    Negotiating,

    Expired,

    SkippedLive,
}

#[derive(Debug)]
pub struct PairingSummary {
    pub role: Role,
    pub code: String,
    pub tag: String,
    pub wire_peer: String,
    pub tunnel_alias: String,
}

fn local_context(settings: &crate::config::Settings) -> (Ipv4Addr, u8) {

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

static TUNNEL_LIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

static INVITE_AUTH: std::sync::Mutex<Option<p2_bridge_core::gateway::Authorization>> =
    std::sync::Mutex::new(None);
static INVITE_HINT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn set_tunnel_live(live: bool) {
    TUNNEL_LIVE.store(live, std::sync::atomic::Ordering::Release);
}

pub fn tunnel_health_alive() -> bool {
    TUNNEL_LIVE.load(std::sync::atomic::Ordering::Acquire)
}

static LAN_DIRECT_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

static PEER_LAN_CANDIDATE: std::sync::Mutex<Option<std::net::Ipv4Addr>> =
    std::sync::Mutex::new(None);

pub fn note_peer_lan_candidate(ip: Option<std::net::Ipv4Addr>) {
    let Ok(mut cell) = PEER_LAN_CANDIDATE.lock() else { return };
    *cell = ip;
}

fn peer_lan_in_our_subnet() -> bool {
    let Ok(cell) = PEER_LAN_CANDIDATE.lock() else { return false };
    let Some(candidate) = *cell else { return false };
    let Some(settings) = current_merged_settings() else {
        return false;
    };
    let (pc, prefix) = local_context(&settings);
    same_subnet_prefix(candidate, pc, prefix)
}

fn same_subnet_prefix(a: std::net::Ipv4Addr, b: std::net::Ipv4Addr, prefix: u8) -> bool {
    if !a.is_private() || !b.is_private() {
        return false;
    }
    let prefix = prefix.min(31) as u32;
    let mask = u32::MAX << (32 - prefix);
    (u32::from(a) & mask) == (u32::from(b) & mask)
}

static INVITE_CANCEL: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

static INVITE_CANCEL_ARC: std::sync::Mutex<Option<Arc<std::sync::atomic::AtomicBool>>> =
    std::sync::Mutex::new(None);

pub fn cancel_invite_pairing() {

    if let Ok(guard) = INVITE_CANCEL_ARC.lock() {
        if let Some(arc) = guard.as_ref() {
            arc.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    INVITE_CANCEL.store(true, std::sync::atomic::Ordering::Release);
}

pub fn publish_invite_cancel_arc(arc: Option<Arc<std::sync::atomic::AtomicBool>>) {
    if let Ok(mut cell) = INVITE_CANCEL_ARC.lock() {
        *cell = arc;
    }
}

fn invite_cancelled() -> bool {
    INVITE_CANCEL.load(std::sync::atomic::Ordering::Acquire)
}

static CONSOLES_CONNECTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_consoles_connected(active: bool) {
    CONSOLES_CONNECTED.store(active, std::sync::atomic::Ordering::Release);
}

pub fn consoles_connected_pub() -> bool {
    CONSOLES_CONNECTED.load(std::sync::atomic::Ordering::Acquire)
}

pub fn set_lan_direct(active: bool) {
    LAN_DIRECT_ACTIVE.store(active, std::sync::atomic::Ordering::Release);
}

fn lan_direct_active() -> bool {
    LAN_DIRECT_ACTIVE.load(std::sync::atomic::Ordering::Acquire)
}

pub fn lan_direct_active_pub() -> bool {
    lan_direct_active()
}

pub fn set_invite_auto_auth(auth: Option<p2_bridge_core::gateway::Authorization>) {

    let mut cell = INVITE_AUTH
        .lock()
        .unwrap_or_else(|p| {
            let mut guard = p.into_inner();
            *guard = None;
            guard
        });
    match auth {
        Some(a) => *cell = Some(a.duplicate_hardened()),
        None => *cell = None,
    }
}

pub fn set_invite_auto_hint(hint: Option<String>) {
    let mut cell = INVITE_HINT.lock().unwrap_or_else(|p| p.into_inner());
    *cell = hint;
}

fn invite_auto_auth() -> Option<p2_bridge_core::gateway::Authorization> {
    INVITE_AUTH
        .lock()
        .ok()?
        .as_ref()
        .map(|a| a.duplicate_hardened())
}

fn invite_auto_hint() -> Option<String> {
    INVITE_HINT.lock().ok()?.clone()
}

pub fn start_invite_auto_pairing(
    settings_snapshot: crate::config::Settings,
) -> Receiver<PairMsg> {
    static INVITE_WORKER_RUNNING: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    let (tx, rx) = std::sync::mpsc::channel();
    if INVITE_WORKER_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {

        return rx;
    }
    std::thread::spawn(move || {
        struct Release<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _release = Release(&INVITE_WORKER_RUNNING);

        const HOLD_TICKS_MAX: u32 = 240;

        'cycle: loop {
        let mut held_ticks: u32 = 0;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(750));

            if p2_bridge_core::invite_pairing::pending().is_none() {
                held_ticks = 0;
                continue;
            }

            if tunnel_health_alive() || lan_direct_active() || peer_lan_in_our_subnet() {
                let _ = p2_bridge_core::invite_pairing::consume_pending();
                let _ = p2_bridge_core::gateway::event(
                    "invite_pairing_skipped",
                    serde_json::json!({
                        "reason": if tunnel_health_alive() {
                            "tunnel_live"
                        } else if lan_direct_active() {
                            "lan_direct_session"
                        } else {
                            "peer_lan_candidate_in_our_subnet"
                        },
                    }),
                );
                tx.send(PairMsg::Progress(
                    "Tunnel already established — invite needs no new pairing.".into(),
                ))
                .ok();
                tx.send(PairMsg::Invite(InvitePhase::SkippedLive)).ok();
                continue;
            }

            let blocked_reason: Option<&str> = if invite_auto_auth().is_none() {
                Some("no_steam_sign_in")
            } else if invite_auto_hint().is_none() {
                Some("no_public_endpoint_hint")
            } else {
                None
            };
            let Some(reason) = blocked_reason else {

                break;
            };

            held_ticks += 1;
            if held_ticks >= HOLD_TICKS_MAX {

                let _ = p2_bridge_core::invite_pairing::consume_pending();

                let _ = p2_bridge_core::gateway::event(
                    "invite_pairing_expired",
                    serde_json::json!({"reason": reason}),
                );
                tx.send(PairMsg::Progress(
                    "The game invite expired before this PC was ready \
                     (Steam sign-in / public IP missing). Ask your friend to \
                     send the invite again."
                        .into(),
                ))
                .ok();
                tx.send(PairMsg::Invite(InvitePhase::Expired)).ok();
                continue 'cycle;
            }
            let _ = p2_bridge_core::gateway::event(
                "invite_pairing_worker_blocked",
                serde_json::json!({
                    "reason": reason,
                    "held_seconds": held_ticks * 750 / 1000,
                }),
            );
            tx.send(PairMsg::Invite(InvitePhase::Detected(Some(if reason
                == "no_steam_sign_in"
            {
                "sign in to Steam".to_string()
            } else {
                "public IP unknown".to_string()
            }))))
            .ok();
            tx.send(PairMsg::Progress(if reason == "no_steam_sign_in" {
                "Steam invite detected — sign in to Steam to pair automatically.".into()
            } else {
                "Steam invite detected — public IP unknown, cannot pair yet.".into()
            }))
            .ok();

        }

        let Some(auth) = invite_auto_auth() else { continue };
        let Some(hint) = invite_auto_hint() else { continue };
        let Some((is_host, lobby)) = p2_bridge_core::invite_pairing::pending() else {
            continue;
        };

        let live_settings = current_merged_settings().unwrap_or_else(|| settings_snapshot.clone());
        let (pc, prefix) = local_context(&live_settings);
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));

        if invite_cancelled() {
            cancel.store(true, std::sync::atomic::Ordering::Release);
        }
        INVITE_CANCEL.store(false, std::sync::atomic::Ordering::Release);
        publish_invite_cancel_arc(Some(cancel.clone()));
        let role_name = if is_host { "host" } else { "joiner" };

        let _ = p2_bridge_core::gateway::event(
            "invite_pairing_worker_claim",
            serde_json::json!({
                "tunnel_claimed": crate::tunnel_claim::claimed(),
            }),
        );
        let _ = p2_bridge_core::gateway::event(
            "invite_pairing_worker_start",
            serde_json::json!({
                "role": role_name,
                "lobby": lobby,
                "hint": hint,
                "pc": pc.to_string(),
                "prefix": prefix,
            }),
        );
        tx.send(PairMsg::Progress(format!(
            "Game invite detected — pairing automatically over Steam ({role_name})…"
        )))
        .ok();
        tx.send(PairMsg::Invite(InvitePhase::Negotiating)).ok();

        let outcome: Result<PairingOutcome, PairingError> = if is_host {
            p2_bridge_core::invite_pairing::host_pair(
                &auth, pc, prefix, Some(hint.clone()), Some(cancel),
            )
        } else {
            p2_bridge_core::invite_pairing::joiner_pair(
                &auth, pc, prefix, Some(hint.clone()), Some(cancel),
            )
        };

        publish_invite_cancel_arc(None);

        match outcome {
            Ok(o) => {
                let _ = p2_bridge_core::gateway::event(
                    "invite_pairing_worker_ok",
                    serde_json::json!({
                        "role": role_name,
                        "wire_peer": o.wire_peer,
                        "alias": o.tunnel_alias.to_string(),
                    }),
                );
                match merge_into_settings(&o, pc, prefix) {
                    Ok(()) => {
                        tx.send(PairMsg::Done(Ok(PairingSummary {
                            role: if is_host { Role::Host } else { Role::Joiner },
                            code: String::new(),
                            tag: o.pairing_tag.clone(),
                            wire_peer: o.wire_peer.clone(),
                            tunnel_alias: o.tunnel_alias.to_string(),
                        })))
                        .ok();
                    }
                    Err(e) => {
                        tx.send(PairMsg::Done(Err(format!(
                            "Invite pairing succeeded, but settings could not be written: {e}"
                        ))))
                        .ok();
                    }
                }
            }
            Err(e) => {
                let _ = p2_bridge_core::gateway::event(
                    "invite_pairing_worker_failed",
                    serde_json::json!({
                        "role": role_name,
                        "human": describe_err(&e),
                        "error_debug": format!("{:?}", e),
                    }),
                );
                tx.send(PairMsg::Done(Err(describe_err(&e)))).ok();
            }
        }
        }

    });
    rx
}

pub fn start_fetch_friends(
    steam_auth: &p2_bridge_core::gateway::Authorization,
) -> Receiver<Result<Vec<FriendEntry>, String>> {

    static FETCH_RUNNING: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    if FETCH_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        let (dummy_tx, dummy_rx) = std::sync::mpsc::channel();
        drop(dummy_tx);
        return dummy_rx;
    }
    let (tx, rx) = std::sync::mpsc::channel();

    let auth = steam_auth.duplicate_hardened();
    std::thread::spawn(move || {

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

pub fn invalidate_tunnel_settings() -> Result<(), std::io::Error> {
    let mut settings = current_merged_settings()
        .or_else(|| crate::config::Settings::load().ok())
        .unwrap_or_default();
    settings.tunnel = None;

    publish_merged_settings(settings);
    Ok(())
}

pub fn start_pairing(
    role: Role,
    reach: Reach,
    code_input: Option<String>,
    relay_addr: String,
    public_hint: Option<String>,
    steam_auth: Option<p2_bridge_core::gateway::Authorization>,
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

                        let lan_hint = host_addr_is_rfc1918(&relay_addr);
                        let result =
                            pairing::pair_join_internet(&relay_addr, pc, prefix, &code, Some(cancel.clone()));
                        if lan_hint && result.is_err() {
                            return Err(concat!(
                                "Could not reach the host via the relay. ",
                                "That address looks like a LAN address — use ",
                                "the LAN option (enter the host PC's LAN IP) ",
                                "for same-network pairing."
                            ).into());
                        }
                        result
                    }
                }
                Reach::Steam => {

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

            let outcome = outcome.map_err(|e| describe_err(&e))?;

            merge_into_settings(&outcome, pc, prefix)
                .map_err(|e| format!("Paired, but settings could not be written: {e}"))?;

            Ok(summarize(role, code, &outcome))
        };

        let result = run();
        tx_done.send(PairMsg::Done(result)).ok();
    });
}

static MERGED_SETTINGS: std::sync::Mutex<Option<crate::config::Settings>> =
    std::sync::Mutex::new(None);

pub fn current_merged_settings() -> Option<crate::config::Settings> {
    MERGED_SETTINGS.lock().ok()?.clone()
}

fn publish_merged_settings(settings: crate::config::Settings) {
    if let Ok(mut cell) = MERGED_SETTINGS.lock() {
        *cell = Some(settings);
    }
}

pub fn publish_current_settings(settings: crate::config::Settings) {
    publish_merged_settings(settings);
}

fn merge_into_settings(
    outcome: &PairingOutcome,
    pc: Ipv4Addr,
    prefix: u8,
) -> Result<(), std::io::Error> {
    use crate::config::{PortBand, Settings, TunnelSettings};

    let mut settings = current_merged_settings()
        .or_else(|| Settings::load().ok())
        .unwrap_or_default();

    settings.pc_ip = pc.to_string();
    settings.prefix_len = prefix;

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

    publish_merged_settings(settings.clone());

    eprintln!(
        "{{\"event\":\"pairing_settings_merged_in_memory\",\"data\":{{\"remote_ps3\":\"{}\",\"remote_port\":{},\"wire_port\":{},\"wire_peer\":\"{}\",\"port_band\":\"61700-61800\",\"catch_all_port\":27051,\"advertised_port\":{:?}}}}}",
        outcome.tunnel_alias,
        outcome.remote_port,
        27050,
        outcome.wire_peer,
        outcome.advertised_port,
    );
    Ok(())
}
