use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::pairing::{PairingOutcome, PairResult};

pub const APP_PORTAL2: u64 = 620;

struct Pending {
    lobby: u64,

    is_host: bool,

    peer_steamid: u64,

    #[allow(dead_code)]
    created: Instant,

    seq: u64,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

static LOBBY_OWNER: Mutex<Option<(u64, u64)>> = Mutex::new(None);

static DEFERRED_JOIN: Mutex<Option<(u64, Instant)>> = Mutex::new(None);

const DEFERRED_JOIN_TTL: Duration = Duration::from_secs(30);

pub fn room_from_invite(lobby_steamid: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"p2-invite-v1:");
    h.update(lobby_steamid.to_le_bytes());
    h.finalize().into()
}

pub fn password_from_invite(lobby_steamid: u64) -> String {
    let mut h = Sha256::new();
    h.update(b"p2-invite-pass:");
    h.update(lobby_steamid.to_le_bytes());
    hex(&h.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn observe(decoded: &Value, direction: &str) -> Option<&'static str> {
    let kind = decoded["summary"]["kind"].as_str()?;
    let app_id = decoded["summary"]["app_id"].as_u64().unwrap_or(0);
    let lobby = decoded["summary"]["steam_id_lobby"].as_u64()?;

    if matches!(
        kind,
        "user_left_lobby" | "leave_lobby" | "leave_lobby_response"
    ) {
        observe_teardown(lobby);
        return None;
    }

    if app_id != APP_PORTAL2 {
        return None;
    }

    if kind == "lobby_data_push" {
        if let Some(owner) = decoded["summary"]["steam_id_owner"].as_u64() {
            let _ = LOBBY_OWNER.lock().map(|mut o| *o = Some((lobby, owner)));

            let deferred_now = DEFERRED_JOIN
                .lock()
                .ok()
                .and_then(|mut d| {
                    let expired = d
                        .as_ref()
                        .is_some_and(|(_, t)| t.elapsed() >= DEFERRED_JOIN_TTL);
                    if expired {
                        *d = None;
                    }

                    match d.as_ref() {
                        Some((l, _)) if *l == lobby => d.take(),
                        _ => None,
                    }
                });
            if let Some((deferred_lobby, _)) = deferred_now {

                if let Some(role) = arm_pending(deferred_lobby, false, owner) {
                    return Some(role);
                }
            }
        }
        return None;
    }

    let (role, peer_steamid): (&str, u64) =
        if kind == "invite_to_lobby" && direction == "client" {
            (
                "host",
                decoded["summary"]["steam_id_user_invited"]
                    .as_u64()
                    .unwrap_or(0),
            )
        } else if kind == "join_lobby_request" && direction == "client" {
            let owner = LOBBY_OWNER
                .lock()
                .ok()
                .and_then(|o| o.filter(|(l, _)| *l == lobby).map(|(_, owner)| owner));
            let Some(owner) = owner else {

                let mut d = DEFERRED_JOIN.lock().ok()?;
                match d.as_ref() {
                    Some((l, _)) if *l == lobby => {}
                    _ => *d = Some((lobby, Instant::now())),
                }
                return None;
            };
            ("joiner", owner)
        } else {

            return None;
        };

    arm_pending(lobby, role == "host", peer_steamid).map(|_| role)
}

fn arm_pending(lobby: u64, is_host: bool, peer_steamid: u64) -> Option<&'static str> {
    let role = if is_host { "host" } else { "joiner" };
    let mut slot = PENDING.lock().ok()?;
    if let Some(p) = slot.as_ref() {

        if p.lobby == lobby {
            return None;
        }
    }
    let seq = slot.as_ref().map(|p| p.seq + 1).unwrap_or(1);
    *slot = Some(Pending {
        lobby,
        is_host,
        peer_steamid,
        created: Instant::now(),
        seq,
    });
    crate::gateway::event("invite_pairing_trigger", json!({
        "role": role,
        "lobby": lobby,
        "peer_steamid": peer_steamid,
        "seq": seq,
    }));
    Some(role)
}

pub fn observe_teardown(lobby: u64) {

    if let Ok(mut d) = DEFERRED_JOIN.lock() {
        if d.as_ref().map(|(l, _)| *l == lobby).unwrap_or(false) {
            *d = None;
        }
    }
    if let Ok(mut slot) = PENDING.lock() {
        if slot.as_ref().map(|p| p.lobby == lobby).unwrap_or(false) {
            *slot = None;
            crate::gateway::event("invite_pairing_cancelled", json!({ "lobby": lobby }));
        }
    }
}

pub fn mirror_pending(is_host: bool, lobby: u64, peer_steamid: u64) {
    let Ok(mut slot) = PENDING.lock() else { return };
    if let Some(p) = slot.as_ref() {
        if p.lobby == lobby {
            return;
        }
    }
    let seq = slot.as_ref().map(|p| p.seq + 1).unwrap_or(1);
    *slot = Some(Pending {
        lobby,
        is_host,
        peer_steamid,
        created: Instant::now(),
        seq,
    });
    crate::gateway::event("invite_pairing_mirror", json!({
        "role": if is_host { "host" } else { "joiner" },
        "lobby": lobby,
        "peer_steamid": peer_steamid,
        "seq": seq,
    }));
}

pub fn mirror_teardown(lobby: u64) {
    observe_teardown(lobby);
}

pub fn pending() -> Option<(bool, u64)> {
    PENDING
        .lock()
        .ok()?
        .as_ref()
        .map(|p| (p.is_host, p.lobby))
}

pub fn consume_pending() -> Option<(bool, u64)> {
    PENDING.lock().ok()?.take().map(|p| (p.is_host, p.lobby))
}

pub fn host_pair(
    auth: &crate::gateway::Authorization,
    pc_ip: std::net::Ipv4Addr,
    prefix_len: u8,
    public_hint: Option<String>,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> PairResult<PairingOutcome> {
    let (lobby, peer) = {
        let slot = PENDING.lock().map_err(|_| crate::pairing::PairingError::Protocol("slot_poisoned"))?;
        let p = slot.as_ref().filter(|p| p.is_host).ok_or(crate::pairing::PairingError::Protocol("no_pending_host_invite"))?;
        (p.lobby, p.peer_steamid)
    };
    if peer == 0 {
        return Err(crate::pairing::PairingError::Protocol("invite_had_no_peer_steamid"));
    }
    let password = password_from_invite(lobby);
    let out = crate::pairing::pair_host_steam(
        auth, peer, pc_ip, prefix_len, &password, public_hint, cancel,
    );
    let _ = PENDING.lock().map(|mut s| *s = None);
    out
}

pub fn joiner_pair(
    auth: &crate::gateway::Authorization,
    pc_ip: std::net::Ipv4Addr,
    prefix_len: u8,
    public_hint: Option<String>,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> PairResult<PairingOutcome> {
    let (lobby, peer) = {
        let slot = PENDING.lock().map_err(|_| crate::pairing::PairingError::Protocol("slot_poisoned"))?;
        let p = slot.as_ref().filter(|p| !p.is_host).ok_or(crate::pairing::PairingError::Protocol("no_pending_joiner_invite"))?;
        (p.lobby, p.peer_steamid)
    };
    if peer == 0 {
        return Err(crate::pairing::PairingError::Protocol("lobby_owner_unknown"));
    }
    let password = password_from_invite(lobby);
    let out = crate::pairing::pair_join_steam(
        auth, peer, pc_ip, prefix_len, &password, public_hint, cancel,
    );
    let _ = PENDING.lock().map(|mut s| *s = None);
    out
}

pub fn pending_password() -> Option<String> {
    PENDING
        .lock()
        .ok()?
        .as_ref()
        .map(|p| password_from_invite(p.lobby))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn clear() {
        *PENDING.lock().unwrap() = None;
        *DEFERRED_JOIN.lock().unwrap() = None;
        *LOBBY_OWNER.lock().unwrap() = None;
    }

    fn locked() -> std::sync::MutexGuard<'static, ()> {
        match TEST_LOCK.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn invite_event(app: u64, lobby: u64) -> Value {
        json!({
            "emsg": 6621,
            "bytes": 52,
            "summary": { "kind": "invite_to_lobby", "app_id": app,
                         "steam_id_lobby": lobby, "steam_id_user_invited": 42 },
        })
    }

    fn lobby_data_event(lobby: u64, owner: u64) -> Value {
        json!({
            "emsg": 6612,
            "summary": { "kind": "lobby_data_push", "app_id": APP_PORTAL2,
                         "steam_id_lobby": lobby, "steam_id_owner": owner,
                         "member_count": 1 },
        })
    }

    #[test]
    fn room_and_password_are_deterministic_and_domain_separated() {
        assert_eq!(room_from_invite(7), room_from_invite(7));
        assert_ne!(room_from_invite(7), room_from_invite(8));
        assert_ne!(room_from_invite(7), crate::rendezvous::room_from_code("000000"));
        let pw = password_from_invite(7);
        assert_eq!(pw.len(), 64);
        assert!(pw.chars().all(|c| c.is_ascii_hexdigit()));

        assert_ne!(pw, hex(&room_from_invite(7)));

        assert_eq!(password_from_invite(7), password_from_invite(7));
    }

    #[test]
    fn host_triggers_on_outbound_6621_only() {
        let _guard = locked();
        clear();
        let ev = invite_event(APP_PORTAL2, 1234);
        assert_eq!(observe(&ev, "client").unwrap(), "host");
        assert_eq!(pending().unwrap(), (true, 1234));

        assert!(observe(&ev, "client").is_none());

        assert!(observe(&invite_event(621, 1234), "client").is_none());
        assert_eq!(pending().unwrap(), (true, 1234));

        assert!(observe(&ev, "server").is_none());
        assert_eq!(pending().unwrap(), (true, 1234));
        clear();
        assert!(pending().is_none());
    }

    #[test]
    fn joiner_triggers_on_outbound_6603() {
        let _guard = locked();
        clear();

        let _ = observe(&lobby_data_event(77, 4242), "server");

        let _ = observe(&lobby_data_event(88, 5555), "server");

        let _ = observe(&lobby_data_event(77, 4242), "server");
        let ev = json!({
            "summary": { "kind": "join_lobby_request", "app_id": APP_PORTAL2,
                         "steam_id_lobby": 77 },
        });
        assert_eq!(observe(&ev, "client").unwrap(), "joiner");
        assert_eq!(pending().unwrap(), (false, 77));

        let resp = json!({ "summary": { "kind": "join_lobby_response",
            "app_id": APP_PORTAL2, "steam_id_lobby": 77 } });
        assert!(observe(&resp, "server").is_none());
        clear();
    }

    #[test]
    fn joiner_without_owner_defers_then_arms_on_6612() {

        let _guard = locked();
        clear();
        let ev = json!({
            "summary": { "kind": "join_lobby_request", "app_id": APP_PORTAL2,
                         "steam_id_lobby": 555 },
        });

        assert!(observe(&ev, "client").is_none());
        assert!(pending().is_none());

        assert!(observe(&ev, "client").is_none());
        assert!(pending().is_none());

        assert_eq!(
            observe(&lobby_data_event(555, 999), "server").unwrap(),
            "joiner"
        );
        assert_eq!(pending().unwrap(), (false, 555));
        clear();
    }

    #[test]
    fn deferred_join_dissolved_by_teardown() {

        let _guard = locked();
        clear();
        let ev = json!({
            "summary": { "kind": "join_lobby_request", "app_id": APP_PORTAL2,
                         "steam_id_lobby": 606 },
        });
        assert!(observe(&ev, "client").is_none());
        observe_teardown(606);

        assert!(observe(&lobby_data_event(606, 777), "server").is_none());
        assert!(pending().is_none());
        clear();
    }

    #[test]
    fn deferred_join_ignores_other_lobby_6612() {

        let _guard = locked();
        clear();
        let ev = json!({
            "summary": { "kind": "join_lobby_request", "app_id": APP_PORTAL2,
                         "steam_id_lobby": 808 },
        });
        assert!(observe(&ev, "client").is_none());
        assert!(observe(&lobby_data_event(999, 111), "server").is_none());
        assert!(pending().is_none());

        assert_eq!(
            observe(&lobby_data_event(808, 222), "server").unwrap(),
            "joiner"
        );
        assert_eq!(pending().unwrap(), (false, 808));
        clear();
    }

    #[test]
    fn teardown_clears_slot_without_panicking() {
        let _guard = locked();
        clear();
        observe(&invite_event(APP_PORTAL2, 99), "client");
        observe_teardown(99);
        assert!(pending().is_none());

        observe_teardown(999);
    }

    #[test]
    fn leave_event_via_observe_dissolves_pending_slot() {

        let _guard = locked();
        clear();
        observe(&invite_event(APP_PORTAL2, 707), "client");
        assert!(pending().is_some());
        let leave = json!({
            "summary": { "kind": "leave_lobby",
                         "steam_id_lobby": 707,
                         "field1_varint": 1260 },
        });

        assert!(observe(&leave, "client").is_none());
        assert!(pending().is_none(), "leave must dissolve the pending slot");
        clear();
    }

    #[test]
    fn lobby_data_push_alone_never_triggers_pairing() {

        let _guard = locked();
        clear();
        assert!(observe(&lobby_data_event(1234, 42), "server").is_none());
        assert!(observe(&lobby_data_event(1234, 42), "client").is_none());
        assert!(pending().is_none());
        clear();
    }

    #[test]
    fn pending_password_reflects_current_lobby() {
        let _guard = locked();
        clear();
        assert!(pending_password().is_none());
        observe(&invite_event(APP_PORTAL2, 31337), "client");
        assert_eq!(
            pending_password().unwrap(),
            password_from_invite(31337)
        );
        clear();
        assert!(pending_password().is_none());
    }
}
