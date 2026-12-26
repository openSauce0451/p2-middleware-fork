use crate::gateway::event;
use serde_json::json;
use std::net::Ipv4Addr;

const MAX_TOKENS: usize = 8;

const MIN_TOKEN: usize = 9;
const MAX_TOKEN_LEN: usize = 21;

fn scan_ipv4_port_tokens(message: &[u8]) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    let mut run: Vec<u8> = Vec::with_capacity(MAX_TOKEN_LEN);

    for &b in message.iter().chain(std::iter::once(&0u8)) {
        if (0x21..=0x7e).contains(&b) && run.len() < MAX_TOKEN_LEN {
            run.push(b);
            continue;
        }
        if run.len() >= MIN_TOKEN && candidates.len() < MAX_TOKENS {
            if let Some(token) = parse_ipv4_port(&run) {
                if !candidates.contains(&token) {
                    candidates.push(token);
                }
            }
        }
        run.clear();
    }
    candidates
}

fn token_is_private(token: &str) -> bool {
    let Some((ip, _)) = token.rsplit_once(':') else {
        return false;
    };
    ip.parse::<Ipv4Addr>()
        .is_ok_and(|ip| ip.is_private() || ip.is_loopback())
}

pub fn observe_gameserver(direction: &str, message: &[u8]) {
    let candidates = scan_ipv4_port_tokens(message);
    if !candidates.is_empty() {
        event(
            "lobby_gameserver_address",
            json!({
                "direction": direction,
                "emsg": 6613,
                "candidates": candidates,
                "note": "observational only; no bytes altered",
            }),
        );
    }
}

pub fn observe_host_advertisement(message: &[u8]) {
    let privates: Vec<String> = scan_ipv4_port_tokens(message)
        .into_iter()
        .filter(|t| token_is_private(&t))
        .collect();
    if !privates.is_empty() {
        event(
            "lobby_gameserver_unroutable_host",
            json!({
                "emsg": 6614,
                "private_candidates": privates,
                "expectation": "console dials an unroutable LAN tuple; connect timeout, P2P session death, lobby kick",
                "note": "observational only; no bytes altered; fix is on the HOST side (middleware + gameserver proxy)",
            }),
        );
    }
}

fn parse_ipv4_port(token: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(token).ok()?;
    let (ip, port) = text.rsplit_once(':')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(format!("{ip}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_shapes() {
        assert_eq!(
            parse_ipv4_port(b"192.168.0.242:27015").as_deref(),
            Some("192.168.0.242:27015")
        );
        assert_eq!(
            parse_ipv4_port(b"68.142.83.180:4380").as_deref(),
            Some("68.142.83.180:4380")
        );
    }

    #[test]
    fn rejects_invalid_shapes() {
        assert!(parse_ipv4_port(b"not-an-address").is_none());
        assert!(parse_ipv4_port(b"192.168.0.242:0").is_none());
        assert!(parse_ipv4_port(b"999.999.999.999:27015").is_none());
        assert!(parse_ipv4_port(b"192.168.0.242").is_none());
    }

    #[test]
    fn private_token_classification() {

        assert!(token_is_private("192.168.0.242:27015"));
        assert!(token_is_private("10.0.0.182:61795"));
        assert!(token_is_private("127.0.0.1:27015"));
        assert!(!token_is_private("159.26.104.9:27016"));
        assert!(!token_is_private("68.142.83.180:3478"));

        assert!(!token_is_private("nope"));
        assert!(!token_is_private("192.168.0.242"));
    }

    #[test]
    fn host_advertisement_scan_extracts_private_candidates() {

        let blob = b"\x00\x00SysSession::OnUpdate\x00adrlocal\x00192.168.0.242:27015\x00stun\x068.142.83.180:3478\x00";
        let privates: Vec<String> = scan_ipv4_port_tokens(blob)
            .into_iter()
            .filter(|t| token_is_private(&t))
            .collect();
        assert_eq!(privates, vec!["192.168.0.242:27015".to_string()]);
    }
}


use std::sync::Mutex;

static LAST_MAP: Mutex<Option<String>> = Mutex::new(None);

fn extract_map(message: &[u8]) -> Option<String> {
    let mut prev: &[u8] = &[];
    for run in message.split(|b| *b == 0) {
        if !run.is_empty() && run.iter().all(|b| (0x20..=0x7e).contains(b)) {
            if prev == b"map" {
                return std::str::from_utf8(run).ok().map(str::to_string);
            }
            prev = run;
        } else {
            prev = &[];
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapTransition {
    EnterWall5,
    ExitWall5,
}

pub fn observe_map_edge(message: &[u8]) -> Option<MapTransition> {
    let map = extract_map(message)?;
    let mut slot = LAST_MAP.lock().ok()?;
    let prev = slot.clone();
    *slot = Some(map.clone());
    match prev.as_deref() {
        Some("mp_coop_wall_5") if map == "mp_coop_start" => {
            event("lobby_map_transition", json!({"from": "mp_coop_wall_5", "to": "mp_coop_start"}));
            Some(MapTransition::ExitWall5)
        }
        p if map == "mp_coop_wall_5" && p != Some("mp_coop_wall_5") => {
            event("lobby_map_transition", json!({"to": "mp_coop_wall_5"}));
            Some(MapTransition::EnterWall5)
        }
        _ => None,
    }
}

pub fn observe_map_update(message: &[u8]) -> Option<&'static str> {
    let map = extract_map(message)?;
    let mut slot = LAST_MAP.lock().ok()?;
    let transitioned = slot.as_deref() == Some("mp_coop_wall_5") && map == "mp_coop_start";
    *slot = Some(map);
    if transitioned {
        event("lobby_map_transition", json!({"from": "mp_coop_wall_5", "to": "mp_coop_start"}));
        Some("mp_coop_wall_5->mp_coop_start")
    } else {
        None
    }
}

#[cfg(test)]
mod map_tests {
    use super::*;

    static MAP_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn locked() -> std::sync::MutexGuard<'static, ()> {
        match MAP_TEST_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    fn kv(map: &str) -> Vec<u8> {
        let mut v = b"SysSession::OnUpdate\x00update\x00game\x00state\x00game\x00map\x00".to_vec();
        v.extend_from_slice(map.as_bytes());
        v.push(0);
        v.extend_from_slice(&[0x0b, 0x0b, 0x0b, 0x0b]);
        v
    }

    #[test]
    fn extracts_map_from_kv_blob() {
        let _g = locked();
        assert_eq!(extract_map(&kv("mp_coop_wall_5")).as_deref(), Some("mp_coop_wall_5"));
    }

    #[test]
    fn map_edge_fires_on_enter_and_exit_wall5() {
        let _g = locked();
        *LAST_MAP.lock().unwrap() = None;
        assert_eq!(observe_map_edge(&kv("mp_coop_wall_5")), Some(MapTransition::EnterWall5));
        assert_eq!(observe_map_edge(&kv("mp_coop_wall_5")), None);
        assert_eq!(observe_map_edge(&kv("mp_coop_start")), Some(MapTransition::ExitWall5));
        assert_eq!(observe_map_edge(&kv("mp_coop_start")), None);
        assert_eq!(observe_map_edge(&kv("mp_coop_wall_5")), Some(MapTransition::EnterWall5));
        assert_eq!(observe_map_edge(&kv("mp_coop_lobby_2")), None);
        assert_eq!(observe_map_edge(&kv("mp_coop_wall_5")), Some(MapTransition::EnterWall5));
    }

    #[test]
    fn transition_signal_fires_only_on_wall5_to_start() {
        let _g = locked();
        *LAST_MAP.lock().unwrap() = None;
        assert!(observe_map_update(&kv("mp_coop_wall_5")).is_none());
        assert_eq!(observe_map_update(&kv("mp_coop_start")), Some("mp_coop_wall_5->mp_coop_start"));
        assert!(observe_map_update(&kv("mp_coop_wall_5")).is_none());
        assert!(observe_map_update(&kv("mp_coop_start")).is_some());
        assert!(observe_map_update(&kv("mp_coop_wall_4")).is_none());
        assert!(observe_map_update(&kv("mp_coop_start")).is_none());
        assert!(observe_map_update(&kv("mp_coop_wall_5")).is_none());
        assert!(observe_map_update(&kv("mp_coop_other")).is_none());
    }

    #[test]
    fn junk_messages_never_panic_or_signal() {
        let _g = locked();
        assert!(observe_map_update(&[]).is_none());
        assert!(observe_map_update(&[0u8; 32]).is_none());
        assert!(observe_map_update(b"no map here").is_none());
    }
}
