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
