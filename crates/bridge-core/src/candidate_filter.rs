use crate::gateway::event;
use serde_json::json;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CANDIDATE_KEYS: [&[u8]; 4] = [b"upd", b"stun", b"relay", b"local"];

const KEY_KIND_BYTES: [u8; 2] = [0x00, 0x01];

static OWN_PUBLIC: Mutex<Option<(Ipv4Addr, Instant)>> = Mutex::new(None);
const PUBLIC_TTL: Duration = Duration::from_secs(120);

fn own_public_cached() -> Option<Ipv4Addr> {
    let Ok(mut slot) = OWN_PUBLIC.lock() else {
        return None;
    };
    if let Some((ip, learned)) = *slot {
        if learned.elapsed() < PUBLIC_TTL {
            return Some(ip);
        }
    }
    let Some(text) = crate::ps3_tunnel::fetch_public_ipv4() else {

        if let Some((ip, _)) = *slot {
            return Some(ip);
        }
        return None;
    };
    let Ok(ip) = text.parse::<Ipv4Addr>() else {
        return None;
    };
    *slot = Some((ip, Instant::now()));
    Some(ip)
}

fn value_span(blob: &[u8], key: &[u8]) -> Option<(usize, usize)> {
    let mut from = 0usize;
    while let Some(pos) = blob[from..]
        .windows(key.len())
        .position(|w| w == key)
        .map(|p| p + from)
    {
        let terminated = blob.get(pos + key.len()) == Some(&0);
        let preceded = pos
            .checked_sub(1)
            .and_then(|prev| blob.get(prev))
            .is_some_and(|&b| KEY_KIND_BYTES.contains(&b));
        if terminated && preceded {
            let vstart = pos + key.len() + 1;
            let vlen = blob[vstart..]
                .iter()
                .position(|b| *b == 0)
                .unwrap_or(blob.len() - vstart);
            if vlen == 0 || vlen > 256 {
                return None;
            }
            return Some((vstart, vstart + vlen));
        }
        from = pos + key.len();
        if from >= blob.len() {
            return None;
        }
    }
    None
}

fn looks_like_legacy_kv(value: &[u8]) -> bool {
    if value.is_empty() {
        return false;
    }
    if value.first() == Some(&0) {
        return true;
    }

    let root_end = value
        .iter()
        .take(32)
        .position(|&b| b == 0)
        .unwrap_or(usize::MAX);
    if root_end == usize::MAX || root_end < 4 {
        return false;
    }
    value[..root_end]
        .iter()
        .all(|&b| (0x21..=0x7e).contains(&b))
}

fn parse_endpoint(value: &[u8]) -> Option<(Ipv4Addr, Option<u16>)> {
    let text = std::str::from_utf8(value).ok()?;
    let text = text.trim();
    match text.rsplit_once(':') {
        Some((ip, port)) => {

            Some((ip.trim().parse().ok()?, Some(port.trim().parse().ok()?)))
        }
        None => Some((text.parse().ok()?, None)),
    }
}

fn is_own_public(value: &[u8]) -> bool {
    let Some(own) = own_public_cached() else {
        return false;
    };
    matches!(parse_endpoint(value), Some((ip, _)) if ip == own)
}

fn is_relay_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();

    (o[0] == 162 && o[1] == 254) || (o[0] == 69 && o[1] == 28 && o[2] == 145)
}

fn relay_candidate_from(blob: &[u8]) -> Option<(usize, usize, String)> {

    let mut run: Vec<u8> = Vec::with_capacity(32);
    let mut runs: Vec<(usize, usize, String)> = Vec::new();
    for (i, &b) in blob.iter().enumerate() {
        if (0x21..=0x7e).contains(&b) && run.len() < 64 {
            run.push(b);
        } else {
            if run.len() >= 9 && run.len() <= 64 {
                if let Some((ip, port)) = parse_endpoint(&run) {
                    if is_relay_ip(ip) {
                        match port {
                            Some(p) => runs.push((i - run.len(), i, format!("{ip}:{p}"))),
                            None => {

                                if b == 0 {
                                    if let Some(pair) =
                                        blob.get(i + 1..i + 3)
                                            .and_then(|s| s.first_chunk::<2>())
                                    {
                                        let p = u16::from_be_bytes(*pair);
                                        if p != 0 {
                                            runs.push((
                                                i - run.len(),
                                                i,
                                                format!("{ip}:{p}"),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            run.clear();
        }
    }

    let &(start, end, ref formatted) = runs.first()?;
    Some((start, end, formatted.clone()))
}

pub fn steer_peer_candidates<'a>(
    message: &'a [u8],
) -> (std::borrow::Cow<'a, [u8]>, Option<serde_json::Value>) {
    steer_core(message)
}

fn steer_core<'a>(
    message: &'a [u8],
) -> (std::borrow::Cow<'a, [u8]>, Option<serde_json::Value>) {
    use crate::protocol as p;
    use std::borrow::Cow;

    if p::id(message).ok() != Some(5434) {
        return (Cow::Borrowed(message), None);
    }
    let Ok((_id, header, body)) = p::proto(message) else {
        return (Cow::Borrowed(message), None);
    };

    let Ok(fields) = p::fields(body) else {
        return (Cow::Borrowed(message), Some(json!({
            "emsg": 5434,
            "policy": "steer",
            "changed": false,
            "reason": "fields_parse_failed",
        })));
    };
    let mut kv: Option<&[u8]> = None;
    let mut kv_field: Option<u32> = None;
    for x in fields.iter() {
        if x.wire != 2 || x.number <= 3 {
            continue;
        }
        if kv.is_some() {
            return (Cow::Borrowed(message), Some(json!({
                "emsg": 5434,
                "policy": "steer",
                "changed": false,
                "reason": "ambiguous_kv",
            })));
        }
        if x.value.is_empty() {

            continue;
        }
        if !looks_like_legacy_kv(x.value) {

            continue;
        }
        kv = Some(x.value);
        kv_field = Some(x.number);
    }
    let Some(kv) = kv.filter(|b| !b.is_empty()) else {
        return (Cow::Borrowed(message), Some(json!({
            "emsg": 5434,
            "policy": "steer",
            "changed": false,
            "reason": "no_candidate_kv",
        })));
    };

    let Some(relay) = relay_candidate_from(kv) else {
        return (Cow::Borrowed(message), Some(json!({
            "emsg": 5434,
            "policy": "steer",
            "changed": false,
            "reason": "no_relay_candidate_available",
        })));
    };

    let mut hairpin_spans: Vec<std::ops::Range<usize>> = Vec::new();
    for key in CANDIDATE_KEYS {
        let mut from = 0usize;
        while let Some((vstart, vend)) = value_span(&kv[from..], key)
            .map(|(a, b)| (a + from, b + from))
        {
            if is_own_public(&kv[vstart..vend]) {
                hairpin_spans.push(vstart..vend);
            }
            from = (vend + 1).min(kv.len());
            if from >= kv.len() {
                break;
            }
        }
    }
    let mut patches: Vec<(std::ops::Range<usize>, std::string::String)> = Vec::new();
    for span in hairpin_spans {
        patches.push((span, relay.2.clone()));
    }
    if patches.is_empty() {

        return (Cow::Borrowed(message), Some(json!({
            "emsg": 5434,
            "policy": "steer",
            "changed": false,
            "reason": "no_shared_nat_candidate",
        })));
    }
    patches.sort_by_key(|(span, _)| span.start);

    let mut changed = Vec::with_capacity(kv.len());
    let mut cursor = 0usize;
    for (span, replacement) in &patches {
        changed.extend_from_slice(&kv[cursor..span.start]);
        changed.extend_from_slice(replacement.as_bytes());
        cursor = span.end;
    }
    changed.extend_from_slice(&kv[cursor..]);

    let mut out = Vec::with_capacity(message.len() + 64);
    for field in fields.iter() {
        if Some(field.number) == kv_field {
            p::bin(kv_field.unwrap(), &changed, &mut out);
        } else {
            out.extend_from_slice(field.raw);
        }
    }
    (
        Cow::Owned(p::message(5434, header, &out)),
        Some(json!({
            "emsg": 5434,
            "policy": "steer",
            "changed": true,
            "reason": "steered_to_relay",
            "patched_values": patches.len(),
            "offer_relay_candidate": relay.2.clone(),
        })),
    )
}

pub fn observe_peer_offer(message: &[u8]) {
    use crate::protocol as p;
    if p::id(message).ok() != Some(5434) {
        return;
    }
    let Ok((_id, _header, body)) = p::proto(message) else {
        return;
    };
    let Ok(fields) = p::fields(body) else {
        event("lobby_offer_observed", json!({
            "reason": "fields_parse_failed",
        }));
        return;
    };
    let own = own_public_cached();
    let mut candidates: Vec<serde_json::Value> = Vec::new();
    for x in fields.iter() {
        if x.wire != 2 || !looks_like_legacy_kv(x.value) {
            continue;
        }
        for key in CANDIDATE_KEYS {
            let mut from = 0usize;
            while let Some((vstart, vend)) = value_span(&x.value[from..], key)
                .map(|(a, b)| (a + from, b + from))
            {
                let value = &x.value[vstart..vend];

                let aux = x.value.get(vend + 1..).unwrap_or(&[]);
                let aux_port = aux
                    .first_chunk::<2>()
                    .and_then(|b| Some(u16::from_be_bytes(*b)))
                    .filter(|p| *p != 0);
                let aux_priority = aux
                    .get(2..6)
                    .and_then(|b| Some(f32::from_le_bytes(b.try_into().ok()?)));
                let aux_end = (vend + 1 + 24).min(x.value.len());
                let aux_hex = x.value
                    .get(vend + 1..aux_end)
                    .map(|a| a.iter().map(|b| format!("{b:02x}")).collect::<String>())
                    .unwrap_or_default();
                let entry = match parse_endpoint(value) {
                    Some((ip, port)) => {
                        let category = if is_relay_ip(ip) {
                            "relay_family"
                        } else if own == Some(ip) {
                            "own_public_hairpin"
                        } else if ip.is_private() || ip.is_loopback() {
                            "peer_lan"
                        } else {
                            "peer_public"
                        };
                        json!({
                            "key": String::from_utf8_lossy(key),
                            "ip": ip.to_string(),
                            "port": port.or(aux_port),
                            "port_source": if port.is_some() { "value_string" } else if aux_port.is_some() { "aux_be_u16" } else { "none" },
                            "category": category,
                            "aux_priority": aux_priority,
                            "aux_hex": aux_hex,
                        })
                    }
                    None => json!({
                        "key": String::from_utf8_lossy(key),
                        "value_len": value.len(),
                        "category": "unparseable",
                        "aux_port": aux_port,
                        "aux_hex": aux_hex,
                    }),
                };
                candidates.push(entry);
                from = (vend + 1).min(x.value.len());
                if from >= x.value.len() {
                    break;
                }
            }
        }
    }
    event("lobby_offer_observed", json!({
        "own_public": own.map(|ip| ip.to_string()),
        "candidate_count": candidates.len(),
        "candidates": candidates,
        "note": if candidates.is_empty() {
            "no candidate KV recognized in this offer"
        } else {
            "read-only inventory; steering decision follows separately"
        },
    }));
}

pub fn observe_own_offer(message: &[u8]) {
    use crate::protocol as p;
    if p::id(message).ok() != Some(5434) {
        return;
    }
    let Some(own) = own_public_cached() else {
        return;
    };
    let Ok((_id, _header, body)) = p::proto(message) else {
        return;
    };
    let Ok(fields) = p::fields(body) else {
        return;
    };
    let mut hairpin: Option<String> = None;
    for x in fields.iter() {
        if x.wire != 2 {
            continue;
        }
        let mut from = 0usize;
        while let Some((vstart, vend)) =
            value_span(&x.value[from..], CANDIDATE_KEYS[0])
                .map(|(a, b)| (a + from, b + from))
        {
            if let Some((ip, port)) = parse_endpoint(&x.value[vstart..vend]) {
                if ip == own {
                    hairpin = Some(match port {
                        Some(p) => format!("{ip}:{p}"),
                        None => ip.to_string(),
                    });
                }
            }

            from = (vend + 1).min(x.value.len());
        }
    }
    if let Some(candidate) = hairpin {
        event("candidate_own_offer_hairpin_impossible", json!({
            "own_public": own.to_string(),
            "candidate": candidate,
            "note": "peer behind the same NAT cannot dial our public tuple; steering happens on the peer side",
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_ip_classification() {
        assert!(is_relay_ip(Ipv4Addr::new(162, 254, 197, 57)));
        assert!(is_relay_ip(Ipv4Addr::new(69, 28, 145, 170)));
        assert!(!is_relay_ip(Ipv4Addr::new(104, 28, 216, 227)));
        assert!(!is_relay_ip(Ipv4Addr::new(159, 26, 104, 3)));
        assert!(!is_relay_ip(Ipv4Addr::new(192, 168, 0, 242)));
    }

    #[test]
    fn endpoint_parsing_shapes() {
        assert!(parse_endpoint(b"162.254.197.57:4379").is_some());
        assert!(parse_endpoint(b"192.168.168.22:58037").is_some());
        assert!(parse_endpoint(b"nope").is_none());

        let (ip, port) = parse_endpoint(b"192.168.178.97").expect("portless parses");
        assert_eq!(ip, Ipv4Addr::new(192, 168, 178, 97));
        assert_eq!(port, None);
        assert!(parse_endpoint(b"").is_none());
    }

    #[test]
    fn value_span_finds_both_live_key_shapes() {

        let legacy = b"\x00\x00\x01upd\x00104.28.216.227:27216\x00";
        let (s, e) = value_span(legacy, b"upd").expect("needle present");
        assert_eq!(&legacy[s..e], b"104.28.216.227:27216");

        let live = concat!(
            "valvep27\0",
            "upd\031.113.88.143:27216\0",
            "stun\031.113.88.143:4380\0"
        );
        let (s, e) = value_span(live.as_bytes(), b"upd").expect("key present");
        assert_eq!(&live.as_bytes()[s..e], b"31.113.88.143:27216");
        let (s, e) = value_span(live.as_bytes(), b"stun").expect("key present");
        assert_eq!(&live.as_bytes()[s..e], b"31.113.88.143:4380");

        let decoy = b"\x00\x00\x01note\x00value says upd is a word\x00";
        assert!(value_span(decoy, b"upd").is_none());
    }

    #[test]
    fn kv_carrier_recognition() {

        assert!(looks_like_legacy_kv(b"valvep27\0upd\0..."));

        assert!(looks_like_legacy_kv(b"\x00\x01upd\x00"));

        assert!(!looks_like_legacy_kv(&[0xc5, 0x5b, 0x3f, 0x80, 0x00]));

        assert!(!looks_like_legacy_kv(b""));
    }

    #[test]
    fn live_offer_frame_parse_shape() {

        let blob = concat!(
            "valvep27\0",
            "upd\031.113.88.143\0",
            "stun\031.113.88.143\0",
            "relay\x01162.254.196.83:4379\0",
        )
        .as_bytes();
        assert!(looks_like_legacy_kv(blob));
        let (s, e, val) = relay_candidate_from(blob).expect("relay token present");
        assert_eq!(val, "162.254.196.83:4379");
        assert_eq!(&blob[s..e], b"162.254.196.83:4379");
    }

    #[test]
    fn relay_candidate_extracted_from_blob() {
        let blob = b"\x00\x00\x01upd\x00159.26.104.3:27216\x00\x01stun\x00162.254.197.57:4379\x00";
        let (s, e, val) = relay_candidate_from(blob).expect("relay present");
        assert_eq!(val, "162.254.197.57:4379");
        assert_eq!(&blob[s..e], b"162.254.197.57:4379");
    }

}
