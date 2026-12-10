use crate::{bad, protocol as p};
use serde_json::{json, Value};
use std::{borrow::Cow, io, ops::Range};

const LIMIT: usize = 65536;
const KV_STRING_LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GameserverPolicy {
    #[default]
    Preserve,
    Rewrite,
}

const GAMESERVER_NEEDLES: [&[u8]; 4] = [
    b"\x01adrlocal\x00",
    b"\x01adronline\x00",
    b"\x01SysSession::AdrLocal\x00",
    b"\x01SysSession::AdrOnline\x00",
];

const SESSION_PLATFORM_NEEDLE: &[u8] = b"\x01platform\x00";
const SESSION_PLATFORM_FROM: &[u8] = b"ps3";
const SESSION_PLATFORM_TO: &[u8] = b"default";

fn fields(bytes: &[u8]) -> io::Result<Vec<p::Field<'_>>> {
    if bytes.len() > LIMIT {
        return Err(bad("gameserver_limit"));
    }
    let f = p::fields(bytes)?;
    if f.len() > 1024 {
        return Err(bad("gameserver_limit"));
    }
    Ok(f)
}

fn single<'a>(f: &[p::Field<'a>], n: u32, wire: u8) -> io::Result<Option<&'a [u8]>> {
    let mut found = f.iter().filter(|x| x.number == n);
    let Some(x) = found.next() else {
        return Ok(None);
    };
    if x.wire != wire || found.next().is_some() {
        return Err(bad("gameserver_field"));
    }
    Ok(Some(x.value))
}

fn number(f: &[p::Field<'_>], n: u32) -> io::Result<Option<u64>> {
    single(f, n, 0)?.map(|v| p::varint(v, &mut 0)).transpose()
}

fn private_endpoint(value: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(value) else {
        return false;
    };
    let Some((ip_part, port_part)) = text.rsplit_once(':') else {
        return false;
    };
    let Ok(ip) = ip_part.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let Ok(port) = port_part.parse::<u16>() else {
        return false;
    };
    port != 0 && (ip.is_private() || ip.is_loopback())
}

fn rewrite(
    message: &[u8],
    replacement: &str,
) -> io::Result<(Option<Vec<u8>>, &'static str, usize)> {
    let (id, header, body) = p::proto(message)?;
    if id != 6613 {
        return Ok((None, "other_message", 0));
    }
    let f = fields(body)?;
    if number(&f, 1)? != Some(620) {
        return Ok((None, "other_or_missing_app", 0));
    }

    let mut kv: Option<&[u8]> = None;
    let mut kv_field: Option<u32> = None;
    for x in f.iter() {
        if x.wire != 2 || x.number <= 3 {
            continue;
        }
        if kv.is_some() {
            return Err(bad("gameserver_field"));
        }
        if x.value.first() != Some(&0) {
            return Err(bad("gameserver_field"));
        }
        kv = Some(x.value);
        kv_field = Some(x.number);
    }
    let Some(kv) = kv.filter(|b| !b.is_empty()) else {
        return Ok((None, "no_member_kv", 0));
    };
    let _ = kv_field;
    if kv.first() != Some(&0) {
        return Err(bad("kv_root"));
    }

    let mut spans: Vec<(Range<usize>, Vec<u8>)> = Vec::new();
    for needle in GAMESERVER_NEEDLES {
        let mut from = 0usize;
        while let Some(pos) = kv[from..]
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|i| i + from)
        {
            let vstart = pos + needle.len();
            if vstart >= kv.len() {
                return Err(bad("kv_truncated"));
            }
            let vlen = kv[vstart..]
                .iter()
                .position(|b| *b == 0)
                .ok_or_else(|| bad("kv_string"))?;
            if vlen > KV_STRING_LIMIT {
                return Err(bad("kv_string_limit"));
            }
            let vend = vstart + vlen;
            if private_endpoint(&kv[vstart..vend]) {
                spans.push((vstart..vend, replacement.as_bytes().to_vec()));
            }
            from = vend + 1;
        }
    }
    {
        let needle = SESSION_PLATFORM_NEEDLE;
        let mut from = 0usize;
        while let Some(pos) = kv[from..]
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|i| i + from)
        {
            let vstart = pos + needle.len();
            if vstart >= kv.len() {
                return Err(bad("kv_truncated"));
            }
            let vlen = kv[vstart..]
                .iter()
                .position(|b| *b == 0)
                .ok_or_else(|| bad("kv_string"))?;
            if vlen > KV_STRING_LIMIT {
                return Err(bad("kv_string_limit"));
            }
            let vend = vstart + vlen;
            if &kv[vstart..vend] == SESSION_PLATFORM_FROM {
                spans.push((vstart..vend, SESSION_PLATFORM_TO.to_vec()));
            }
            from = vend + 1;
        }
    }
    if spans.is_empty() {
        return Ok((None, "no_private_gameserver_address", 0));
    }
    spans.sort_by_key(|(s, _)| s.start);
    let targets_len = spans.len();

    let mut changed = Vec::with_capacity(kv.len());
    let mut cursor = 0usize;
    for (span, replacement_bytes) in &spans {
        changed.extend_from_slice(&kv[cursor..span.start]);
        changed.extend_from_slice(replacement_bytes);
        cursor = span.end;
    }
    changed.extend_from_slice(&kv[cursor..]);

    let mut out = Vec::with_capacity(message.len() + 64);
    for field in f.iter() {
        if Some(field.number) == kv_field {
            p::bin(kv_field.unwrap(), &changed, &mut out);
        } else {
            out.extend_from_slice(field.raw);
        }
    }
    if out.len() > LIMIT {
        return Err(bad("gameserver_output_limit"));
    }
    Ok((
        Some(p::message(id, header, &out)),
        "rewritten",
        targets_len,
    ))
}

pub fn adapt<'a>(
    message: &'a [u8],
    policy: GameserverPolicy,
    replacement: &str,
) -> (Cow<'a, [u8]>, Option<Value>) {
    let id = p::id(message).ok();
    if policy == GameserverPolicy::Preserve || id != Some(6613) {
        return (Cow::Borrowed(message), None);
    }

    let replacement_ok = (|| -> bool {
        let Some((ip_part, port_part)) = replacement.rsplit_once(':') else {
            return false;
        };
        ip_part.parse::<std::net::Ipv4Addr>().is_ok()
            && port_part.parse::<u16>().is_ok_and(|p| p != 0)
    })();
    if !replacement_ok {
        return (
            Cow::Borrowed(message),
            Some(json!({
                "emsg": id,
                "policy": "rewrite",
                "changed": false,
                "reason": "invalid_replacement_endpoint",
            })),
        );
    }
    let (changed, reason, count) =
        rewrite(message, replacement).unwrap_or((None, "malformed_ambiguous_or_limit", 0));

    let mut audit = json!({
        "emsg": id,
        "policy": "rewrite",
        "changed": changed.is_some(),
        "reason": reason,
        "patched_values": count,
    });
    if changed.is_some() {
        audit["replacement"] = json!(replacement);
    }
    (
        changed.map(Cow::Owned).unwrap_or(Cow::Borrowed(message)),
        Some(audit),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv_blob(pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut out = vec![0u8, 0u8];
        for (k, v) in pairs {
            out.push(1);
            out.extend_from_slice(k.as_bytes());
            out.push(0);
            out.extend_from_slice(v.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(&[8u8, 8]);
        out
    }

    fn message_6613(kv: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        p::vi(1, 620, &mut body);
        p::fixed64(2, 0x0110000126729efa, &mut body);
        p::fixed64(3, 0x0000000000000001, &mut body);
        p::bin(4, kv, &mut body);
        p::message(6613, &[], &body)
    }

    fn live_kv_blob() -> Vec<u8> {
        let mut out = vec![0u8, 0x07, 0xd1, 0x00];

        out.push(0x00);
        out.extend_from_slice(b"server\x00");
        out.extend_from_slice(b"\x01server\x00listen\x00");
        out.extend_from_slice(b"\x01adrlocal\x00192.168.0.242:27015\x00");
        out.extend_from_slice(b"\x01adronline\x00192.168.0.242:27015\x00");
        out.extend_from_slice(b"\x07xuid\x00\x01\x10\x00\x01\x26\x72\x9e\xfa");
        out.push(0x0b);
        out.push(0x0b);
        out.push(0x0b);
        out.push(0x0b);
        out
    }

    #[test]
    fn rewrites_live_shape_adrlocal_adronline() {
        let msg = message_6613(&live_kv_blob());
        let (out, audit) = adapt(&msg, GameserverPolicy::Rewrite, "68.142.83.180:27051");
        let audit = audit.expect("audit present");
        assert_eq!(audit["changed"], true);
        assert_eq!(audit["reason"], "rewritten");
        assert_eq!(audit["patched_values"], 2);
        let owned = match out {
            Cow::Owned(v) => v,
            Cow::Borrowed(_) => panic!("expected rewritten message"),
        };

        assert!(owned.windows(2).any(|w| w == [0x07, 0xd1]));
        let text = String::from_utf8_lossy(&owned);
        assert_eq!(text.matches("68.142.83.180:27051").count(), 2);
        assert!(!text.contains("192.168.0.242:27015"));

        assert!(text.contains("server"));
        assert!(text.contains("listen"));
    }

    const MEMBERS: &[(&str, &str)] = &[
        ("SysSession::OnPlayerUpdated", "game"),
        ("SysSession::AdrLocal", "192.168.0.242:27015"),
        ("SysSession::AdrOnline", "192.168.0.242:27015"),
        ("SysSession::VoiceStatus", "headset"),
        ("xuid", "0110000126729efa"),
    ];

    #[test]
    fn preserve_policy_is_byte_identical() {
        let msg = message_6613(&kv_blob(MEMBERS));
        let (out, audit) = adapt(&msg, GameserverPolicy::Preserve, "68.142.83.180:27051");
        assert!(matches!(out, Cow::Borrowed(_)));
        assert!(audit.is_none());
    }

    #[test]
    fn rewrites_both_private_gameserver_keys() {
        let msg = message_6613(&kv_blob(MEMBERS));
        let (out, audit) = adapt(&msg, GameserverPolicy::Rewrite, "68.142.83.180:27051");
        let audit = audit.expect("audit present");
        assert_eq!(audit["changed"], true);
        assert_eq!(audit["reason"], "rewritten");
        assert_eq!(audit["patched_values"], 2);
        let owned = match out {
            Cow::Owned(v) => v,
            Cow::Borrowed(_) => panic!("expected rewritten message"),
        };

        let text = String::from_utf8_lossy(&owned);
        assert_eq!(text.matches("68.142.83.180:27051").count(), 2);
        assert!(!text.contains("192.168.0.242:27015"));

        assert!(text.contains("SysSession::VoiceStatus\0headset"));
        assert!(text.contains("xuid\00110000126729efa"));
    }

    #[test]
    fn public_values_are_left_alone() {
        let mut public = Vec::from(MEMBERS);
        public[1].1 = "68.142.83.180:27015";
        let msg = message_6613(&kv_blob(&public));
        let (out, audit) = adapt(&msg, GameserverPolicy::Rewrite, "68.142.83.180:27051");

        assert!(matches!(out, Cow::Owned(_)));
        let audit = audit.expect("audit present");
        assert_eq!(audit["changed"], true);

        assert_eq!(audit["patched_values"], 1);
    }

    #[test]
    fn session_platform_ps3_rewritten_to_default() {

        let mut pairs: Vec<(&str, &str)> = Vec::new();
        pairs.push(("SysSession::OnUpdate", "update"));
        pairs.push(("platform", "ps3"));
        pairs.push(("state", "game"));
        let msg = message_6613(&kv_blob(&pairs));
        let (out, audit) = adapt(&msg, GameserverPolicy::Rewrite, "68.142.83.180:27051");
        let audit = audit.expect("audit present");
        assert_eq!(audit["changed"], true);
        assert_eq!(audit["reason"], "rewritten");
        let owned = match out {
            Cow::Owned(v) => v,
            Cow::Borrowed(_) => panic!("expected rewritten message"),
        };
        let text = String::from_utf8_lossy(&owned);
        assert!(text.contains("platform\0default"));
        assert!(!text.contains("platform\0ps3"));

        assert!(text.contains("SysSession::OnUpdate\0update"));
        assert!(text.contains("state\0game"));
    }

    #[test]
    fn session_platform_non_ps3_left_alone() {

        let pairs: &[(&str, &str)] = &[("platform", "windows")];
        let msg = message_6613(&kv_blob(pairs));
        let (out, _audit) = adapt(&msg, GameserverPolicy::Rewrite, "68.142.83.180:27051");
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    #[test]
    fn no_gameserver_keys_means_passthrough() {
        let pairs: &[(&str, &str)] = &[("game:mode", "coop"), ("xuid", "0110dead")];
        let msg = message_6613(&kv_blob(pairs));
        let (out, audit) = adapt(&msg, GameserverPolicy::Rewrite, "68.142.83.180:27051");
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(audit.unwrap()["reason"], "no_private_gameserver_address");
    }

    #[test]
    fn non_6613_is_untouched() {
        let mut body = Vec::new();
        p::vi(1, 620, &mut body);
        let msg = p::message(6609, &[], &body);
        let (out, audit) = adapt(&msg, GameserverPolicy::Rewrite, "68.142.83.180:27051");
        assert!(matches!(out, Cow::Borrowed(_)));
        assert!(audit.is_none());
    }

    #[test]
    fn invalid_replacement_refused_before_any_change() {
        let msg = message_6613(&kv_blob(MEMBERS));
        let (out, audit) = adapt(&msg, GameserverPolicy::Rewrite, "not-an-endpoint");
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(
            audit.expect("audit present")["reason"],
            "invalid_replacement_endpoint"
        );
    }

    #[test]
    fn malformed_kv_fail_open() {

        let mut kv = kv_blob(MEMBERS);

        let needle_end = kv
            .windows(b"\x01SysSession::AdrLocal\x00".len())
            .position(|w| w == b"\x01SysSession::AdrLocal\x00")
            .expect("needle present")
            + b"\x01SysSession::AdrLocal\x00".len();
        kv.truncate(needle_end + 8);
        let msg = message_6613(&kv);
        let (out, audit) = adapt(&msg, GameserverPolicy::Rewrite, "68.142.83.180:27051");
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(
            audit.expect("audit present")["reason"],
            "malformed_ambiguous_or_limit"
        );
    }

    #[test]
    fn private_endpoint_shape_checks() {
        assert!(private_endpoint(b"192.168.0.242:27015"));
        assert!(private_endpoint(b"10.0.0.182:27015"));
        assert!(private_endpoint(b"127.0.0.1:27015"));
        assert!(!private_endpoint(b"68.142.83.180:4380"));
        assert!(!private_endpoint(b"192.168.0.242"));
        assert!(!private_endpoint(b"192.168.0.242:0"));
        assert!(!private_endpoint(b"nope"));
    }
}
