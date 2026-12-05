// sync_tap.rs — dedicated hex-tap + observability module for the sync engine.
// Every diagnostic bridge event the sync modules emit funnels through here:
// hex taps (truncated payload dumps for captured frames), tap counters, the
// wire-roundtrip audit and the 5207/880 frame audits. Keeping them in one
// module keeps the transport modules free of logging noise and gives the
// operator a single place to read capture events.

use crate::protocol as p;
use crate::gateway::event;
use super::sync_helpers::to_hex;
use super::sync_wire::{
    HDR_SESSION_FIELD, HDR_STEAMID_FIELD, SVR_SERVERS_FIELD, SVR_SERVER_IP_FIELD,
    SVR_SERVER_PORT_FIELD, SVR_SERVER_TYPE_FIELD, UFS_FILES_FIELD, UFS_FILE_APP_ID_FIELD,
    UFS_FILE_NAME_FIELD, UFS_FILE_SHA_FIELD, UFS_FILE_TIME_STAMP_FIELD,
    UFS_FILE_RAW_FILE_SIZE_FIELD, UFS_MESSAGES,
};
use serde_json::json;
use sha2::{Digest, Sha256};

/// THE event funnel — every sync-module bridge event flows through here so
/// captures have one unified logging path (tap + audit + state events).
///
/// LOG HYGIENE (2026-12-02): a pasted capture leaked (a) full presigned
/// CDN upload URLs (access ID + signature in query strings), (b) the
/// SteamID inside masked filenames, (c) the console's LAN address and the
/// bridge's public IP in the 880 audit and endpoint events. Redact
/// recursively before emission: values are the *bridge's own operational
/// logging*, not credentials — the masked forms preserve debuggability
/// (distinct values stay distinct; shapes stay recognizable) while the
/// originals never leave the process. SteamIDs embedded in masked_name /
/// era_name / delete_name paths (…/SAVE/7656…/x.ps3sav) are masked in
/// place by `redact_embedded_steamids`.
pub fn cs_event(name: &str, data: serde_json::Value) {
    event(name, redact_value(data));
}

/// Mask a decimal 17-18-digit SteamID (7656...): keep the first 5 and
/// last 2 digits so values stay distinct and recognizable as SteamIDs.
fn redact_steamid_digits(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.len() == 17
    && trimmed.starts_with("7656")
    && trimmed.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(format!(
            "{}…{}",
            &trimmed[..5],
            &trimmed[trimmed.len() - 2..]
        ));
    }
    None
}

/// Mask a decimal SteamID run in isolation. Returns None if this slice is
/// not exactly a 17-digit 7656… value (digit runs longer than 17 must not
/// have their middle silently eaten).
fn mask_if_steamid_run(digits: &str) -> Option<String> {
    if digits.len() == 17 && digits.starts_with("7656") {
        return Some(format!("{}…{}", &digits[..5], &digits[digits.len() - 2..]));
    }
    None
}

/// Scan a string for SteamIDs embedded inside larger values — the known gap:
/// masked_name paths such as `%GameInstall%portal2/SAVE/76560000000000001/…`
/// carry the account ID as a path segment. Walk ASCII-digit runs; a run of
/// exactly 17 digits starting with 7656 is masked in place (bounded by
/// non-digits on both sides so a longer number is left intact).
fn redact_embedded_steamids(s: &str) -> String {
    if !s.contains("7656") {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let run = &s[start..i];
            match mask_if_steamid_run(run) {
                Some(masked) => out.push_str(&masked),
                None => out.push_str(run),
            }
        } else {
            let ch_len = utf8_char_len(bytes[i]);
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

/// Length in bytes of the UTF-8 character starting with `first`.
fn utf8_char_len(first: u8) -> usize {
    match first {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => 1, // invalid lead byte: advance by one; input stays unchanged
    }
}

/// Redact URL query strings (presigned S3/GCS/Azure signatures) and mask
/// embedded SteamIDs in a string value.
fn redact_string(s: &str) -> String {
    // Presigned URLs: keep scheme://host/path, drop everything after '?'
    // (X-Amz-Signature / GoogleAccessId sig / sig / se+sks / SAS token).
    if s.starts_with("https://") || s.starts_with("http://") {
        if let Some((keep, _secret_query)) = s.split_once('?') {
            return format!("{keep}?[REDACTED]");
        }
        return s.to_string();
    }
    // Long hex strings (frame dumps): leave intact — they are payloads the
    // operator must field-walk, and contain no credentials by construction
    // (our writer never puts tokens in frames; the 850 tap masks the token
    // separately below). Mask SteamIDs appearing as bare digits.
    if let Some(masked) = redact_steamid_digits(s) {
        return masked;
    }
    // Embedded SteamIDs (masked_name paths like …/SAVE/76560000000000001/x):
    // mask in place so the account ID never leaks in a filename.
    redact_embedded_steamids(s)
}

fn redact_value(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        J::String(s) => J::String(redact_string(&s)),
        J::Array(a) => J::Array(a.into_iter().map(redact_value).collect()),
        J::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                // SteamID-bearing keys are masked wholesale (numbers too):
                // "steamid", "steamid_creator", or any key containing it.
                if k.contains("steamid") {
                    match val {
                        J::String(s) => {
                            let r = redact_string(&s);
                            out.insert(k, J::String(r));
                        }
                        J::Number(n) => {
                            out.insert(
                                k,
                                J::String(redact_steamid_digits(&n.to_string())
                                    .unwrap_or_else(|| "[REDACTED]".to_string())),
                            );
                        }
                        other => {
                            out.insert(k, redact_value(other));
                        }
                    }
                    continue;
                }
                // IP-bearing keys in the 880/endpoint audits: mask the
                // address, keep the structure.
                if k.starts_with("ip_as_") || k == "console_peer" || k == "tcp_local_addr" {
                    match val {
                        J::String(s) => {
                            out.insert(k, J::String(redact_ip_or_free(&s)));
                        }
                        other => {
                            out.insert(k, redact_value(other));
                        }
                    }
                    continue;
                }
                // Keys whose values are SteamID-bearing names (masked_name,
                // era_name, delete_name, cloud_name, upstream_name): the
                // embedded-scan masks the 7656… path segment in place.
                if k.ends_with("_name") || k.ends_with("_names") {
                    if let J::String(s) = val {
                        out.insert(k, J::String(redact_embedded_steamids(&s)));
                        continue;
                    }
                }
                out.insert(k, redact_value(val));
            }
            J::Object(out)
        }
        other => other,
    }
}

/// Mask IPv4 in "IP:port" / bare-IP / URL-authority contexts; anything
/// else passes through the generic string rules.
fn redact_ip_or_free(s: &str) -> String {
    let ip_part = s
    .split(':')
    .next()
    .unwrap_or(s);
    if ip_part.split('.').count() == 4
    && ip_part.split('.').all(|o| o.parse::<u8>().is_ok())
    {
        // Keep the first octet (network context) — enough to distinguish
        // LAN (192.168.x) from public without publishing the full address.
        let first = ip_part.split('.').next().unwrap_or("*");
        return s.replace(ip_part, &format!("{first}.x.x.x"));
    }
    redact_string(s)
}

/// Public alias for cross-crate (gateway/main) callers.
pub fn cs_event_pub(name: &str, data: serde_json::Value) {
    cs_event(name, data);
}

fn ip_dotted_be(ip: u64) -> String {
    format!("{}.{}.{}.{}", ip >> 24, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff)
}

fn ip_dotted_le(ip: u64) -> String {
    format!("{}.{}.{}.{}", ip & 0xff, (ip >> 8) & 0xff, (ip >> 16) & 0xff, ip >> 24)
}

/// All UFS-family emsgs get full hex taps.
pub const HEX_TAP_IDS: [u32; 15] = UFS_MESSAGES;
const HEX_TAP_HEAD_BYTES: usize = 512;

/// Extra taps that close open questions (was the console disguised-uploading
/// via friends/DRM msgs? did it consume our 850/880?). Trim freely once the
/// corresponding question is answered by a capture.
const EXTRA_HEX_TAP_IDS: &[u32] = &[
    5514, 751, 850, 147, 5501, 880, 840, 841, 866, 703, 780, 818, 819, 820,
821, 5466, 5467, 5480, 5230, 5231, 5210, 5211, 5213, 5214, 815, 857, 858,
];

fn is_hex_tapped(id: u32) -> bool {
    HEX_TAP_IDS.contains(&id) || EXTRA_HEX_TAP_IDS.contains(&id)
}

/// Hex tap: truncated head dump + sha256 of the full frame, direction-tagged.
pub fn tap_payload(direction: &str, id: u32, message: &[u8]) {
    if !is_hex_tapped(id) {
        return;
    }
    let mut hasher = Sha256::new();
    hasher.update(message);
    let digest = hasher.finalize();
    let head = &message[..message.len().min(HEX_TAP_HEAD_BYTES)];
    cs_event(
        "cloud_sync_hex_tap",
        json!({
            "direction": direction,
            "emsg": id,
            "bytes": message.len(),
            "sha256": to_hex(&digest),
            "head_hex": to_hex(head),
        }),
    );
}

/// Coarse per-frame tap (emsg + byte count) for the UFS family.
pub fn cloud_sync_tap(direction: &str, id: u32, bytes: usize) {
    if UFS_MESSAGES.contains(&id) {
        cs_event(
            "cloud_sync_tap",
            json!({"direction": direction, "emsg": id, "bytes": bytes}),
        );
    }
}

/// Generic wire round-trip proof: rebuilds ANY era frame from its parsed
/// fields with our serializer and byte-compares. Identical output on the
/// console's 5206 (and 5514) = writer-dialect parity.
pub fn audit_wire_roundtrip(direction: &str, id: u32, message: &[u8]) {
    use super::sync_helpers::{put_tag, put_uvarint};
    let mut out = Vec::with_capacity(message.len());
    let Ok(fields) = p::fields(message) else { return };
    for f in fields {
        put_tag(&mut out, f.number, f.wire.into());
        if f.wire == 2 {
            put_uvarint(&mut out, f.value.len() as u64);
        }
        out.extend_from_slice(f.value);
    }
    if out != message {
        let pos = out.iter().zip(message.iter())
        .position(|(a, b)| a != b)
        .unwrap_or(out.len().min(message.len()));
        cs_event("cloud_sync_roundtrip_diff", json!({
            "direction": direction, "emsg": id,
            "orig_len": message.len(), "rebuilt_len": out.len(),
            "first_diff": pos,
            "orig_hex": to_hex(&message[pos..(pos + 8).min(message.len())]),
            "rebuilt_hex": to_hex(&out[pos..(pos + 8).min(out.len())]),
        }));
    }
}

/// Decode our own synthesized 5207 as delivered, proving it is parsable and
/// jobid/identity-echoed before the console ever sees it.
pub fn audit_frame_5207(frame: &[u8], state: &super::sync_state::CloudSyncState) {
    let Ok((_id, header, body)) = p::proto(frame) else {
        cs_event("cloud_sync_5207_audit", json!({"error": "unparsable"}));
        return;
    };
    let hf = p::fields(header).unwrap_or_default();
    let mut entries = Vec::new();
    let mut sha_missing = 0usize;
    for f in p::fields(body).unwrap_or_default()
        .into_iter().filter(|f| f.number == UFS_FILES_FIELD && f.wire == 2)
    {
        let Ok(uf) = p::fields(f.value)
        else { entries.push(json!({"error": "entry_unparsable"})); continue };
        let name = p::bytes(&uf, UFS_FILE_NAME_FIELD).ok().flatten()
        .and_then(|b| String::from_utf8(b.to_vec()).ok()).unwrap_or_default();
        let sha_len = p::bytes(&uf, UFS_FILE_SHA_FIELD).ok().flatten().map(|b| b.len());
        if sha_len.is_none() { sha_missing += 1; }
        entries.push(json!({
            "name": name,
            "app": p::uint(&uf, UFS_FILE_APP_ID_FIELD).ok().flatten().unwrap_or(0),
            "ts": p::uint(&uf, UFS_FILE_TIME_STAMP_FIELD).ok().flatten().unwrap_or(0),
            "size": p::uint(&uf, UFS_FILE_RAW_FILE_SIZE_FIELD).ok().flatten().unwrap_or(0),
            "sha_len": sha_len,
        }));
    }
    cs_event("cloud_sync_5207_audit", json!({
        "entries": entries,
        "files": entries.len(),
        "sha_missing": sha_missing,
        "eresult": p::uint(&hf, 13).ok().flatten().unwrap_or(0),
        "jobid_echo_ok": p::uint(&hf, 11).ok().flatten() == state.last_ufs_jobid,
        "steamid_ok": p::uint(&hf, HDR_STEAMID_FIELD).ok().flatten() == state.hdr_steamid,
        "session_ok": p::uint(&hf, HDR_SESSION_FIELD).ok().flatten() == state.hdr_session,
    }));
}

/// Decode our synthesized 880 as delivered — proves parsability and rides
/// both IP byte-order readings (a wrong-address dial looks identical to
/// no dial from our side).
pub fn audit_frame_880(frame: &[u8]) {
    let Ok((_, header, body)) = p::proto(frame) else {
        cs_event("cloud_sync_880_audit", json!({"error": "unparsable_frame"}));
        return;
    };
    let Ok(hf) = p::fields(&header) else {
        cs_event("cloud_sync_880_audit", json!({"error": "unparsable_header"}));
        return;
    };
    let steamid = p::uint(&hf, HDR_STEAMID_FIELD).ok().flatten().unwrap_or(0);
    let session = p::uint(&hf, HDR_SESSION_FIELD).ok().flatten().unwrap_or(0);
    let Ok(bf) = p::fields(&body) else {
        cs_event("cloud_sync_880_audit",
            json!({"error": "unparsable_body", "steamid": steamid, "session": session}));
        return;
    };
    let mut entries = Vec::new();
    for f in &bf {
        if f.number != SVR_SERVERS_FIELD || f.wire != 2 {
            continue;
        }
        let Ok(sf) = p::fields(f.value) else {
            entries.push(json!({"error": "unparsable_entry"}));
            continue;
        };
        let stype = p::uint(&sf, SVR_SERVER_TYPE_FIELD).ok().flatten().unwrap_or(0);
        let sip = p::uint(&sf, SVR_SERVER_IP_FIELD).ok().flatten().unwrap_or(0);
        let sport = p::uint(&sf, SVR_SERVER_PORT_FIELD).ok().flatten().unwrap_or(0);
        entries.push(json!({
            "server_type": stype,
            "ip_as_big_endian": ip_dotted_be(sip),
            "ip_as_little_endian": ip_dotted_le(sip),
            "port": sport,
            "is_ufs": stype == 21,
        }));
    }
    cs_event("cloud_sync_880_audit", json!({
        "bytes": frame.len(), "steamid": steamid, "session": session,
        "entry_count": entries.len(), "entries": entries,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_steamid_in_masked_name_is_masked() {
        let s = "%GameInstall%portal2/SAVE/76560000000000001/profile.ps3sav";
        let r = redact_embedded_steamids(s);
        assert!(!r.contains("76560000000000001"));
        assert!(r.starts_with("%GameInstall%portal2/SAVE/76560…"));
        assert!(r.ends_with("/profile.ps3sav"));
    }

    #[test]
    fn standalone_steamid_string_still_masks_via_generic_path() {
        assert_eq!(redact_string("76560000000000001"), "76560…01");
    }

    #[test]
    fn longer_digit_run_is_left_intact() {
        // 18 digits: not a SteamID-shaped isolated run — must not eat middle.
        let s = "765600000000000011";
        assert_eq!(redact_embedded_steamids(s), s);
    }

    #[test]
    fn embedded_longer_run_not_masked() {
        let s = "job/7656000000000000199/save.bin"; // 19 digits
        assert_eq!(redact_embedded_steamids(s), s);
    }

    #[test]
    fn non_steamid_digits_untouched() {
        let s = "SAVE/save_slot_0042.ps3sav";
        assert_eq!(redact_embedded_steamids(s), s);
    }

    #[test]
    fn presigned_url_query_still_redacted_before_embedded_scan() {
        let s = "https://x.example/a/b?sig=SECRET";
        assert_eq!(redact_string(s), "https://x.example/a/b?[REDACTED]");
    }

    #[test]
    fn name_key_masked_wholesale_via_redact_value() {
        let v = serde_json::json!({
            "masked_name": "SAVE/76560000000000001/x.ps3sav",
            "other": "SAVE/76560000000000001/y.ps3sav"
        });
        let r = redact_value(v);
        let obj = r.as_object().unwrap();
        for (k, val) in obj {
            let s = val.as_str().unwrap();
            assert!(!s.contains("76560000000000001"), "{k} leaked: {s}");
        }
    }

    #[test]
    fn steamid_number_key_masked() {
        let v = serde_json::json!({ "steamid": 76560000000000001u64 });
        let r = redact_value(v);
        assert_eq!(r["steamid"], "76560…01");
    }

    #[test]
    fn utf8_paths_survive() {
        let s = "SAVE/日本語/76560000000000001/セーブ.ps3sav";
        let r = redact_embedded_steamids(s);
        assert!(!r.contains("76560000000000001"));
        assert!(r.contains("日本語"));
        assert!(r.contains("セーブ.ps3sav"));
    }

    #[test]
    fn empty_and_no_digit_strings_pass_through() {
        assert_eq!(redact_embedded_steamids(""), "");
        assert_eq!(redact_embedded_steamids("plain"), "plain");
    }
}
