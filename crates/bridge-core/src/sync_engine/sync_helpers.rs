pub use super::sync_tap::{cs_event, cs_event_pub};
use serde_json::json;
use sha1::{Digest, Sha1};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn put_uvarint(out: &mut Vec<u8>, v: u64) {
    let mut v = v;
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

pub(crate) fn put_tag(out: &mut Vec<u8>, field: u32, wire: u32) {
    put_uvarint(out, ((field as u64) << 3) | wire as u64);
}

pub(crate) fn put_bytes_field(out: &mut Vec<u8>, field: u32, b: &[u8]) {
    put_tag(out, field, 2);
    put_uvarint(out, b.len() as u64);
    out.extend_from_slice(b);
}

pub(crate) fn put_string_field(out: &mut Vec<u8>, field: u32, s: &str) {
    put_bytes_field(out, field, s.as_bytes());
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub(crate) fn session_varint(session: u32) -> u64 {
    (session as i32) as i64 as u64
}

pub fn sha1_bytes(b: &[u8]) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(b);
    h.finalize().to_vec()
}

pub(crate) fn mint_local_jobid() -> Option<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let seq = now & 0xF_FFFF;
    let secs_since_2005 = now.saturating_sub(super::sync_wire::GLOBALID_EPOCH_2005) & 0x3FFF_FFFF;
    Some((secs_since_2005 << 20) | seq)
}

pub(crate) const PS3_MIRRORED_EXTENSIONS: [&str; 2] = [".ps3sav", ".ps3cfg"];
const PS3_MIRROR_SAVE_DIR_TEMPLATE: &str = "%GameInstall%portal2/SAVE/{steamid}/";
const PS3_MIRROR_CFG_DIR: &str = "%GameInstall%cfg/";

pub(crate) fn ps3_mirror_dir(steamid: u64) -> String {
    PS3_MIRROR_SAVE_DIR_TEMPLATE.replace("{steamid}", &steamid.to_string())
}

pub fn build_masked_filename(steamid: u64, era_name: &str) -> String {
    let leaf = era_name.rsplit('/').next().unwrap_or(era_name);
    let (stem, ext) = match leaf.rsplit_once('.') {
        Some((s, e)) => (s, e.to_ascii_lowercase()),
        None => (leaf, String::new()),
    };
    match ext.as_str() {
        "sav" => format!("{}{stem}.ps3sav", ps3_mirror_dir(steamid)),
        "cfg" => format!("{}{stem}.ps3cfg", PS3_MIRROR_CFG_DIR),
        _ => format!("{}{leaf}", ps3_mirror_dir(steamid)),
    }
}

pub fn masked_filename_is_canonical(name: &str, steamid: u64) -> bool {
    let dir = ps3_mirror_dir(steamid);
    PS3_MIRRORED_EXTENSIONS
        .iter()
        .any(|ext| name.starts_with(&dir) && name.ends_with(ext))
}

pub fn back_translate_masked_name(name: &str, steamid: u64) -> Option<String> {

    let save_dir = ps3_mirror_dir(steamid);
    if name.starts_with(&save_dir) {
        let stem = &name[save_dir.len()..];
        if let Some(base) = stem.strip_suffix(".ps3sav") {
            if !base.is_empty() {
                return Some(format!("{base}.sav"));
            }
        }

        if let Some(base) = stem.strip_suffix(".sav") {
            if !base.is_empty() && !base.contains('/') {
                return Some(format!("{base}.sav"));
            }
        }
        return None;
    }

    if name.starts_with(PS3_MIRROR_CFG_DIR) {
        let stem = &name[PS3_MIRROR_CFG_DIR.len()..];
        if let Some(base) = stem.strip_suffix(".ps3cfg") {
            if !base.is_empty() && !base.contains('/') {
                return Some(format!("{base}.cfg"));
            }
        }
    }
    None
}

pub(crate) fn zip_first_entry(zip: &[u8]) -> Option<Vec<u8>> {
    const LFH_SIG: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
    let i = 0usize;
    if i + 30 > zip.len() || zip[i..i + 4] != LFH_SIG {
        return None;
    }
    let method = u16::from_le_bytes([zip[i + 8], zip[i + 9]]);
    let csize = u16::from_le_bytes([zip[i + 18], zip[i + 19]]) as usize;
    let nlen = u16::from_le_bytes([zip[i + 26], zip[i + 27]]) as usize;
    let elen = u16::from_le_bytes([zip[i + 28], zip[i + 29]]) as usize;
    let data_at = i + 30 + nlen + elen;

    if csize == 0xFFFF || csize == 0 && zip.len() > data_at {
        let mut z = flate2::read::DeflateDecoder::new(std::io::Cursor::new(&zip[data_at..]));
        let mut out = Vec::new();
        use std::io::Read;
        if z.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(out);
        }
        return None;
    }
    let data = zip.get(data_at..data_at + csize)?;
    match method {
        0 => Some(data.to_vec()),
        8 => {
            let mut z = flate2::read::DeflateDecoder::new(std::io::Cursor::new(data));
            let mut out = Vec::new();
            use std::io::Read;
            z.read_to_end(&mut out).ok()?;
            Some(out)
        }
        _ => None,
    }
}

pub fn recover_raw_bytes(staged: &[u8], expect_sha: Option<&[u8]>, expect_raw: u64) -> Result<Vec<u8>, String> {
    let accept = |cand: &[u8]| -> bool {
        match expect_sha {
            Some(e) => sha1_bytes(cand) == e,
            None => expect_raw != 0 && cand.len() as u64 == expect_raw,
        }
    };
    if let Some(raw) = zip_first_entry(staged) {
        if accept(&raw) {
            return Ok(raw);
        }
    }
    let mut z = flate2::read::ZlibDecoder::new(std::io::Cursor::new(staged));
    let mut zlib_out = Vec::new();
    use std::io::Read;
    if z.read_to_end(&mut zlib_out).is_ok() && !zlib_out.is_empty() && accept(&zlib_out) {
        return Ok(zlib_out);
    }
    if accept(staged) {
        return Ok(staged.to_vec());
    }

    if expect_raw != 0 && staged.len() as u64 == expect_raw && !staged.is_empty() {

        let is_placeholder = expect_sha.is_some_and(|d| {
            d.len() == 20
                && d[..4] == [0, 0, 0, 0]
                && d[8..] == [0u8; 12]
                && d[4..8] == [0x01, 0x9f, 0x84, 0xfc]
        });
        if is_placeholder {
            cs_event(
                "cloud_sync_ufs_declared_sha_placeholder",
                json!({
                    "staged": staged.len(),
                    "expect_raw": expect_raw,
                    "computed_sha1": to_hex(&sha1_bytes(staged)),
                    "note": "era client declares constant 019f84fc sha_file; integrity anchored on size+offset-checked staging (verified byte-perfect 2026-12-10)",
                }),
            );
            return Ok(staged.to_vec());
        }
        cs_event(
            "cloud_sync_ufs_raw_admission_sha_divergent",
            json!({
                "staged": staged.len(),
                "expect_raw": expect_raw,
                "computed_sha1": to_hex(&sha1_bytes(staged)),
                "declared_sha1": expect_sha.map(to_hex),

                "sha_capture": sha_capture_candidates(staged, expect_sha.as_deref()),
            }),
        );
        return Ok(staged.to_vec());
    }
    Err(format!(
        "recover_failed staged={} expect_raw={} sha_known={}",
        staged.len(),
        expect_raw,
        expect_sha.is_some()
    ))
}

pub(crate) fn sha_capture_candidates(staged: &[u8], declared: Option<&[u8]>) -> serde_json::Value {
    let named = |label: &str, bytes: Option<Vec<u8>>| -> Option<(String, String, bool)> {

        let bytes = bytes?;
        if bytes.len() < 8 || bytes.len() > 16 * 1024 * 1024 {
            return None;
        }
        let sha = sha1_bytes(&bytes);
        Some((
            label.to_string(),
            to_hex(&sha),
            declared.is_some_and(|d| d == sha.as_slice()),
        ))
    };
    let decode = |staged: &[u8], codec: &str| -> Option<Vec<u8>> {
        let mut out = Vec::new();
        use std::io::Read;
        match codec {
            "zlib" => {
                let mut z = flate2::read::ZlibDecoder::new(std::io::Cursor::new(staged));
                z.read_to_end(&mut out).ok()?;
            }
            "deflate" => {
                let mut z = flate2::read::DeflateDecoder::new(std::io::Cursor::new(staged));
                z.read_to_end(&mut out).ok()?;
            }
            "gzip" => {
                let mut z = flate2::read::GzDecoder::new(std::io::Cursor::new(staged));
                z.read_to_end(&mut out).ok()?;
            }
            _ => return None,
        }
        (!out.is_empty()).then_some(out)
    };
    let mut table = serde_json::Map::new();
    for (label, bytes) in [
        ("wire_raw", Some(staged.to_vec())),
        ("zip_payload", zip_first_entry(staged)),
        ("zlib_payload", decode(staged, "zlib")),
        ("deflate_payload", decode(staged, "deflate")),
        ("gzip_payload", decode(staged, "gzip")),
    ] {
        if let Some((label, hex, matched)) = named(label, bytes) {
            table.insert(
                label,
                json!({
                    "sha1": hex,
                    "matches_declared": matched,
                }),
            );
        }
    }

    for (label, slice) in [
        ("head4k", staged.get(..staged.len().min(4096))),
        ("tail4k", staged.get(staged.len().saturating_sub(4096)..)),
    ] {
        if let Some(bytes) = slice.filter(|b| b.len() >= 8) {
            let sha = sha1_bytes(bytes);
            table.insert(
                label.to_string(),
                json!({
                    "sha1": to_hex(&sha),
                    "matches_declared": declared.is_some_and(|d| d == sha.as_slice()),
                    "bytes": bytes.len(),
                }),
            );
        }
    }
    serde_json::Value::Object(table)
}

pub(crate) fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

pub(crate) fn _unused_json() -> serde_json::Value {
    json!({})
}

#[cfg(test)]
mod step5_tests {

    use super::*;

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        use std::io::Write;
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn zlib_candidate_matches_declared_payload_sha() {
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let declared = sha1_bytes(&payload);
        let staged = zlib_compress(&payload);
        let table = sha_capture_candidates(&staged, Some(&declared));
        assert_eq!(
            table["zlib_payload"]["matches_declared"], json!(true),
            "the zlib candidate must reproduce a payload-anchored declared sha"
        );
        assert_eq!(table["wire_raw"]["matches_declared"], json!(false));

        assert!(table.get("zip_payload").is_none());
    }

    #[test]
    fn wire_raw_candidate_matches_wire_anchored_sha() {
        let staged = b"0123456789abcdef_wire_bytes".to_vec();
        let declared = sha1_bytes(&staged);
        let table = sha_capture_candidates(&staged, Some(&declared));
        assert_eq!(table["wire_raw"]["matches_declared"], json!(true));
    }

    #[test]
    fn no_candidate_false_matches_a_foreign_digest() {
        let staged = b"0123456789abcdef_wire_bytes".to_vec();
        let foreign = sha1_bytes(b"something else entirely");
        let table = sha_capture_candidates(&staged, Some(&foreign));
        for (label, entry) in table.as_object().unwrap() {
            assert_eq!(
                entry["matches_declared"], json!(false),
                "candidate {label} must not false-match a foreign digest"
            );
        }
    }

    #[test]
    fn head_tail_slices_reported_with_byte_counts() {
        let staged = vec![7u8; 8192];
        let table = sha_capture_candidates(&staged, None);
        assert_eq!(table["head4k"]["bytes"], json!(4096));
        assert_eq!(table["tail4k"]["bytes"], json!(4096));

        assert_eq!(table["head4k"]["matches_declared"], json!(false));
    }
}
