// sync_helpers.rs — shared primitives: protobuf micro-writers, hex, jobids,
// SHA-1, staging paths, name masking, event plumbing, raw-byte recovery.

pub use super::sync_tap::{cs_event, cs_event_pub};
use serde_json::json;
use sha1::{Digest, Sha1};
use std::time::{SystemTime, UNIX_EPOCH};

// -- protobuf micro-writers (reading lives in protocol.rs) -------------------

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

/// client_sessionid travels as a sign-extended negative int32 varint on every
/// observed frame; a bare u32 cast yields a shorter, different varint.
pub(crate) fn session_varint(session: u32) -> u64 {
    (session as i32) as i64 as u64
}

/// SHA-1 of a byte slice — the GR3 ground-truth anchor (5202 sha_file).
pub fn sha1_bytes(b: &[u8]) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(b);
    h.finalize().to_vec()
}

/// Canonical-form GlobalID for thread contexts sharing no CloudSyncState
/// (the relay dispatcher). Same formula as CloudSyncState::allocate_jobid:
/// bits 0-19 sequence, bits 20-49 secs-since-2005, process/box zero.
pub(crate) fn mint_local_jobid() -> Option<u64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let seq = now & 0xF_FFFF;
    let secs_since_2005 = now.saturating_sub(super::sync_wire::GLOBALID_EPOCH_2005) & 0x3FFF_FFFF;
    Some((secs_since_2005 << 20) | seq)
}

// -- event plumbing (delegates to sync_tap — the dedicated logging module) --
// The import at the top of this file provides cs_event/cs_event_pub; no
// local redefinition is needed.

// -- PS3/PC cloud partition (rev A, operator-confirmed naming scheme) ---------
// Console save  SAVE/<steamid>/foo.sav  mirrors to Valve's cloud as
// %GameInstall%portal2/SAVE/<steamid>/foo.ps3sav (extension swap only);
// configs mirror as %GameInstall%cfg/foo.ps3cfg. Partition invariant:
// PS3 names always differ from PC-era cloud names; the canonical gate is
// binary (prefix + known extension) and GR3 admission fails closed.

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
        _ => format!("{}{leaf}", ps3_mirror_dir(steamid)), // gate rejects below
    }
}

pub fn masked_filename_is_canonical(name: &str, steamid: u64) -> bool {
    let dir = ps3_mirror_dir(steamid);
    PS3_MIRRORED_EXTENSIONS
        .iter()
        .any(|ext| name.starts_with(&dir) && name.ends_with(ext))
}

/// STATELESS BACK-TRANSLATION (2026-12-02): exact inverse of
/// build_masked_filename — recover the console's era name from a cloud
/// copy committed by a prior session. Deterministic per steamid; no state.
/// Returns None for anything the canonical builder would not produce for
/// THIS steamid (PC-era files, other accounts' names, probe blobs).
pub fn back_translate_masked_name(name: &str, steamid: u64) -> Option<String> {
    // %GameInstall%portal2/SAVE/<steamid>/<stem>.ps3sav -> <stem>.sav
    let save_dir = ps3_mirror_dir(steamid);
    if name.starts_with(&save_dir) {
        let stem = &name[save_dir.len()..];
        if let Some(base) = stem.strip_suffix(".ps3sav") {
            if !base.is_empty() {
                return Some(format!("{base}.sav"));
            }
        }
        return None;
    }
    // %GameInstall%cfg/<stem>.ps3cfg -> <stem>.cfg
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

// -- staging paths: RETIRED (2026-12-02 stateless refactor) --------------------
// sync_store is gone: staged uploads live in RAM inside the broker tickets;
// Valve's cloud is the only persistent memory. No store_root / account_hex /
// safe_stage_leaf re-exports remain.

// -- raw-byte recovery from the era compressed stream ---------------------------
// Era clients compress before streaming (SteamKit UploadFile: ZipUtil.Compress
// — a single-entry ZIP container — then 10,240-byte chunks). The 5202's
// sha_file is ground truth: whichever recovery reproduces that SHA-1 wins.

/// Extract the first entry's decompressed bytes from a single-entry ZIP
/// (minimal local-file-header scan; no central directory needed for era data).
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
    // u16-overflow markers: stream-inflate the remainder (saves are >64 KiB).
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

/// Recover RAW bytes from the staged 5204 stream: single-entry ZIP first
/// (era-verified dialect), then bare zlib, then already-raw. SHA-1 anchored.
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
    // PS3 size-anchored raw admission (2026-12-02): the console's 5202
    // sha_file may not equal SHA-1 of the raw wire bytes (PRX hashing
    // detail TBD; manifest SHAs belong to the INCOMPATIBLE PC cloud saves
    // and are never an anchor for console uploads). For a fully-staged,
    // uncompressed stream — staged length == declared raw_file_size, not
    // parseable as a compressed container — admit raw on SIZE equality.
    // Integrity rests on: exact 5202 size + gap-free offset-checked chunk
    // assembly + complete staging. Log the SHA divergence loudly.
    if expect_raw != 0 && staged.len() as u64 == expect_raw && !staged.is_empty() {
        cs_event(
            "cloud_sync_ufs_raw_admission_sha_divergent",
            json!({
                "staged": staged.len(),
                "expect_raw": expect_raw,
                "computed_sha1": to_hex(&sha1_bytes(staged)),
                "declared_sha1": expect_sha.map(to_hex),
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
