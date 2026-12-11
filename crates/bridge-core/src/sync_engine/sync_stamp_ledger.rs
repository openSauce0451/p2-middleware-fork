use super::sync_tap::cs_event;
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

static ENABLED: AtomicBool = AtomicBool::new(true);

#[cfg(test)]
pub(crate) static STAMP_LEDGER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) const CLOCK_SKEW_REPORT_SECS: u64 = 300;

fn ledger_dir() -> Option<PathBuf> {
    std::env::var_os("P2_SYNC_STAMP_LEDGER").map(PathBuf::from)
}

fn ensure_dir() -> Option<PathBuf> {
    if !ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    let Some(base) = ledger_dir() else {

        static ANNOUNCED: AtomicBool = AtomicBool::new(false);
        if !ANNOUNCED.swap(true, Ordering::Relaxed) {
            cs_event(
                "cloud_sync_stamp_ledger_disabled",
                json!({"reason": "P2_SYNC_STAMP_LEDGER not set"}),
            );
        }
        return None;
    };
    if let Err(e) = fs::create_dir_all(&base) {
        disable(&e.to_string());
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
    }
    Some(base)
}

fn disable(reason: &str) {
    if ENABLED.swap(false, Ordering::Relaxed) {
        cs_event("cloud_sync_stamp_ledger_disabled", json!({"reason": reason}));
    }
}

fn steam_key(steamid: u64) -> String {
    let hex = super::sync_helpers::to_hex(&super::sync_helpers::sha1_bytes(
        steamid.to_string().as_bytes(),
    ));
    hex.chars().take(12).collect()
}

fn cn_path(base: &Path, steamid: u64) -> PathBuf {
    base.join(format!("cn-{}.txt", steam_key(steamid)))
}

fn ts_path(base: &Path, steamid: u64) -> PathBuf {
    base.join(format!("uts-{}.bin", steam_key(steamid)))
}

fn atomic_write(final_path: &Path, bytes: &[u8]) -> bool {
    let tmp_path = final_path.with_extension("tmp");
    if let Err(e) = fs::write(&tmp_path, bytes) {
        disable(&e.to_string());
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = fs::rename(&tmp_path, final_path) {
        let _ = fs::remove_file(&tmp_path);
        disable(&e.to_string());
        return false;
    }
    true
}

fn quarantine(path: &Path) {
    let bad = path.with_extension("bad");
    if fs::rename(path, &bad).is_ok() {
        cs_event(
            "cloud_sync_stamp_ledger_record_quarantined",
            json!({"record": bad.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()}),
        );
    }
}

pub(crate) fn load_change_number(steamid: u64) -> Option<u64> {
    let Some(base) = ensure_dir() else { return None };
    let path = cn_path(&base, steamid);
    let Ok(bytes) = fs::read(&path) else { return None };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        quarantine(&path);
        return None;
    };
    match text.trim().parse::<u64>() {
        Ok(v) if v <= (1 << 63) => Some(v),
        _ => {
            quarantine(&path);
            None
        }
    }
}

pub(crate) fn store_change_number(steamid: u64, value: u64) {
    let Some(base) = ensure_dir() else { return };
    let path = cn_path(&base, steamid);
    let body = format!("{value}\n");
    if atomic_write(&path, body.as_bytes()) {
        cs_event(
            "cloud_sync_change_number_persisted",
            json!({"seed": value}),
        );
    }
}

pub(crate) fn load_upload_ts(steamid: u64, masked_name: &str) -> Option<u64> {
    let Some(base) = ensure_dir() else { return None };
    let path = ts_path(&base, steamid);
    let Ok(bytes) = fs::read(&path) else { return None };
    decode_ts_records(&bytes, masked_name)
}

pub(crate) fn store_upload_ts(steamid: u64, masked_name: &str, ts: u64) {
    let Some(base) = ensure_dir() else { return };
    let path = ts_path(&base, steamid);
    let mut body: Vec<u8> = Vec::new();

    if let Ok(existing) = fs::read(&path) {
        if let Some(records) = decode_ts_all(&existing) {
            for (name, old_ts) in records {
                if name != masked_name {
                    encode_ts_record(&mut body, &name, old_ts);
                }
            }
        }

    }
    encode_ts_record(&mut body, masked_name, ts);
    if atomic_write(&path, &body) {
        cs_event(
            "cloud_sync_upload_ts_ledgered",
            json!({"masked_name": masked_name, "console_ts": ts}),
        );
    }
}

fn encode_ts_record(out: &mut Vec<u8>, name: &str, ts: u64) {
    out.extend_from_slice(&(name.len() as u64).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&ts.to_le_bytes());
}

fn decode_ts_all(payload: &[u8]) -> Option<Vec<(String, u64)>> {
    let mut c = 0usize;
    let mut records = Vec::new();
    while c < payload.len() {
        if c + 8 > payload.len() {
            return None;
        }
        let nlen = u64::from_le_bytes(payload[c..c + 8].try_into().ok()?) as usize;
        c += 8;
        if c + nlen > payload.len() || nlen == 0 || nlen > 1024 {
            return None;
        }
        let name = std::str::from_utf8(&payload[c..c + nlen]).ok()?.to_string();
        c += nlen;
        if c + 8 > payload.len() {
            return None;
        }
        let ts = u64::from_le_bytes(payload[c..c + 8].try_into().ok()?);
        c += 8;
        records.push((name, ts));
    }
    Some(records)
}

fn decode_ts_records(payload: &[u8], masked_name: &str) -> Option<u64> {

    decode_ts_all(payload)?.into_iter().find(|(n, _)| n == masked_name).map(|(_, t)| t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "p2-stamp-ledger-test-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn armed(tag: &str) -> PathBuf {
        let base = temp_dir(tag);

        unsafe { std::env::set_var("P2_SYNC_STAMP_LEDGER", &base) };
        ENABLED.store(true, Ordering::Relaxed);
        base
    }

    #[test]
    fn change_number_roundtrip_never_regresses() {
        let _g = super::STAMP_LEDGER_TEST_LOCK.lock().unwrap();
        let base = armed("cn");
        store_change_number(0xA, 500);
        assert_eq!(load_change_number(0xA), Some(500));
        store_change_number(0xA, 523);
        assert_eq!(load_change_number(0xA), Some(523));

        store_change_number(0xB, 5);
        assert_eq!(load_change_number(0xB), Some(5));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn upload_ts_roundtrip_and_replace() {
        let _g = super::STAMP_LEDGER_TEST_LOCK.lock().unwrap();
        let base = armed("ts");
        let steamid = 0x0110_0001_2345_6789;
        let name_a = "%GameInstall%portal2/SAVE/123/a.ps3sav";
        let name_b = "%GameInstall%portal2/SAVE/123/b.ps3sav";
        store_upload_ts(steamid, name_a, 1_000);
        store_upload_ts(steamid, name_b, 2_000);
        assert_eq!(load_upload_ts(steamid, name_a), Some(1_000));
        assert_eq!(load_upload_ts(steamid, name_b), Some(2_000));

        store_upload_ts(steamid, name_a, 3_000);
        assert_eq!(load_upload_ts(steamid, name_a), Some(3_000));
        assert_eq!(load_upload_ts(steamid, name_b), Some(2_000), "other records preserved");

        store_upload_ts(steamid + 1, name_a, 9_999);
        assert_eq!(load_upload_ts(steamid, name_a), Some(3_000));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn corrupt_ts_file_yields_none_never_fabricates() {
        let _g = super::STAMP_LEDGER_TEST_LOCK.lock().unwrap();
        let base = armed("corrupt");
        let steamid = 0xC0FE;
        let name = "%GameInstall%portal2/SAVE/123/x.ps3sav";
        store_upload_ts(steamid, name, 777);
        let path = ts_path(&base, steamid);
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
        assert_eq!(load_upload_ts(steamid, name), None);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn absent_ledger_is_fail_soft() {
        let _g = super::STAMP_LEDGER_TEST_LOCK.lock().unwrap();
        let base = armed("absent");

        assert_eq!(load_upload_ts(0xD, "nothing"), None);
        assert_eq!(load_change_number(0xD), None);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn decode_ts_all_schema_checks() {
        assert_eq!(decode_ts_all(&[]), Some(vec![]));

        assert_eq!(decode_ts_all(&[0u8; 4]), None);

        let mut p = Vec::new();
        p.extend_from_slice(&3u64.to_le_bytes());
        assert_eq!(decode_ts_all(&p), None);

        let mut q = Vec::new();
        q.extend_from_slice(&5000u64.to_le_bytes());
        assert_eq!(decode_ts_all(&q), None);
    }
}
