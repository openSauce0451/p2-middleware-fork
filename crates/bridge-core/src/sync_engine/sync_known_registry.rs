use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use super::sync_tap::cs_event;
use serde_json::json;

static ENABLED: AtomicBool = AtomicBool::new(true);

pub struct KnownFileRecord {
    pub era_name: String,
    pub masked_name: String,
    pub sha1_hex: String,
    pub size: u32,
    pub declared_ts: Option<u64>,
}

fn registry_dir() -> Option<PathBuf> {
    std::env::var_os("P2_SYNC_KNOWN_REGISTRY").map(PathBuf::from)
}

fn ensure_dir() -> Option<PathBuf> {
    if !ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    let Some(base) = registry_dir() else {

        static ANNOUNCED: AtomicBool = AtomicBool::new(false);
        if !ANNOUNCED.swap(true, Ordering::Relaxed) {
            cs_event(
                "cloud_sync_known_registry_disabled",
                json!({"reason": "P2_SYNC_KNOWN_REGISTRY not set"}),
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
        cs_event(
            "cloud_sync_known_registry_failed",
            json!({"reason": reason}),
        );
    }
}

fn record_name(masked_name: &str) -> String {

    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in masked_name.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}.known")
}

pub fn remember_upload(r: &KnownFileRecord) {
    let Some(base) = ensure_dir() else { return };
    let path = base.join(record_name(&r.masked_name));
    let ts = r.declared_ts.map(|t| t.to_string()).unwrap_or_default();
    let body = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        r.era_name, r.masked_name, r.sha1_hex, r.size, ts
    );
    let write_res = (|| -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        {
            let mut f = fs::File::create(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            }
            f.write_all(body.as_bytes())?;
        }
        fs::rename(&tmp, &path)
    })();
    if let Err(e) = write_res {

        let _ = e;
        cs_event(
            "cloud_sync_known_registry_write_failed",
            json!({"masked_name_tail": r.masked_name.chars().rev().take(24).collect::<String>()}),
        );
    }
}

pub fn forget_deleted(masked_name: &str) {
    let Some(base) = ensure_dir() else { return };
    let path = base.join(record_name(masked_name));
    if path.exists() {
        if let Err(e) = fs::remove_file(&path) {
            disable(&e.to_string());
        }
    }
}

pub fn load_all() -> Vec<KnownFileRecord> {
    let Some(base) = ensure_dir() else { return Vec::new() };
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&base) else {
        return out;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("known") {
            continue;
        }
        if let Some(r) = read_record(&p) {
            out.push(r);
        }
    }
    out
}

fn read_record(path: &Path) -> Option<KnownFileRecord> {
    let text = fs::read_to_string(path).ok()?;
    let mut it = text.lines();
    let era_name = it.next()?.trim().to_string();
    let masked_name = it.next()?.trim().to_string();
    let sha1_hex = it.next()?.trim().to_string();
    let size: u32 = it.next()?.trim().parse().ok()?;
    let ts_line = it.next().map(|l| l.trim()).unwrap_or("");
    let declared_ts = if ts_line.is_empty() { None } else { ts_line.parse().ok() };
    if era_name.is_empty() || masked_name.is_empty() {
        return None;
    }
    Some(KnownFileRecord {
        era_name,
        masked_name,
        sha1_hex,
        size,
        declared_ts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    static REG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p2-known-reg-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();

        unsafe { std::env::set_var("P2_SYNC_KNOWN_REGISTRY", &d) };
        ENABLED.store(true, Ordering::Relaxed);
        d
    }

    fn rec(era: &str, sha: &str, sz: u32) -> KnownFileRecord {

        KnownFileRecord {
            era_name: era.into(),
            masked_name: format!("p2:{era}"),
            sha1_hex: sha.into(),
            size: sz,
            declared_ts: Some(1_700_000_000),
        }
    }

    #[test]
    fn roundtrip_and_delete() {
        let _g = REG_LOCK.lock().unwrap();
        let _d = temp_dir("rt");
        remember_upload(&rec("SAVE/123/a.sav", "aa11", 10));
        remember_upload(&rec("SAVE/123/b.sav", "bb22", 20));
        let all = load_all();
        assert_eq!(all.len(), 2);
        let a = all.iter().find(|r| r.era_name.ends_with("a.sav")).unwrap();
        assert_eq!(a.sha1_hex, "aa11");
        assert_eq!(a.size, 10);
        assert_eq!(a.declared_ts, Some(1_700_000_000));

        let mut newer = rec("SAVE/123/a.sav", "aa99", 11);
        newer.masked_name = format!("p2:SAVE/123/a.sav");
        remember_upload(&newer);
        let all = load_all();
        assert_eq!(all.len(), 2);
        let a = all.iter().find(|r| r.era_name.ends_with("a.sav")).unwrap();
        assert_eq!(a.sha1_hex, "aa99");

        forget_deleted("p2:SAVE/123/a.sav");
        let all = load_all();
        assert_eq!(all.len(), 1);
        assert!(all[0].era_name.ends_with("b.sav"));
        let _ = fs::remove_dir_all(&_d);
    }

    #[test]
    fn corrupt_records_are_skipped_not_fatal() {
        let _g = REG_LOCK.lock().unwrap();
        let d = temp_dir("corrupt");
        remember_upload(&rec("SAVE/x.sav", "cc33", 5));

        fs::write(d.join("garbage.known"), "not\na\nvalid\nrecord\nhere").unwrap();
        let all = load_all();
        assert_eq!(all.len(), 1);
        let _ = fs::remove_dir_all(&d);
    }
}
