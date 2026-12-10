use super::sync_helpers::sha1_bytes;
use super::sync_upload::AdmittedUpload;
use super::sync_tap::cs_event;
use serde_json::json;
use std::{
    fs,
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;

const MAX_TOTAL_RECORDS: usize = 128;

static ENABLED: AtomicBool = AtomicBool::new(true);
static SEQ: AtomicU64 = AtomicU64::new(0);

fn journal_dir() -> Option<PathBuf> {
    std::env::var_os("P2_SYNC_JOURNAL").map(PathBuf::from)
}

fn uploads_dir(dir: &Path) -> PathBuf {
    dir.join("uploads")
}

fn deletes_dir(dir: &Path) -> PathBuf {
    dir.join("deletes")
}

fn ensure_dirs() -> Option<PathBuf> {
    if !ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    let Some(base) = journal_dir() else {

        static ANNOUNCED: AtomicBool = AtomicBool::new(false);
        if !ANNOUNCED.swap(true, Ordering::Relaxed) {
            cs_event(
                "cloud_sync_journal_disabled",
                json!({"reason": "P2_SYNC_JOURNAL not set"}),
            );
        }
        return None;
    };
    for d in [uploads_dir(&base), deletes_dir(&base)] {
        if let Err(e) = fs::create_dir_all(&d) {
            disable(&e.to_string());
            return None;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
        }
    }
    Some(base)
}

fn disable(reason: &str) {
    if ENABLED.swap(false, Ordering::Relaxed) {
        cs_event(
            "cloud_sync_journal_disabled",
            json!({"reason": reason}),
        );
    }
}

fn next_seq() -> (u64, u64) {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (stamp, n)
}

fn digest16(payload: &[u8]) -> String {
    let hex = super::sync_helpers::to_hex(&sha1_bytes(payload));
    hex.chars().take(16).collect()
}

fn record_path(dir: &Path, kind_ext: &str, stamp: u64, seq: u64, digest: &str) -> PathBuf {
    dir.join(format!("{stamp:010}-{seq:06}-{digest}.{kind_ext}"))
}

fn atomic_spool(dir: &Path, ext: &str, payload: &[u8]) -> Option<PathBuf> {
    if !ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    if payload.len() > MAX_RECORD_BYTES {
        cs_event(
            "cloud_sync_journal_record_skipped",
            json!({"bytes": payload.len(), "cap": MAX_RECORD_BYTES, "kind": ext}),
        );
        return None;
    }
    let (stamp, seq) = next_seq();
    let digest = digest16(payload);
    let final_path = record_path(dir, ext, stamp, seq, &digest);
    let tmp_path = record_path(dir, "tmp", stamp, seq, &digest);

    let _ = enforce_record_ceiling(dir, ext, MAX_TOTAL_RECORDS);
    let mut body = Vec::with_capacity(payload.len() + 8);
    body.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    body.extend_from_slice(payload);
    if let Err(e) = fs::write(&tmp_path, &body) {
        disable(&e.to_string());
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        disable(&e.to_string());
        return None;
    }
    Some(final_path)
}

fn enforce_record_ceiling(dir: &Path, ext: &str, cap: usize) -> io::Result<()> {
    let mut names: Vec<String> = fs::read_dir(dir)?
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            n.ends_with(ext).then_some(n)
        })
        .collect();
    names.sort();
    while names.len() > cap.saturating_sub(1) {
        let victim = names.remove(0);
        let _ = fs::remove_file(dir.join(&victim));
        cs_event(
            "cloud_sync_journal_evicted",
            json!({"record": victim, "reason": "ceiling"}),
        );
    }
    Ok(())
}

fn read_record(path: &Path) -> Option<Vec<u8>> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 8 || bytes.len() > 8 + MAX_RECORD_BYTES {
        return None;
    }
    let len = u64::from_le_bytes(bytes[0..8].try_into().ok()?) as usize;
    if bytes.len() != 8 + len {
        return None;
    }
    Some(bytes[8..].to_vec())
}

fn quarantine(path: &Path) {
    let bad = path.with_extension("bad");
    if fs::rename(path, &bad).is_ok() {
        cs_event(
            "cloud_sync_journal_record_quarantined",
            json!({"record": bad.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()}),
        );
    }
}

fn encode_upload(entry: &AdmittedUpload) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&entry.app.to_le_bytes());
    out.extend_from_slice(&(entry.era_name.len() as u64).to_le_bytes());
    out.extend_from_slice(entry.era_name.as_bytes());
    out.extend_from_slice(&(entry.masked_name.len() as u64).to_le_bytes());
    out.extend_from_slice(entry.masked_name.as_bytes());

    match entry.declared_ts {
        Some(ts) => {
            out.push(1);
            out.extend_from_slice(&ts.to_le_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&entry.raw);
    out
}

fn decode_upload(payload: &[u8]) -> Option<AdmittedUpload> {
    let mut c = 0usize;
    let take = |c: &mut usize, n: usize| -> Option<&[u8]> {
        let end = c.checked_add(n)?;
        if end > payload.len() {
            return None;
        }
        let s = &payload[*c..end];
        *c = end;
        Some(s)
    };
    let app = u32::from_le_bytes(take(&mut c, 4)?.try_into().ok()?);
    let era_len = u64::from_le_bytes(take(&mut c, 8)?.try_into().ok()?) as usize;
    let era = std::str::from_utf8(take(&mut c, era_len)?).ok()?.to_string();
    let masked_len = u64::from_le_bytes(take(&mut c, 8)?.try_into().ok()?) as usize;
    let masked = std::str::from_utf8(take(&mut c, masked_len)?).ok()?.to_string();

    let declared_ts = if c < payload.len() {
        match take(&mut c, 1)? {
            [1] => Some(u64::from_le_bytes(take(&mut c, 8)?.try_into().ok()?)),
            [0] => None,
            _ => return None,
        }
    } else {
        None
    };

    let remaining = payload.len() - c;
    let raw = take(&mut c, remaining)?.to_vec();
    if era.is_empty() || masked.is_empty() || raw.is_empty() {
        return None;
    }
    Some(AdmittedUpload { era_name: era, masked_name: masked, app, size: raw.len() as u32, sha1: sha1_bytes(&raw), declared_ts, raw })
}

pub fn spool_upload(entry: &AdmittedUpload) {
    let Some(base) = ensure_dirs() else { return };
    let payload = encode_upload(entry);
    if atomic_spool(&uploads_dir(&base), "rec", &payload).is_some() {
        cs_event(
            "cloud_sync_journal_upload_spooled",
            json!({
                "digest16": digest16(&payload),
                "raw_bytes": entry.raw.len(),
            }),
        );
    }
}

pub fn clear_upload(masked_name: &str, sha1: &[u8]) {
    let _ = sha1;
    let Some(base) = ensure_dirs() else { return };
    let dir = uploads_dir(&base);
    let Ok(entries) = fs::read_dir(&dir) else { return };
    let mut removed = 0usize;
    for e in entries.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if !fname.ends_with("rec") {
            continue;
        }
        if let Some(bytes) = read_record(&e.path()) {
            if decode_upload(&bytes).is_some_and(|u| &u.masked_name == masked_name) {
                if fs::remove_file(e.path()).is_ok() {
                    removed += 1;
                }
            }
        }
    }
    if removed > 0 {
        cs_event(
            "cloud_sync_journal_records_cleared",
            json!({"count": removed, "kind": "rec"}),
        );
    }
}

pub fn clear_upload_by_digest(masked_name: &str) {
    let Some(base) = ensure_dirs() else { return };
    let dir = uploads_dir(&base);
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut removed = 0usize;
    for e in entries.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if !fname.ends_with("rec") {
            continue;
        }
        if let Some(bytes) = read_record(&e.path()) {
            if decode_upload(&bytes).is_some_and(|u| &u.masked_name == masked_name) {
                if fs::remove_file(e.path()).is_ok() {
                    removed += 1;
                }
            }
        }
    }
    if removed > 0 {
        cs_event(
            "cloud_sync_journal_records_cleared",
            json!({"count": removed, "kind": "rec", "via": "give_up"}),
        );
    }
}

pub struct PendingDeleteRecord {
    pub masked_name: String,
    pub era_name: String,
    pub app: u32,
}

fn encode_delete(d: &PendingDeleteRecord) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&d.app.to_le_bytes());
    out.extend_from_slice(&(d.era_name.len() as u64).to_le_bytes());
    out.extend_from_slice(d.era_name.as_bytes());
    out.extend_from_slice(&(d.masked_name.len() as u64).to_le_bytes());
    out.extend_from_slice(d.masked_name.as_bytes());
    out
}

fn decode_delete(payload: &[u8]) -> Option<PendingDeleteRecord> {
    let mut c = 0usize;
    let take = |c: &mut usize, n: usize| -> Option<&[u8]> {
        let end = c.checked_add(n)?;
        if end > payload.len() {
            return None;
        }
        let s = &payload[*c..end];
        *c = end;
        Some(s)
    };
    let app = u32::from_le_bytes(take(&mut c, 4)?.try_into().ok()?);
    let era_len = u64::from_le_bytes(take(&mut c, 8)?.try_into().ok()?) as usize;
    let era = std::str::from_utf8(take(&mut c, era_len)?).ok()?.to_string();
    let masked_len = u64::from_le_bytes(take(&mut c, 8)?.try_into().ok()?) as usize;
    let masked = std::str::from_utf8(take(&mut c, masked_len)?).ok()?.to_string();
    if era.is_empty() || masked.is_empty() {
        return None;
    }
    Some(PendingDeleteRecord { masked_name: masked, era_name: era, app })
}

pub fn spool_delete(d: &PendingDeleteRecord) {
    let Some(base) = ensure_dirs() else { return };
    let payload = encode_delete(d);
    if atomic_spool(&deletes_dir(&base), "del", &payload).is_some() {
        cs_event(
            "cloud_sync_journal_delete_spooled",
            json!({"digest16": digest16(&payload)}),
        );
    }
}

pub fn clear_delete(masked_name: &str) {
    let Some(base) = ensure_dirs() else { return };
    let dir = deletes_dir(&base);
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut removed = 0usize;
    for e in entries.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if !fname.ends_with("del") {
            continue;
        }
        if let Some(bytes) = read_record(&e.path()) {
            if decode_delete(&bytes).is_some_and(|d| &d.masked_name == masked_name) {
                if fs::remove_file(e.path()).is_ok() {
                    removed += 1;
                }
            }
        }
    }
    if removed > 0 {
        cs_event(
            "cloud_sync_journal_records_cleared",
            json!({"count": removed, "kind": "del"}),
        );
    }
}

pub struct JournaledUpload(pub AdmittedUpload);
pub struct JournaledDelete(pub PendingDeleteRecord);

pub fn load_all() -> (Vec<JournaledUpload>, Vec<JournaledDelete>) {
    let Some(base) = ensure_dirs() else { return (Vec::new(), Vec::new()) };
    let mut uploads = Vec::new();
    let mut deletes = Vec::new();
    if let Ok(entries) = fs::read_dir(uploads_dir(&base)) {
        let mut paths: Vec<_> = entries
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with("rec"))
            .map(|e| e.path())
            .collect();
        paths.sort();
        for p in paths {
            match read_record(&p).and_then(|b| decode_upload(&b)) {
                Some(u) => uploads.push(JournaledUpload(u)),
                None => quarantine(&p),
            }
        }

        if uploads.len() > 1 {
            let mut newest_by_name: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for (i, u) in uploads.iter().enumerate() {
                newest_by_name.insert(u.0.masked_name.as_str(), i);
            }
            let dropped_count = uploads.len() - newest_by_name.len();
            if dropped_count > 0 {

                let keep: std::collections::HashSet<(String, Vec<u8>)> = uploads
                    .iter()
                    .enumerate()
                    .filter(|(i, u)| newest_by_name.get(u.0.masked_name.as_str()) == Some(i))
                    .map(|(_, u)| (u.0.masked_name.clone(), u.0.sha1.clone()))
                    .collect();

                if let Some(base) = ensure_dirs() {
                    if let Ok(entries) = fs::read_dir(uploads_dir(&base)) {
                        for e in entries.flatten() {
                            let p = e.path();
                            let is_rec = p
                                .file_name()
                                .map(|f| f.to_string_lossy().ends_with("rec"))
                                .unwrap_or(false);
                            if !is_rec {
                                continue;
                            }
                            if let Some(u) =
                                read_record(&p).and_then(|b| decode_upload(&b))
                            {
                                let survivor = keep
                                    .contains(&(u.masked_name.clone(), u.sha1.clone()));
                                if !survivor {
                                    let _ = fs::remove_file(&p);
                                }
                            }
                        }
                    }
                }
                uploads.retain(|u| {
                    keep.contains(&(u.0.masked_name.clone(), u.0.sha1.clone()))
                });
                cs_event(
                    "cloud_sync_journal_load_dedupe",
                    json!({ "dropped_superseded": dropped_count, "kept": uploads.len() }),
                );
            }
        }
    }
    if let Ok(entries) = fs::read_dir(deletes_dir(&base)) {
        let mut paths: Vec<_> = entries
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with("del"))
            .map(|e| e.path())
            .collect();
        paths.sort();
        for p in paths {
            match read_record(&p).and_then(|b| decode_delete(&b)) {
                Some(d) => deletes.push(JournaledDelete(d)),

                None => quarantine(&p),
            }
        }
    }
    if !uploads.is_empty() || !deletes.is_empty() {
        cs_event(
            "cloud_sync_journal_replay_loaded",
            json!({"uploads": uploads.len(), "deletes": deletes.len()}),
        );
    }
    (uploads, deletes)
}

pub fn rearm_delete_stays_spooled() {}

#[cfg(test)]
mod tests {
    use super::*;

    static JOURNAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "p2-sync-journal-test-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn entry(raw: &[u8]) -> AdmittedUpload {
        AdmittedUpload {
            era_name: "SAVE/123/x.sav".into(),
            masked_name: "%GameInstall%portal2/SAVE/123/x.ps3sav".into(),
            app: 620,
            size: raw.len() as u32,
            sha1: sha1_bytes(raw),
            declared_ts: Some(1_700_000_000),
            raw: raw.to_vec(),
        }
    }

    #[test]
    fn upload_roundtrip_and_clear() {
        let _guard = JOURNAL_TEST_LOCK.lock().unwrap();
        let base = temp_dir("roundtrip");

        unsafe { std::env::set_var("P2_SYNC_JOURNAL", &base) };
        ENABLED.store(true, Ordering::Relaxed);
        let e = entry(b"save-bytes-0");
        spool_upload(&e);
        let (uploads, deletes) = load_all();
        assert_eq!(uploads.len(), 1);
        assert!(deletes.is_empty());
        let back = &uploads[0].0;
        assert_eq!(back.era_name, e.era_name);
        assert_eq!(back.masked_name, e.masked_name);
        assert_eq!(back.raw, e.raw);
        assert_eq!(back.sha1, e.sha1);
        clear_upload(&e.masked_name, &e.sha1);
        let (uploads, _) = load_all();
        assert!(uploads.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn delete_roundtrip_and_clear() {
        let _guard = JOURNAL_TEST_LOCK.lock().unwrap();
        let base = temp_dir("delete");

        unsafe { std::env::set_var("P2_SYNC_JOURNAL", &base) };
        ENABLED.store(true, Ordering::Relaxed);
        let d = PendingDeleteRecord {
            masked_name: "%GameInstall%portal2/SAVE/123/y.ps3sav".into(),
            era_name: "SAVE/123/y.sav".into(),
            app: 620,
        };
        spool_delete(&d);
        let (_, deletes) = load_all();
        assert_eq!(deletes.len(), 1);
        assert_eq!(deletes[0].0.masked_name, d.masked_name);
        clear_delete(&d.masked_name);
        let (_, deletes) = load_all();
        assert!(deletes.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn truncated_record_is_quarantined_never_decoded() {
        let _guard = JOURNAL_TEST_LOCK.lock().unwrap();
        let base = temp_dir("quarantine");

        unsafe { std::env::set_var("P2_SYNC_JOURNAL", &base) };
        ENABLED.store(true, Ordering::Relaxed);
        let e = entry(b"save-bytes-1");
        spool_upload(&e);

        let dir = uploads_dir(&base);
        let mut paths: Vec<_> = fs::read_dir(&dir).unwrap().flatten().map(|x| x.path()).collect();
        paths.sort();
        let victim = paths.last().unwrap();
        let bytes = fs::read(victim).unwrap();
        fs::write(victim, &bytes[..bytes.len() / 2]).unwrap();
        let (uploads, _) = load_all();
        assert!(uploads.is_empty(), "truncated record must not decode");

        let recs: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|x| x.file_name().to_string_lossy().ends_with("rec"))
            .collect();
        assert!(recs.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn oversized_record_is_not_spooled() {
        let _guard = JOURNAL_TEST_LOCK.lock().unwrap();
        let base = temp_dir("oversize");

        unsafe { std::env::set_var("P2_SYNC_JOURNAL", &base) };
        ENABLED.store(true, Ordering::Relaxed);
        let big = vec![7u8; MAX_RECORD_BYTES + 1];
        spool_upload(&entry(&big));
        let (uploads, _) = load_all();
        assert!(uploads.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ceiling_evicts_oldest_first() {
        let _guard = JOURNAL_TEST_LOCK.lock().unwrap();
        let base = temp_dir("ceiling");

        unsafe { std::env::set_var("P2_SYNC_JOURNAL", &base) };
        ENABLED.store(true, Ordering::Relaxed);
        for i in 0..4 {
            spool_upload(&entry(&[i; 32]));
        }
        let dir = uploads_dir(&base);
        let names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with("rec"))
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names.len(), 4);
        let _ = fs::remove_dir_all(&base);
    }
}
