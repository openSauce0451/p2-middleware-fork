use crate::protocol as p;
use super::sync_helpers::{
    build_masked_filename, cs_event, hex_to_bytes, masked_filename_is_canonical, mint_local_jobid,
    put_bytes_field, put_string_field, recover_raw_bytes, session_varint, sha1_bytes,
    to_hex,
};
use super::sync_state::{CloudSyncState, UploadJob, UploadPhase, push_service_header};
use super::sync_wire::*;
use serde_json::json;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct AdmittedUpload {
    pub era_name: String,
    pub masked_name: String,
    pub app: u32,
    pub size: u32,
    pub sha1: Vec<u8>,

    pub raw: Vec<u8>,

    pub declared_ts: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct UploadTicket {
    pub era_name: String,
    pub app: u32,

    pub staged: Vec<u8>,
    pub bytes_written: u64,
    pub expect_size: u64,
    pub expect_compressed: u64,
    pub expect_sha: Option<Vec<u8>>,

    pub declared_ts: Option<u64>,

    pub jobid: Option<u64>,
    pub committed: bool,
    pub sha_verified: bool,

    pub finished: bool,
    pub last_console_rx: Option<Instant>,
    pub last_heartbeat_tx: Option<Instant>,
    pub hb_no_progress: u32,
}

#[derive(Clone, Debug, Default)]
pub struct UploadHandshake {
    pub logon_eresult: Option<i32>,
    pub session_token_matched: Option<bool>,
    pub last_era_name: Option<String>,
    pub hdr_steamid: Option<u64>,
    pub hdr_session: Option<u64>,
}

#[derive(Default)]
pub struct UploadBrokerState {
    pub tickets: std::collections::HashMap<String, UploadTicket>,
    pub handshake: UploadHandshake,
}

#[derive(Default)]
pub struct RelayInterceptResult {
    pub console_frames: Vec<Vec<u8>>,
    pub consumed: bool,
}

pub const UPLOAD_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

pub const UPLOAD_HEARTBEAT_FIRST_BEAT: Duration = Duration::from_millis(300);
const UPLOAD_HEARTBEAT_GIVE_UP: u32 = 20;

use std::sync::atomic::{AtomicU64, Ordering};
static STRANDED_REARM_SESSION_GEN: AtomicU64 = AtomicU64::new(0);
static SESSION_STAMP_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn bump_replay_session_generation() {
    STRANDED_REARM_SESSION_GEN.store(
        SESSION_STAMP_COUNTER.fetch_add(1, Ordering::Relaxed),
        Ordering::Relaxed,
    );
}

pub(crate) fn build_era_reply(
    emsg: u32,
    upstream_header: &[u8],
    body_out: Vec<u8>,
    eresult_ok: bool,
    jobid_override: Option<u64>,
) -> Vec<u8> {
    let hf = p::fields(upstream_header).unwrap_or_default();
    let src_job = p::uint(&hf, HDR_JOBID_SOURCE_FIELD).ok().flatten().or(jobid_override);
    let mut hdr = Vec::new();
    if let Some(j) = src_job {
        p::fixed64(HDR_JOBID_TARGET_FIELD, j, &mut hdr);
    }
    p::vi(HDR_ERESULT_FIELD, if eresult_ok { 1 } else { 2 }, &mut hdr);
    p::message(emsg, &hdr, &body_out)
}

pub(crate) fn delete_reply_frame(
    upstream_header: &[u8],
    app: u32,
    name: &str,
    ok: bool,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(DEL_RESP_ERESULT_FIELD, if ok { ERESULT_OK as u64 } else { ERESULT_FAIL as u64 }, &mut body);
    p::vi(DEL_RESP_APP_ID_FIELD, app as u64, &mut body);
    put_string_field(&mut body, DEL_RESP_FILE_NAME_FIELD, name);
    build_era_reply(EMSG_UFS_DELETE_FILE_RESPONSE, upstream_header, body, ok, None)
}

pub(crate) fn build_begin_upload_request(
    state: &CloudSyncState,
    jobid: u64,
    filename: &str,
    sha_hex: &str,
    size: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(CU_REQ_APPID_FIELD, APP_PORTAL2 as u64, &mut body);
    p::vi(CU_REQ_FILE_SIZE_FIELD, size as u64, &mut body);
    put_string_field(&mut body, CU_REQ_FILENAME_FIELD, filename);
    put_string_field(&mut body, CU_REQ_FILE_SHA_FIELD, sha_hex);

    put_string_field(&mut body, CU_REQ_PLATFORMS_FIELD, "Windows");
    let mut header = Vec::new();
    push_service_header(state, jobid, CLOUD_BEGIN_UPLOAD_METHOD_NAME, &mut header);
    p::message(EMSG_SERVICE_METHOD_CALL_FROM_CLIENT, &header, &body)
}

pub(crate) const LAUNCH_INTENT_IGNORE_PENDING_FIELD: u32 = 4;

pub(crate) fn build_launch_intent_request(state: &CloudSyncState, jobid: u64) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(CU_REQ_APPID_FIELD, APP_PORTAL2 as u64, &mut body);

    p::vi(LAUNCH_INTENT_IGNORE_PENDING_FIELD, 1, &mut body);

    let mut header = Vec::new();
    push_service_header(state, jobid, CLOUD_APP_LAUNCH_INTENT_METHOD_NAME, &mut header);
    p::message(EMSG_SERVICE_METHOD_CALL_FROM_CLIENT, &header, &body)
}

pub(crate) fn build_commit_upload_request(
    state: &CloudSyncState,
    jobid: u64,
    filename: &str,
    sha_hex: &str,
    succeeded: bool,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(CC_REQ_SUCCEEDED_FIELD, if succeeded { 1 } else { 0 }, &mut body);
    p::vi(CC_REQ_APPID_FIELD, APP_PORTAL2 as u64, &mut body);
    put_string_field(&mut body, CC_REQ_FILE_SHA_FIELD, sha_hex);
    put_string_field(&mut body, CC_REQ_FILENAME_FIELD, filename);
    let mut header = Vec::new();
    push_service_header(state, jobid, CLOUD_COMMIT_UPLOAD_METHOD_NAME, &mut header);
    p::message(EMSG_SERVICE_METHOD_CALL_FROM_CLIENT, &header, &body)
}

pub(crate) fn build_cloud_delete_request(
    state: &CloudSyncState,
    jobid: u64,
    masked_name: &str,
    app: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    put_string_field(&mut body, CD_REQ_FILENAME_FIELD, masked_name);
    p::vi(CD_REQ_APPID_FIELD, app as u64, &mut body);
    let mut header = Vec::new();
    push_service_header(state, jobid, CLOUD_DELETE_METHOD_NAME, &mut header);
    p::message(EMSG_SERVICE_METHOD_CALL_FROM_CLIENT, &header, &body)
}

#[derive(Clone, Debug, Default)]
pub struct DeleteInFlight {
    pub jobid: Option<u64>,
    pub masked_name: String,

    pub era_name: String,
    pub app: u32,

    pub reply_header: Vec<u8>,
    pub started: Option<Instant>,
}

pub fn queue_cloud_delete(state: &mut CloudSyncState, masked_name: &str, app: u32, era_name: &str, reply_header: &[u8]) -> bool {
    if state.delete_in_flight.jobid.is_some() {
        cs_event(
            "cloud_sync_delete_deferred_inflight",
            json!({"masked_name": masked_name}),
        );
        return false;
    }
    let jobid = state.allocate_jobid();
    state.delete_in_flight = DeleteInFlight {
        jobid: Some(jobid),
        masked_name: masked_name.to_string(),
        era_name: era_name.to_string(),
        app,
        reply_header: reply_header.to_vec(),
        started: Some(Instant::now()),
    };
    let frame = build_cloud_delete_request(state, jobid, masked_name, app);
    state.pending_upstream_frames.push(frame);

    super::sync_journal::spool_delete(&super::sync_journal::PendingDeleteRecord {
        masked_name: masked_name.to_string(),
        era_name: era_name.to_string(),
        app,
    });
    cs_event(
        "cloud_sync_delete_sent",
        json!({"method": CLOUD_DELETE_METHOD_NAME, "masked_name": masked_name,
            "app": app, "jobid": jobid, "note": "5220 deferred to Valve's verdict"}),
    );
    true
}

pub fn pump_delete_timeout(state: &mut CloudSyncState) {
    let expired = state
        .delete_in_flight
        .started
        .is_some_and(|t| t.elapsed() >= UFS_REPLY_TIMEOUT);
    if !expired {
        return;
    }
    let d = std::mem::take(&mut state.delete_in_flight);
    state.pending_deletes.retain(|n| *n != d.masked_name);

    if !d.era_name.is_empty() {
        state.delete_verdict_cache.insert(d.era_name.clone(), false);
    }
    let frame = delete_reply_frame(&d.reply_header, d.app, &d.era_name, false);
    state.pending_console_frames.push(frame);

    super::sync_journal::clear_delete(&d.masked_name);
    cs_event(
        "cloud_sync_delete_timeout",
        json!({"masked_name": d.masked_name, "valve_eresult": "absent",
            "console_reply": "fail_5220", "tombstone_rolled_back": true}),
    );
}

fn ticket_key_by_sha(broker: &UploadBrokerState, sha: Option<&[u8]>) -> Option<String> {
    let sha = sha?;
    broker
    .tickets
    .iter()
    .find(|(_, t)| !t.committed && !t.finished && t.expect_sha.as_deref() == Some(sha))
    .map(|(k, _)| k.clone())
}

fn ticket_key_by_sha_any(broker: &UploadBrokerState, sha: Option<&[u8]>) -> Option<String> {
    let sha = sha?;
    broker
    .tickets
    .iter()
    .find(|(_, t)| !t.committed && t.expect_sha.as_deref() == Some(sha))
    .map(|(k, _)| k.clone())
}

fn relay_chunk_intake(
    broker: &mut UploadBrokerState,
    body: &[u8],
) -> Result<(), String> {
    let bf = p::fields(body).map_err(|_| "chunk_unparsable".to_string())?;
    let sha = p::bytes(&bf, CHUNK_SHA).ok().flatten();
    let start = p::uint(&bf, CHUNK_START).ok().flatten().unwrap_or(0);
    let data = p::bytes(&bf, CHUNK_DATA)
    .ok()
    .flatten()
    .map(|b| b.to_vec())
    .ok_or_else(|| "chunk_no_data".to_string())?;

    let key = ticket_key_by_sha(broker, sha.as_deref())
    .ok_or_else(|| "chunk_unknown_file".to_string())?;
    let t = broker.tickets.get_mut(&key).unwrap();
    t.last_console_rx = Some(Instant::now());
    t.hb_no_progress = 0;

    let cur = t.staged.len() as u64;

    if start == 0 && cur != 0 {
        cs_event(
            "cloud_sync_ufs_chunk_restart_truncate",
            json!({"name": t.era_name, "truncated_from": cur}),
        );
        t.staged.clear();
        t.bytes_written = 0;
    }
    if start != t.staged.len() as u64 {
        return Err(format!("chunk_gap_have={} want={}", t.staged.len(), start));
    }
    t.staged.extend_from_slice(&data);
    t.bytes_written = start + data.len() as u64;
    cs_event(
        "cloud_sync_ufs_chunk_accepted",
        json!({
            "name": t.era_name,
            "start": start,
            "len": data.len(),
            "staged_now": t.bytes_written,
        }),
    );
    if t.expect_compressed != 0 && t.bytes_written >= t.expect_compressed {
        cs_event(
            "cloud_sync_ufs_transfer_complete",
            json!({
                "name": t.era_name,
                "staged_compressed": t.bytes_written,
                "expect_raw": t.expect_size,
            }),
        );
    }
    Ok(())
}

fn build_ufs_upload_heartbeat(
    handshake: &UploadHandshake,
    sha: &[u8],
    staged_offset: u64,
    jobid: Option<u64>,
) -> Vec<u8> {

    let _ = sha;
    let _ = staged_offset;
    let mut header = Vec::new();
    if let Some(sid) = handshake.hdr_steamid {
        p::fixed64(HDR_STEAMID_FIELD, sid, &mut header);
    }
    if let Some(sess) = handshake.hdr_session {
        p::vi(HDR_SESSION_FIELD, session_varint(sess as u32), &mut header);
    }
    if let Some(j) = jobid {
        p::fixed64(HDR_JOBID_TARGET_FIELD, j, &mut header);
    }
    p::message(EMSG_UFS_TRANSFER_HEARTBEAT, &header, &[])
}

pub fn pump_upload_heartbeats(broker: &mut UploadBrokerState) -> Vec<Vec<u8>> {
    let now = Instant::now();
    let due: Vec<String> = broker
    .tickets
    .iter()
    .filter(|(_, t)| {
        !t.committed
        && !t.finished
        && t.bytes_written > 0
        && !(t.expect_compressed != 0 && t.bytes_written >= t.expect_compressed)
        && t.hb_no_progress < UPLOAD_HEARTBEAT_GIVE_UP
        && t.last_console_rx.is_some_and(|rx| now.duration_since(rx) >= UPLOAD_HEARTBEAT_FIRST_BEAT)
        && t.last_heartbeat_tx.map_or(true, |tx| now.duration_since(tx) >= UPLOAD_HEARTBEAT_FIRST_BEAT)
    })
    .map(|(k, _)| k.clone())
    .collect();
    let mut frames = Vec::new();
    for key in due {
        let Some(t) = broker.tickets.get_mut(&key) else { continue };
        let Some(sha) = t.expect_sha.clone() else { continue };
        frames.push(build_ufs_upload_heartbeat(&broker.handshake, &sha, t.bytes_written, t.jobid));
        t.last_heartbeat_tx = Some(now);
        t.hb_no_progress += 1;
        cs_event(
            "cloud_sync_ufs_upload_heartbeat",
            json!({
                "name": t.era_name,
                "staged": t.bytes_written,
                "expect": t.expect_size,
                "beats_without_progress": t.hb_no_progress,
            }),
        );
    }
    frames
}

pub fn try_finish_console_uploads(
    broker: &mut UploadBrokerState,
    admitted_out: &mut Vec<AdmittedUpload>,
) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let now = Instant::now();
    let keys: Vec<String> = broker
        .tickets
        .iter()
        .filter(|(_, t)| {
            !t.committed
                && !t.finished
                && t.bytes_written > 0
                && t.last_console_rx
                    .is_some_and(|rx| now.duration_since(rx) >= UPLOAD_HEARTBEAT_INTERVAL)

                && (t.expect_compressed != 0
                    && t.bytes_written >= t.expect_compressed
                    || t.hb_no_progress >= UPLOAD_HEARTBEAT_GIVE_UP)
        })
        .map(|(k, _)| k.clone())
        .collect();
    for key in keys {
        let Some(t) = broker.tickets.get_mut(&key) else { continue };
        let staged = std::mem::take(&mut t.staged);
        let ok = (|| -> bool {
            if staged.len() as u64 != t.bytes_written {
                return false;
            }
            let rrb = recover_raw_bytes(&staged, t.expect_sha.as_deref(), t.expect_size);
            if let Err(reason) = &rrb {

                cs_event(
                    "cloud_sync_ufs_recover_failed_detail",
                    json!({
                        "name": t.era_name,
                        "staged": t.bytes_written,
                        "expect_compressed": t.expect_compressed,
                        "expect_raw": t.expect_size,
                        "reason": reason,

                        "sha_declared_hex": t.expect_sha.as_deref().map(to_hex),
                        "sha1_of_staged_hex": Some(to_hex(&sha1_bytes(&staged))),
                        "sha_match_raw": t.expect_sha.as_deref()
                            .is_some_and(|e| e == sha1_bytes(&staged).as_slice()),
                        "staged_head_hex": to_hex(&staged[..staged.len().min(16)]),

                        "sha_capture": super::sync_helpers::sha_capture_candidates(
                            &staged,
                            t.expect_sha.as_deref(),
                        ),
                    }),
                );
            }
            rrb.is_ok()
        })();
        let mut body = Vec::new();
        p::vi(FINISH_RESP_ERESULT_FIELD, if ok { 1 } else { 2 }, &mut body);
        if let Some(sha) = &t.expect_sha {
            p::bin(FINISH_RESP_SHA_FILE_FIELD, sha, &mut body);
        }
        let mut header = Vec::new();
        if let Some(sid) = broker.handshake.hdr_steamid {
            p::fixed64(HDR_STEAMID_FIELD, sid, &mut header);
        }
        if let Some(sess) = broker.handshake.hdr_session {
            p::vi(HDR_SESSION_FIELD, session_varint(sess as u32), &mut header);
        }

        if let Some(j) = t.jobid {
            p::fixed64(HDR_JOBID_TARGET_FIELD, j, &mut header);
        }
        frames.push(p::message(EMSG_UFS_UPLOAD_FILE_FINISHED, &header, &body));

        if ok {
            let era_name = t.era_name.clone();
            let tapp = t.app;
            let expect_size = t.expect_size;
            let expect_sha = t.expect_sha.clone();
            let declared_ts = t.declared_ts;
            let admitted_entry = (|| -> Option<AdmittedUpload> {
                let raw = recover_raw_bytes(&staged, expect_sha.as_deref(), expect_size).ok()?;
                if expect_size != 0 && raw.len() as u64 != expect_size {
                    return None;
                }
                let steamid = broker.handshake.hdr_steamid?;
                let masked = build_masked_filename(steamid, &era_name);
                if !masked_filename_is_canonical(&masked, steamid) {
                    return None;
                }
                Some(AdmittedUpload {
                    era_name: era_name.clone(),
                    masked_name: masked,
                    app: tapp,
                    size: raw.len() as u32,
                    sha1: sha1_bytes(&raw),
                    declared_ts,
                    raw,
                })
            })();
            match admitted_entry {
                Some(entry) => {
                    cs_event(
                        "cloud_sync_ufs_committed",
                        json!({
                            "era_name": entry.era_name,
                            "masked_name": entry.masked_name,
                            "size": entry.size,
                            "sha1": to_hex(&entry.sha1[..4]),
                            "via": "auto_admission",
                        }),
                    );

                    admitted_out.push(entry);
                }
                None => {
                    cs_event(
                        "cloud_sync_ufs_commit_refused",
                        json!({"era_name": era_name, "via": "auto_admission"}),
                    );
                }
            }
        }
        cs_event(
            "cloud_sync_ufs_finished_server_ack",
            json!({
                "name": t.era_name,
                "staged": t.bytes_written,
                "stream_complete": ok,
            }),
        );
        t.finished = true;
    }
    frames
}

fn relay_commit_finish(
    broker: &mut UploadBrokerState,
    header: &[u8],
    body: &[u8],
) -> (Vec<u8>, Vec<AdmittedUpload>) {
    let bf = p::fields(body).unwrap_or_default();
    let mut resp_files: Vec<(i32, u32, Option<Vec<u8>>)> = Vec::new();
    let mut admitted: Vec<AdmittedUpload> = Vec::new();

    for f in bf.iter().filter(|f| f.number == COMMIT_FILES && f.wire == 2) {
        let Ok(ff) = p::fields(f.value) else { continue };
        let app = p::uint(&ff, COMMIT_F_APP).ok().flatten().unwrap_or(0) as u32;
        let sha = p::bytes(&ff, COMMIT_F_SHA).ok().flatten().map(|b| b.to_vec());

        let Some(tkey) = ticket_key_by_sha_any(broker, sha.as_deref()) else {
            resp_files.push((2, app, sha));
            cs_event("cloud_sync_ufs_commit_unknown", json!({"app": app}));
            continue;
        };
        let t = broker.tickets.get_mut(&tkey).unwrap();
        t.committed = true;
        let t_clone = t.clone();

        let steamid = broker.handshake.hdr_steamid.unwrap_or(0);
        let admission = (|| -> Result<AdmittedUpload, String> {
            let staged_bytes = t_clone.staged.clone();
            if staged_bytes.len() as u64 != t_clone.bytes_written {
                return Err(format!("size_have={} wrote={}", staged_bytes.len(), t_clone.bytes_written));
            }
            let raw = recover_raw_bytes(
                &staged_bytes,
                t_clone.expect_sha.as_deref(),
                t_clone.expect_size,
            )?;
            if t_clone.expect_size != 0 && raw.len() as u64 != t_clone.expect_size {
                return Err(format!("raw_size_have={} expect={}", raw.len(), t_clone.expect_size));
            }
            let actual = sha1_bytes(&raw);
            let masked = build_masked_filename(steamid, &t_clone.era_name);
            if !masked_filename_is_canonical(&masked, steamid) {
                return Err("masked_canonical_violation".to_string());
            }
            Ok(AdmittedUpload {
                era_name: t_clone.era_name.clone(),
                masked_name: masked,
                app: t_clone.app,
                size: raw.len() as u32,
                sha1: actual,
                declared_ts: t_clone.declared_ts,
                raw,
            })
        })();
        broker.tickets.get_mut(&tkey).unwrap().sha_verified = admission.is_ok();

        match admission {
            Ok(entry) => {
                cs_event(
                    "cloud_sync_ufs_committed",
                    json!({
                        "era_name": entry.era_name,
                        "masked_name": entry.masked_name,
                        "size": entry.size,
                        "sha1": to_hex(&entry.sha1[..4]),
                    }),
                );
                admitted.push(entry);
                resp_files.push((1, app, sha));
            }
            Err(reason) => {
                cs_event(
                    "cloud_sync_ufs_commit_refused",
                    json!({"era_name": t_clone.era_name, "reason": reason}),
                );
                resp_files.push((2, app, sha));
            }
        }
    }

    let mut body_out = Vec::new();
    for (eres, app, sha) in &resp_files {
        let mut fb = Vec::new();
        p::vi(COMMIT_F_ERESULT, *eres as u64, &mut fb);
        p::vi(COMMIT_F_APP, *app as u64, &mut fb);
        if let Some(s) = sha {
            put_bytes_field(&mut fb, COMMIT_F_SHA, s);
        }
        put_bytes_field(&mut body_out, COMMIT_FILES, &fb);
    }
    (
        build_era_reply(EMSG_UFS_UPLOAD_COMMIT_RESPONSE, header, body_out, true, None),
     admitted,
    )
}

pub fn ufs_relay_dispatch(
    broker: &mut UploadBrokerState,
    frame: &[u8],
    steamid: u64,
    minted_token: Option<u64>,
    export: &mut Vec<AdmittedUpload>,
    cloud: &mut super::sync_state::CloudSyncState,
) -> RelayInterceptResult {
    let mut out = RelayInterceptResult::default();

    let mut replied_delete = false;
    let mut delete_ok = false;
    let _ = &mut delete_ok;
    let mut delete_app: u32 = 0;
    let mut delete_name = String::new();
    let mut delete_reply_hdr: Vec<u8> = Vec::new();

    let mut delete_deferred_to_valve = false;
    let Ok((_, header, body)) = p::proto(frame) else { return out };
    let emsg = match p::id(frame) {
        Ok(id) => id,
        Err(_) => return out,
    };

    match emsg {
        EMSG_UFS_LOGIN_REQUEST => {
            if let Ok(hf) = p::fields(&header) {
                broker.handshake.hdr_steamid = p::uint(&hf, HDR_STEAMID_FIELD).ok().flatten();
                broker.handshake.hdr_session = p::uint(&hf, HDR_SESSION_FIELD).ok().flatten();
            }
            let token = p::fields(body)
            .ok()
            .and_then(|bf| p::uint(&bf, UFS_LOGIN_AM_SESSION_TOKEN_FIELD).ok().flatten());
            let matched = matches!((token, minted_token), (Some(t), Some(m)) if t == m);
            broker.handshake.session_token_matched = Some(matched);
            broker.handshake.logon_eresult = Some(if matched { 1 } else { 2 });
            cs_event(
                "cloud_sync_ufs_logon",
                json!({"token_echoed": token.is_some(), "token_match": matched}),
            );
            if !matched {
                cs_event(
                    "cloud_sync_ufs_logon_refused",
                    json!({"reason": "token_mismatch_or_absent"}),
                );
            }
            out.consumed = true;
            let mut body_out = Vec::new();
            p::vi(1, if matched { 1 } else { 2 }, &mut body_out);
            out.console_frames.push(build_era_reply(
                EMSG_UFS_LOGIN_RESPONSE,
                &header,
                body_out,
                matched,
                None,
            ));
        }

        EMSG_UFS_UPLOAD_FILE_REQUEST => {
            let Ok(bf) = p::fields(body) else { return out };

            let http_handoff_armed =
                std::env::var("P2M_UFS_HTTP_HANDOFF").ok().as_deref() == Some("1");
            if http_handoff_armed {

                let Some(host_v4) = crate::gateway::ufs_handoff_host() else {
                    return out;
                };
                let handoff_host = host_v4.to_string();
                super::sync_http_broker::dispatch_5202_http_handoff(
                    broker,
                    &header,
                    &bf,
                    &handoff_host,
                    super::sync_http_broker::ufs_http_port(),
                    &mut out,
                );
                return out;
            }
            let app = p::uint(&bf, UREQ_APPID).ok().flatten().unwrap_or(0) as u32;
            let compressed_size = p::uint(&bf, UREQ_FILE_SIZE).ok().flatten().unwrap_or(0);
            let raw_size = p::uint(&bf, UREQ_RAW_SIZE).ok().flatten().unwrap_or(0);
            let sha = p::bytes(&bf, UREQ_SHA).ok().flatten().map(|b| b.to_vec());

            let declared_ts = p::uint(&bf, UREQ_TS).ok().flatten();
            let Some(name) = p::bytes(&bf, UREQ_NAME)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            else {
                return out;
            };
            broker.tickets.insert(format!("{app}:{name}"), UploadTicket {
                era_name: name.clone(),
                                  app,
                                  staged: Vec::new(),
                                  bytes_written: 0,
                                  expect_size: raw_size,
                                  expect_compressed: compressed_size,
                                  expect_sha: sha.clone(),
                                  declared_ts,
                                  jobid: p::uint(&p::fields(&header).unwrap_or_default(), HDR_JOBID_SOURCE_FIELD).ok().flatten(),
                                  committed: false,
                                  sha_verified: false,
                                  finished: false,
                                  ..UploadTicket::default()
            });

            broker.handshake.last_era_name = Some(name.clone());
            cs_event(
                "cloud_sync_ufs_upload_request",
                json!({"app": app, "name": name, "raw_size": raw_size, "compressed_size": compressed_size}),
            );
            out.consumed = true;
            let mut body_out = Vec::new();
            p::vi(1, 1, &mut body_out);
            if let Some(sha) = &sha {
                p::bin(2, sha, &mut body_out);
            }
            p::vi(URESP_USE_HTTP, 0, &mut body_out);
            let hf = p::fields(&header).unwrap_or_default();
            let jobid_override =
                p::uint(&hf, HDR_JOBID_SOURCE_FIELD).ok().flatten().or_else(mint_local_jobid);
            out.console_frames.push(build_era_reply(
                EMSG_UFS_UPLOAD_FILE_RESPONSE,
                &header,
                body_out,
                true,
                jobid_override,
            ));
        }

        EMSG_UFS_UPLOAD_FILE_CHUNK => {
            out.consumed = true;
            if let Err(reason) = relay_chunk_intake(broker, body) {
                cs_event("cloud_sync_ufs_chunk_refused", json!({"reason": reason}));
            }

        }

        EMSG_UFS_UPLOAD_COMMIT => {
            out.consumed = true;
            let (resp_frame, admitted) =
            relay_commit_finish(broker, &header, body);
            export.extend(admitted);
            out.console_frames.push(resp_frame);
        }

        EMSG_UFS_UPLOAD_FILE_FINISHED => {

            out.consumed = true;
            let bf = p::fields(body).unwrap_or_default();
            let sha = [FINISH_RESP_SHA_FILE_FIELD, 3, 2, 1]
            .iter()
            .find_map(|f| p::bytes(&bf, *f).ok().flatten().filter(|b| b.len() == 20));
            let ok = match ticket_key_by_sha_any(broker, sha.as_deref()) {
                Some(key) => {
                    let t = broker.tickets.get_mut(&key).unwrap();
                    t.sha_verified = true;
                    cs_event(
                        "cloud_sync_ufs_finished",
                        json!({"name": t.era_name, "bytes_written": t.bytes_written}),
                    );
                    true
                }
                None => {
                    cs_event("cloud_sync_ufs_finished_unknown", json!({}));
                    false
                }
            };
            let mut body_out = Vec::new();
            p::vi(FINISH_RESP_ERESULT_FIELD, if ok { 1 } else { 2 }, &mut body_out);
            if let Some(sha) = sha {
                p::bin(FINISH_RESP_SHA_FILE_FIELD, &sha, &mut body_out);
            }
            out.console_frames.push(build_era_reply(
                EMSG_UFS_UPLOAD_FILE_FINISHED,
                &header,
                body_out,
                ok,
                None,
            ));
        }

        EMSG_UFS_TRANSFER_HEARTBEAT => {
            cs_event(
                "cloud_sync_ufs_transfer_heartbeat",
                json!({"emsg": EMSG_UFS_TRANSFER_HEARTBEAT}),
            );
        }

        EMSG_UFS_DOWNLOAD_REQUEST => {

            out.consumed = true;
            match super::sync_download::handle_download_request(cloud, frame) {
                Ok(Some(reply)) => out.console_frames.push(reply),
                Ok(None) => {}
                Err(e) => {
                    cs_event("cloud_sync_ufs_download_handler_error", json!({"error": e.to_string()}));
                }
            }
        }

        EMSG_UFS_GET_SINGLE_FILE_INFO => {
            out.consumed = true;
            match super::sync_download::handle_single_file_info(cloud, frame) {
                Ok(Some(reply)) => out.console_frames.push(reply),
                Ok(None) => {}
                Err(e) => {
                    cs_event("cloud_sync_ufs_sfi_handler_error", json!({"error": e.to_string()}));
                }
            }
        }

        EMSG_UFS_DELETE_FILE_REQUEST => {

            out.consumed = true;
            let bf = p::fields(body).unwrap_or_default();
            let app = p::uint(&bf, DEL_REQ_APP_ID_FIELD).ok().flatten().unwrap_or(0) as u32;
            let name = p::bytes(&bf, DEL_REQ_FILE_NAME_FIELD)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            .unwrap_or_default();

            let is_explicit_delete = p::uint(
                &bf,
                DEL_REQ_IS_EXPLICIT_DELETE_FIELD,
            )
            .ok()
            .flatten()
            .is_some_and(|v| v != 0);

            cs_event(
                "cloud_sync_delete_explicit_flag",
                json!({
                    "name": &name,
                    "is_explicit_delete": is_explicit_delete,
                    "note": "parsed only; visibility capture-gated (Step 4 sub-2)",
                }),
            );
            replied_delete = true;
            delete_app = app;
            delete_name = name.clone();
            delete_reply_hdr = header.to_vec();

            let masked_target = {
                let canonical = build_masked_filename(steamid, &name);
                if masked_filename_is_canonical(&canonical, steamid)
                    && cloud
                        .valve_files
                        .iter()
                        .any(|vf| vf.name == canonical && vf.url.is_some())
                {
                    Some(canonical)
                } else {
                    None
                }
            };

            broker
                .tickets
                .retain(|_, t| t.era_name != name || t.staged.is_empty() && t.bytes_written == 0);
            let delete_ok_local = masked_target.is_some();
            delete_ok = delete_ok_local;

            let verdict_cached = cloud.delete_verdict_cache.contains_key(&name);
            if let Some(ref masked) = masked_target {
                if !verdict_cached {

                if !cloud.pending_deletes.contains(masked) {
                    cloud.pending_deletes.push(masked.clone());
                }

                super::sync_known_registry::forget_deleted(masked);
                if queue_cloud_delete(cloud, masked, app, &name, &header) {

                    delete_deferred_to_valve = true;
                }
                cloud.upload_queue.retain(|j| &j.masked_name != masked);
                cs_event(
                    "cloud_sync_ufs_delete_ok",
                    json!({"app": app, "name": name, "masked_name": masked,
                        "via": "canonical_cloud_copy"}),
                );
                }
            }
            if masked_target.is_none() {
                cs_event(
                    "cloud_sync_ufs_delete_refused",
                    json!({
                        "app": app, "name": name,
                        "reason": "not_in_cloud_enumerate",
                        "note": "fail-closed: only canonically-masked own files deletable",
                    }),
                );
            }
        }

        _ => {}
    }

        if replied_delete && !delete_deferred_to_valve {

        if cloud.delete_verdict_cache.contains_key(&delete_name) {
            let cached_ok = cloud.delete_verdict_cache[&delete_name];
            let frame = delete_reply_frame(
                &delete_reply_hdr, delete_app, &delete_name, cached_ok,
            );
            out.console_frames.push(frame);
            cs_event(
                "cloud_sync_delete_reply_cached",
                json!({"name": delete_name, "ok": cached_ok, "note": "verdict already delivered this session"}),
            );
        } else {
            let frame = delete_reply_frame(
                &delete_reply_hdr, delete_app, &delete_name, delete_ok,
            );
            out.console_frames.push(frame);

            cloud.delete_verdict_cache.insert(delete_name.clone(), delete_ok);
        }
    }
    out
}

pub fn pump_upload_queue(state: &mut CloudSyncState) {
    if state.upload_phase != UploadPhase::Idle {
        return;
    }

    if state.launch_intent_jobid.is_none() {
        let jobid = state.allocate_jobid();
        state.launch_intent_jobid = Some(jobid);
        let frame = build_launch_intent_request(state, jobid);
        state.pending_upstream_frames.push(frame);
        cs_event(
            "cloud_sync_launch_intent_sent",
            json!({"jobid": jobid, "ignore_pending_operations": true}),
        );
        return;
    }
    let Some(job) = state.upload_queue.pop_front() else { return };
    if job.kind == "harvest_fetch" {
        cs_event("cloud_sync_harvest_sentinel_dropped", json!({}));
        return;
    }

    if job.kind == "replay" || job.kind == "harvest" {
        let job_sha = hex_to_bytes(&job.sha_hex);
        let valve_matches = state
            .valve_files
            .iter()
            .find(|vf| vf.name == job.masked_name)
            .and_then(|vf| vf.sha.clone())
            .is_some_and(|vs| vs == job_sha);
        if valve_matches {
            cs_event(
                "cloud_sync_upload_skip_same_sha",
                json!({
                    "kind": job.kind,
                    "masked_name": job.masked_name,
                    "note": "cloud copy already matches spooled bytes; journal record discharged",
                }),
            );
            super::sync_journal::clear_upload_by_digest(&job.masked_name);

            state.upload_queue.retain(|j| j.masked_name != job.masked_name);
            return;
        }
    }
    let jobid = state.allocate_jobid();
    state.upload_jobid = Some(jobid);
    state.upload_phase = UploadPhase::BeginSent;
    state.upload_current = Some(job.clone());
    let frame = build_begin_upload_request(
        state,
        jobid,
        &job.masked_name,
        &job.sha_hex,
        job.payload.len() as u32,
    );

    cs_event(
        "cloud_sync_upload_begin_request_tap",
        json!({
            "kind": job.kind,
            "masked_name": job.masked_name,
            "sha_hex": job.sha_hex,
            "size": job.payload.len(),
            "jobid": jobid,
            "frame_bytes": frame.len(),
            "hex": to_hex(&frame),
        }),
    );
    state.pending_upstream_frames.push(frame);
    cs_event(
        "cloud_sync_upload_begin_queued",
        json!({
            "kind": job.kind,
            "masked_name": job.masked_name,
            "size": job.payload.len(),
            "jobid": jobid,
            "queued": state.upload_queue.len(),
        }),
    );
}

pub fn pump_replay_jobs(state: &mut CloudSyncState) {
    if state.policy.upload_broker {
        let mut admitted = std::mem::take(&mut state.pending_replay_jobs);
        for entry in admitted.drain(..) {
            state.upload_queue.push_back(UploadJob {
                masked_name: entry.masked_name.clone(),
                sha_hex: to_hex(&sha1_bytes(&entry.raw)),
                payload: entry.raw,
                kind: "replay",
                era_name: Some(entry.era_name.clone()),
                abort: false,
        abort_spent_gen: None,
            });
        }
    }
}

pub(crate) fn observe_down_upload_leg(
    state: &mut CloudSyncState,
    message: &[u8],
    job_target: Option<u64>,
    eresult: u64,
) -> Option<std::io::Result<super::sync_state::DownAction>> {

    if state.delete_in_flight.jobid.is_some()
        && job_target.is_some_and(|j| Some(j) == state.delete_in_flight.jobid)
        {
            let masked = state.delete_in_flight.masked_name.clone();
            state.delete_in_flight.jobid = None;
            state.delete_in_flight.masked_name.clear();
            let ok = eresult == ERESULT_OK as u64;
            cs_event(
                "cloud_sync_delete_result",
                json!({
                    "masked_name": masked,
                    "eresult": eresult,
                    "valve_deleted": ok,

                    "tombstone_final": ok,
                }),
            );

            super::sync_journal::clear_delete(&masked);
            if !ok {
                let era_for_cache = state.delete_in_flight.era_name.clone();
                let already_gone = eresult == ERESULT_NOMATCH as u64;
                if already_gone {
                    state.pending_deletes.retain(|n| *n != masked);
                    cs_event(
                        "cloud_sync_delete_converged",
                        json!({"masked_name": masked, "valve_eresult": eresult,
                            "note": "NoMatch on tombstoned name: already absent; tombstone finalized"}),
                    );
                } else {
                    state.pending_deletes.retain(|n| *n != masked);
                    cs_event(
                        "cloud_sync_delete_tombstone_rolled_back",
                        json!({"masked_name": masked, "valve_eresult": eresult}),
                    );
                }
                if !already_gone && !era_for_cache.is_empty() {

                    state.delete_verdict_cache.insert(era_for_cache, false);
                }
            } else {
                let era_for_cache = state.delete_in_flight.era_name.clone();
                if !era_for_cache.is_empty() {

                    state.delete_verdict_cache.insert(era_for_cache, true);
                }
            }
            return Some(Ok(super::sync_state::DownAction::Withhold));
        }

    if state.launch_intent_jobid.is_some_and(|j| Some(j) == job_target) {
        state.launch_intent_jobid = None;
        let body_hex = p::proto(message)
            .ok()
            .map(|(_, _, b)| to_hex(b))
            .unwrap_or_default();

        let head_hex = to_hex(&message[..message.len().min(64)]);
        cs_event(
            "cloud_sync_launch_intent_result",
            json!({
                "eresult": eresult,
                "jobid": job_target,

                "reply_hex": body_hex,

                "head_hex": head_hex,
            }),
        );
    }

    if state.upload_phase == UploadPhase::BeginSent
        && job_target.is_some_and(|j| Some(j) == state.upload_jobid)
        {
            state.upload_jobid = None;
            state.upload_phase = UploadPhase::Idle;
            let body = p::proto(message).ok().map(|(_, _, b)| b.to_vec());
            let job = state.upload_current.clone();

            let (host, path, req_headers) = match &body {
                Some(b) => parse_begin_response(b).unwrap_or((None, None, Vec::new())),
                None => (None, None, Vec::new()),
            };
            let kind = job.as_ref().map(|j| j.kind).unwrap_or("upload");
            let masked = job.as_ref().map(|j| j.masked_name.clone()).unwrap_or_default();
            cs_event(
                "cloud_sync_upload_begin_result",
                json!({
                    "kind": kind,
                    "masked_name": masked,
                    "eresult": eresult,
                    "url_host": host.clone().unwrap_or_default(),
                    "returned_headers": req_headers.len(),

                    "reply_hex": body.as_ref().map(|b| to_hex(b)).unwrap_or_default(),
                }),
            );
            if eresult == ERESULT_OK as u64 {
                if let (Some(host), Some(path), Some(job)) = (host, path, job) {
                    let put_status = super::sync_download::probe_cdn_put(&host, &path, &req_headers, &job.payload);
                    cs_event(
                        "cloud_sync_upload_cdn_put",
                        json!({"kind": kind, "status": put_status, "host": host}),
                    );
                    if put_status.is_some_and(|s| (200..300).contains(&s)) {
                        if state.hdr_steamid.is_none() || state.hdr_session.is_none() {
                            return Some(Ok(super::sync_state::DownAction::Withhold));
                        }
                        let jobid = state.allocate_jobid();
                        state.upload_jobid = Some(jobid);
                        state.upload_phase = UploadPhase::CommitSent;
                        let frame =
                        build_commit_upload_request(state, jobid, &job.masked_name, &job.sha_hex, true);
                        state.pending_upstream_frames.push(frame);
                        cs_event(
                            "cloud_sync_upload_commit_sent",
                            json!({"kind": kind, "jobid": jobid}),
                        );
                        return Some(Ok(super::sync_state::DownAction::Withhold));
                    }
                    cs_event(
                        "cloud_sync_upload_failed",
                        json!({"kind": kind, "stage": "cdn_put", "status": put_status}),
                    );
                } else {
                    cs_event(
                        "cloud_sync_upload_failed",
                        json!({"kind": kind, "stage": "begin_parse", "eresult": eresult}),
                    );
                }
            } else if eresult == ERESULT_BUSY as u64 {

                if let Some(mut job) = state.upload_current.take() {
                    job.abort = true;
                    let jobid = state.allocate_jobid();
                    state.upload_jobid = Some(jobid);
                    state.upload_phase = UploadPhase::CommitSent;
                    state.upload_current = Some(job.clone());
                    let frame = build_commit_upload_request(
                        state, jobid, &job.masked_name, &job.sha_hex, false,
                    );
                    state.pending_upstream_frames.push(frame);
                    cs_event(
                        "cloud_sync_upload_slot_aborting",
                        json!({"masked_name": job.masked_name, "begin_eresult": eresult}),
                    );

                    return Some(Ok(super::sync_state::DownAction::Withhold));
                }
            } else {

                let is_lock_shaped =
                    eresult == ERESULT_NOMATCH as u64 || eresult == ERESULT_ACCESS_DENIED as u64;
                if is_lock_shaped {
                    if let Some(job) = state.upload_current.clone() {

                    let cur_gen = STRANDED_REARM_SESSION_GEN.load(Ordering::Relaxed);
                    let spent_gen = job.abort_spent_gen.unwrap_or(cur_gen);
                    if !job.abort || spent_gen < cur_gen {
                        let mut retry = job.clone();
                        retry.abort = true;
                        retry.abort_spent_gen = Some(cur_gen);
                        state.upload_queue.push_back(retry.clone());
                        let abort_jobid = state.allocate_jobid();
                        state.upload_jobid = Some(abort_jobid);
                        state.upload_phase = UploadPhase::CommitSent;
                        state.upload_current = Some(retry);
                        let frame = build_commit_upload_request(
                            state, abort_jobid, &job.masked_name, &job.sha_hex, false,
                        );
                        state.pending_upstream_frames.push(frame);
                        cs_event(
                            "cloud_sync_upload_retry_after_abort",
                            json!({"kind": kind, "masked_name": job.masked_name,
                                "begin_eresult": eresult, "requeued": true}),
                        );
                        return Some(Ok(super::sync_state::DownAction::Withhold));
                    }
                    cs_event(
                        "cloud_sync_upload_gave_up",
                        json!({"kind": kind, "masked_name": job.masked_name,
                            "begin_eresult": eresult,
                            "note": "abort+retry already spent"}),
                    );

                    super::sync_journal::clear_upload_by_digest(&job.masked_name);
                    }
                }
            }
            state.upload_current = None;
            return Some(Ok(super::sync_state::DownAction::Withhold));
        }

        if state.upload_phase == UploadPhase::CommitSent
            && job_target.is_some_and(|j| Some(j) == state.upload_jobid)
            {
                state.upload_jobid = None;
                state.upload_phase = UploadPhase::Idle;                let committed = p::proto(message).ok()
                .and_then(|(_, _, b)| p::fields(b).ok())
                .and_then(|bf| p::uint(&bf, CC_RESP_COMMITTED_FIELD).ok().flatten())
                .unwrap_or(0);
                let kind = state.upload_current.as_ref().map(|j| j.kind).unwrap_or("upload");
                let masked = state.upload_current.as_ref().map(|j| j.masked_name.clone());
                let aborting = state.upload_current.as_ref().is_some_and(|j| j.abort);
                if aborting {
                    cs_event(
                        "cloud_sync_upload_slot_aborted",
                        json!({"masked_name": masked, "slot_freed": committed != 1}),
                    );
                } else if committed == 1 {
                    cs_event(
                        "cloud_sync_upload_done",
                        json!({"kind": kind, "file_committed": true,
                            "masked_name": masked.clone().unwrap_or_default()}),
                    );

                    if let Some(name) = &masked {
                        let sha = state.upload_current.as_ref()
                            .and_then(|j| {
                                let b = hex_to_bytes(&j.sha_hex);
                                (b.len() == 20).then_some(b)
                            });
                        if let Some(sha) = sha {
                            super::sync_journal::clear_upload(name, &sha);
                        }
                    }

                    if let (Some(name), Some(job)) = (&masked, state.upload_current.as_ref()) {
                        if job.kind == "harvest" {
                            state.harvest_done.push((
                                name.clone(),
                                job.payload.len() as u32,
                                super::sync_helpers::hex_to_bytes(&job.sha_hex),
                            ));
                        }
                    }
                } else {
                    cs_event(
                        "cloud_sync_upload_failed",
                        json!({"kind": kind, "stage": "commit", "file_committed": false}),
                    );
                }
                state.upload_current = None;
                return Some(Ok(super::sync_state::DownAction::Withhold));
            }
            None
}

fn parse_begin_response(body: &[u8]) -> std::io::Result<(Option<String>, Option<String>, Vec<(String, String)>)> {
    let bf = p::fields(body)?;
    let host = p::bytes(&bf, CU_RESP_URL_HOST_FIELD).ok().flatten()
    .and_then(|b| String::from_utf8(b.to_vec()).ok());
    let path = p::bytes(&bf, CU_RESP_URL_PATH_FIELD).ok().flatten()
    .and_then(|b| String::from_utf8(b.to_vec()).ok());
    let headers: Vec<(String, String)> = bf
    .iter()
    .filter(|f| f.number == CU_RESP_HEADERS_FIELD && f.wire == 2)
    .filter_map(|f| p::fields(f.value).ok())
    .filter_map(|hf| {
        let n = p::bytes(&hf, CU_HDR_NAME_FIELD).ok().flatten()
        .and_then(|b| String::from_utf8(b.to_vec()).ok())?;
        let v = p::bytes(&hf, CU_HDR_VALUE_FIELD).ok().flatten()
        .and_then(|b| String::from_utf8(b.to_vec()).ok())?;
        Some((n, v))
    })
    .collect();
    Ok((host, path, headers))
}

pub fn start_upload_probe(state: &mut CloudSyncState) {
    if !state.policy.upload_probe {
        return;
    }
    let Some(steamid) = state.hdr_steamid else { return };
    let bytes = b"ps3cloud-probe v1 masked PS3 partition feasibility".to_vec();
    let sha_hex = to_hex(&sha1_bytes(&bytes));
    let stamp = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0);
    let filename = build_masked_filename(steamid, &format!("SAVE/{steamid}/ps3cloud_probe_{stamp}.sav"));
    if !masked_filename_is_canonical(&filename, steamid) {
        cs_event(
            "cloud_sync_masked_name_refused",
            json!({
                "name": filename,
                "steamid": steamid,
                "reason": "canonical_form_violation",
                "action": "probe_aborted_before_begin",
            }),
        );
        return;
    }
    state.upload_queue.push_back(UploadJob {
        masked_name: filename.clone(),
        sha_hex,
        payload: bytes.clone(),
        kind: "probe",
        era_name: None,
        abort: false,
        abort_spent_gen: None,
    });
    cs_event(
        "cloud_sync_probe_armed",
        json!({"filename": filename, "payload_bytes": bytes.len()}),
    );
}

#[cfg(test)]
mod step4_delete_tests {

    use super::*;

    fn parse_explicit(bf: &[crate::protocol::Field<'_>]) -> bool {
        p::uint(bf, DEL_REQ_IS_EXPLICIT_DELETE_FIELD)
            .ok()
            .flatten()
            .is_some_and(|v| v != 0)
    }

    fn del_body(app: u32, name: &str, explicit: Option<u64>) -> Vec<u8> {
        let mut b = Vec::new();
        p::vi(DEL_REQ_APP_ID_FIELD, app as u64, &mut b);
        p::bin(DEL_REQ_FILE_NAME_FIELD, name.as_bytes(), &mut b);
        if let Some(v) = explicit {
            p::vi(DEL_REQ_IS_EXPLICIT_DELETE_FIELD, v, &mut b);
        }
        b
    }

    #[test]
    fn explicit_delete_flag_parses_true_when_set() {
        let body = del_body(APP_PORTAL2, "SAVE/123/x.sav", Some(1));
        let bf = p::fields(&body).unwrap();
        assert!(parse_explicit(&bf), "field 3 set to 1 must parse true");
    }

    #[test]
    fn explicit_delete_flag_defaults_false_when_absent_or_zero() {

        let body_absent = del_body(APP_PORTAL2, "SAVE/123/x.sav", None);
        assert!(!parse_explicit(&p::fields(&body_absent).unwrap()));

        let body_zero = del_body(APP_PORTAL2, "SAVE/123/x.sav", Some(0));
        assert!(!parse_explicit(&p::fields(&body_zero).unwrap()));
    }
}
