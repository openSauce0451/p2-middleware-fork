// sync_upload.rs — both halves of the upload path:
//   1. Relay leg (console -> bridge, port 27056): the era UFS broker consuming
//      5213/5202/5204/5205/5251 and answering 5214/5203/5205(server->client!)
//      /5252. GR3 admission recovers raw bytes from the era compressed stream
//      (single-entry ZIP / bare zlib / raw — SHA-1 anchored against the 5202's
//      sha_file).
//   2. CM leg (bridge -> Steam Cloud): the Begin -> CDN PUT -> Commit machine
//      replaying admitted console bytes into Valve's modern cloud.
//
// ERA PROTOCOL FACTS (verified: era_ufsclient.cs + era_ufs_proto.txt):
//   * The client deflates the file, streams 10,240-byte chunks of the
//     COMPRESSED stream; file_start indexes that stream.
//   * 5205 UploadFileFinished is SERVER->CLIENT: the client waits for our ack
//     before it will send the 5251 commit. Missing it = the 122,880-byte
//     deadlocks of every capture before 2026-12-01.
//   * sha_file (5202 field 4) = SHA-1 of the RAW bytes — the ground truth.

use crate::protocol as p;
use super::sync_helpers::{
    build_masked_filename, cs_event, masked_filename_is_canonical, mint_local_jobid,
    put_bytes_field, put_string_field, recover_raw_bytes, session_varint, sha1_bytes,
    to_hex,
};
use super::sync_state::{CloudSyncState, UploadJob, UploadPhase, push_service_header};
use super::sync_wire::*;
use serde_json::json;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// AdmittedUpload — the STATELESS admission record (2026-12-02 refactor).
// Replaces the old disk-backed StoreEntry: the recovered RAW bytes live in
// RAM only, ride the replay queue (pending_replay_jobs), and die with the
// session. Valve's cloud is the only persistent memory; once the replay
// commits, the next enumerate is the authoritative record.
// ---------------------------------------------------------------------------
#[derive(Clone, Debug)]
pub struct AdmittedUpload {
    pub era_name: String,
    pub masked_name: String,
    pub app: u32,
    pub size: u32,
    pub sha1: Vec<u8>,
    /// RAW file bytes — replay payload, RAM-resident, never written to disk.
    pub raw: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Relay-side broker types.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct UploadTicket {
    pub era_name: String,
    pub app: u32,
    /// Compressed-stream bytes staged so far (5204 file_start domain),
    /// RAM-RESIDENT (stateless bridge: no disk staging, ever).
    /// `staged.len() as u64 == bytes_written` is maintained as an invariant;
    /// the separate counter keeps the filter/finish logic untouched.
    pub staged: Vec<u8>,
    pub bytes_written: u64,
    pub expect_size: u64,          // 5202 raw_file_size (UNCOMPRESSED length)
    pub expect_compressed: u64,     // 5202 file_size (compressed length; 0 = absent)
    pub expect_sha: Option<Vec<u8>>, // 5202 sha_file (SHA-1 of RAW bytes)
    /// The console's 5202 source jobid. Ground rule: every bridge->console
    /// frame of this transfer (5216 heartbeats, the 5205 finish ack) must
    /// echo it as jobid_target so the era client's JobID matcher can route
    /// the callback to the waiting transfer state.
    pub jobid: Option<u64>,
    pub committed: bool,
    pub sha_verified: bool,
    /// Set when the bridge has sent the server->client 5205 for this
    /// transfer (era direction: the console waits for it before committing).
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
/// PREEMPTIVE-FIRST-BEAT (2026-12-02, verified edit): the console pauses at
/// each 12-chunk window until a 5216 releases it. Waiting the full 1 s
/// interval for the FIRST beat adds ~1 s of dead air per 112 KiB window.
/// Fire the first beat after only 300 ms of quiet, then settle into the
/// standard 1 s cadence for subsequent beats.
pub const UPLOAD_HEARTBEAT_FIRST_BEAT: Duration = Duration::from_millis(300);
const UPLOAD_HEARTBEAT_GIVE_UP: u32 = 20;
/// NEXT-SESSION RE-ARM (2026-12-02, verified edit): a replay job whose
/// abort+retry budget was spent in a PREVIOUS session is eligible again
/// once the CM leg reopens — Valve's per-filename pending-upload lock from
/// the dead session is cleared on its own, so the fresh attempt can
/// succeed. Cleared by `clear_stranded_upload_flags` at session attach.
use std::sync::atomic::{AtomicU64, Ordering};
static STRANDED_REARM_SESSION_GEN: AtomicU64 = AtomicU64::new(0);
static SESSION_STAMP_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn bump_replay_session_generation() {
    STRANDED_REARM_SESSION_GEN.store(
        SESSION_STAMP_COUNTER.fetch_add(1, Ordering::Relaxed),
        Ordering::Relaxed,
    );
}

// ---------------------------------------------------------------------------
// Request builders (era replies + upstream service calls).
// ---------------------------------------------------------------------------

/// Era-shaped reply echoing the console's source jobid as target jobid.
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

/// 5220 DeleteFileResponse: eresult + app_id + file_name, jobid echoed.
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

/// Enqueue the Begin leg of the proven upload chain for one job.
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
    // OVERWRITE-MATCH FIX (2026-12-02, capture 22:39): the enumerate 147
    // carries Valve's stored platform string as "Windows" (hex
    // 57696e646f7773), capital W. BeginHTTPUpload for a name that ALREADY
    // exists in the cloud matches this field against the platform tags on
    // record — lowercase "windows" never matches, so every overwrite
    // returned k_EResultNoMatch (29) with an empty body (no CDN PUT URL),
    // while fresh-name uploads (probes, the first upload of a name)
    // succeeded because nothing was on record to match against.
    // Same session, same envelope: delete (no platforms field) returned OK,
    // the abort-commit returned FileNotFound(9) — ruling out lock and
    // entitlement theories. Match Valve's canonical casing exactly.
    put_string_field(&mut body, CU_REQ_PLATFORMS_FIELD, "Windows");
    let mut header = Vec::new();
    push_service_header(state, jobid, CLOUD_BEGIN_UPLOAD_METHOD_NAME, &mut header);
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

// ---------------------------------------------------------------------------
// Cloud.Delete#1 — the Valve-side half of a console 5219. Mirrors the
// BeginHTTPUpload service envelope exactly (151 + push_service_header);
// response is a 147 matched by jobid_target. upload_batch_id has no producer
// in this flow (we never learned one from a Begin response for a delete),
// so it is omitted — protobuf-legal for a uint64 default of 0.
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
    /// Console-facing era name (for the 5220 body) + app id.
    pub era_name: String,
    pub app: u32,
    /// The 5219's own request header — the deferred 5220 is built from it
    /// so the jobid-pairing ground rule holds console-side too.
    pub reply_header: Vec<u8>,
    pub started: Option<Instant>,
}

/// Queue the Valve-side delete for one tombstoned masked name and DEFER the
/// console's 5220: it is emitted from the 147 matcher once Valve's Cloud
/// .Delete#1 verdict lands (or FAIL on timeout — never silence). Returns
/// true only when a NEW flight was armed; false (already in flight — caller
/// must answer the 5219 synchronously instead of leaving it hanging).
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
    cs_event(
        "cloud_sync_delete_sent",
        json!({"method": CLOUD_DELETE_METHOD_NAME, "masked_name": masked_name,
            "app": app, "jobid": jobid, "note": "5220 deferred to Valve's verdict"}),
    );
    true
}

/// Timeout armor for the deferred 5220: if Valve's 147 has not landed within
/// UFS_REPLY_TIMEOUT, answer the console FAIL, roll the tombstone back, and
/// clear the slot (the console re-sends 5219 next session, closing the loop
/// honestly). Called from observe_up's pump block.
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
    // DELETE-RETRY POLICY (cache the timeout as a failed verdict): repeat
    // 5219s for this era name this session are answered from cache with
    // FAIL ("cloud copy still exists, retry later") instead of re-arming
    // fresh Cloud.Delete flights every retry cycle.
    if !d.era_name.is_empty() {
        state.delete_verdict_cache.insert(d.era_name.clone(), false);
    }
    let frame = delete_reply_frame(&d.reply_header, d.app, &d.era_name, false);
    state.pending_console_frames.push(frame);
    cs_event(
        "cloud_sync_delete_timeout",
        json!({"masked_name": d.masked_name, "valve_eresult": "absent",
            "console_reply": "fail_5220", "tombstone_rolled_back": true}),
    );
}

// ---------------------------------------------------------------------------
// Ticket lookups.
// ---------------------------------------------------------------------------

/// CHUNK pairing: a FINISHED ticket is terminal — after our server-ack 5205
/// the console either commits (paired via _any) or reconnects with a fresh
/// 5202 which must open a NEW ticket against a re-truncated stage (the
/// 2026-12-01 capture: 12 fresh chunks refused chunk_gap_have=122880).
fn ticket_key_by_sha(broker: &UploadBrokerState, sha: Option<&[u8]>) -> Option<String> {
    let sha = sha?;
    broker
    .tickets
    .iter()
    .find(|(_, t)| !t.committed && !t.finished && t.expect_sha.as_deref() == Some(sha))
    .map(|(k, _)| k.clone())
}

/// COMMIT/close pairing: 5205-finished tickets are exactly what a 5251
/// commit (or a violating late inbound 5205) refers to.
fn ticket_key_by_sha_any(broker: &UploadBrokerState, sha: Option<&[u8]>) -> Option<String> {
    let sha = sha?;
    broker
    .tickets
    .iter()
    .find(|(_, t)| !t.committed && t.expect_sha.as_deref() == Some(sha))
    .map(|(k, _)| k.clone())
}

// ---------------------------------------------------------------------------
// Chunk intake, heartbeats, and the server->client 5205 finisher.
// ---------------------------------------------------------------------------

/// 5204 chunk: append compressed-stream bytes to the in-RAM staged buffer.
/// Gap = loud refusal (era client restarts every 5202 from offset 0).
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
    // Gap = loud refusal (era client restarts every 5202 from offset 0),
    // EXCEPT the era restart itself: when the console re-opens the transfer
    // from offset 0 on a NEW 5202/session (2026-12-02 capture: 12 chunks
    // refused chunk_gap_have=122880 want=0.. after a fresh stage_reset),
    // truncate the buffer and accept — this is a legitimate re-stream, not
    // a desync. Any other gap stays fatal.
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
    // 2026-12-02 direction fix: the era window pump is the SERVER->CLIENT
    // empty CMsgClientUFSTransferHeartbeat (emsg 5216, proto 987-988: no
    // fields). The previous data-less 5204 was a CLIENT->SERVER message the
    // console's dispatch table has no handler for (era_ufsclient.cs registers
    // only Encrypt/LoginResp/UploadResp/Finished on the client side) — it was
    // silently ignored, so the console sat at its 122,880-byte initial burst
    // window forever. Valve's real UFS server sends 5216 so the client keeps
    // streaming chunks; staged_offset is kept for logging/auditing only.
    // Jobid: echo the 5202's source jobid as jobid_target when known, per
    // the request/response pairing ground rule.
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

/// One heartbeat per silent in-flight ticket whose stream is not yet
/// complete (the console's window pump needs bridge-side 5204 traffic).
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

/// SERVER->CLIENT 5205 Finished: the era console streams its full compressed
/// stream, then WAITS for this ack before it will send the 5251 commit.
/// Fire it one quiet interval after the last chunk when the staged stream
/// recovers cleanly (SHA-1 anchored); terminal per transfer.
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
                // 2026-12-01 deadlock fix: never declare a merely-quiet,
                // still-incomplete transfer finished. The old filter fired
                // a fail 5205 mid-stream at the first 3s-quiet tick (the
                // console had paused at 122,880 waiting for bridge-side
                // 5204 pump traffic), set `finished` (terminal), and
                // thereby excluded the ticket from pump_upload_heartbeats
                // — the pump was disarmed after one beat and the session
                // died peer_closed. Fire the 5205 only when the compressed
                // stream is complete OR the pump has exhausted patience.
                && (t.expect_compressed != 0
                    && t.bytes_written >= t.expect_compressed
                    || t.hb_no_progress >= UPLOAD_HEARTBEAT_GIVE_UP)
        })
        .map(|(k, _)| k.clone())
        .collect();
    for key in keys {
        let Some(t) = broker.tickets.get_mut(&key) else { continue };
        let staged = std::mem::take(&mut t.staged); // RAM, owned
        let ok = (|| -> bool {
            if staged.len() as u64 != t.bytes_written {
                return false;
            }
            let rrb = recover_raw_bytes(&staged, t.expect_sha.as_deref(), t.expect_size);
            if let Err(reason) = &rrb {
                // 2026-12-02 diagnosis aid: every prior capture ends with
                // stream_complete:false after FULL transfers. Log WHY the
                // recovery failed (ZIP/zlib/raw all rejected) so the next
                // capture distinguishes codec mismatch from short streams.
                cs_event(
                    "cloud_sync_ufs_recover_failed_detail",
                    json!({
                        "name": t.era_name,
                        "staged": t.bytes_written,
                        "expect_compressed": t.expect_compressed,
                        "expect_raw": t.expect_size,
                        "reason": reason,
                        // Hash-anchor forensics: compare what the console
                        // declared in the 5202 against what we actually
                        // hold. If sha1_of_staged ≠ sha_declared, the era
                        // client hashes something other than the raw file
                        // (compressed stream / manifest sha / other algo)
                        // and the raw-accept branch can never fire.
                        "sha_declared_hex": t.expect_sha.as_deref().map(to_hex),
                        "sha1_of_staged_hex": Some(to_hex(&sha1_bytes(&staged))),
                        "sha_match_raw": t.expect_sha.as_deref()
                            .is_some_and(|e| e == sha1_bytes(&staged).as_slice()),
                        "staged_head_hex": to_hex(&staged[..staged.len().min(16)]),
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
        // Ground rule: echo the 5202's source jobid so the era client's
        // JobID matcher routes the finish ack to the waiting transfer
        // (era_ufsclient.cs pairs UploadFileFinishedCallback by TargetJobID).
        if let Some(j) = t.jobid {
            p::fixed64(HDR_JOBID_TARGET_FIELD, j, &mut header);
        }
        frames.push(p::message(EMSG_UFS_UPLOAD_FILE_FINISHED, &header, &body));
        // AUTO-ADMISSION (2026-12-02 fix): the era console never sends a 5251
        // commit — after receiving the success 5205 it considers the
        // transfer handed off and hangs up its per-file UFS session
        // (captures: peer_closed ~200ms after finished_server_ack, no
        // commit_unknown / no 5251 ever observed). The GR3 admission the
        // commit used to trigger must therefore run HERE, on a stream that
        // is complete AND recovered cleanly: masked name + canonical gate +
        // raw staging + StoreEntry. `out` exports them to the CM leg's
        // replay queue via the same channel as a 5251-driven admission.
        if ok {
            let era_name = t.era_name.clone();
            let tapp = t.app;
            let expect_size = t.expect_size;
            let expect_sha = t.expect_sha.clone();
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
                    // Export to the replay pipeline: the caller (gateway.rs
                    // UFS-leg timer thread) drains admissions the same way
                    // ufs_relay_dispatch's `export` is drained.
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
        t.finished = true; // terminal: one 5205 per transfer, ever
    }
    frames
}

// ---------------------------------------------------------------------------
// 5251 commit: GR3 admission.
// ---------------------------------------------------------------------------

/// Verify SHA + size, build the masked name via the canonical builder +
/// gate, and admit the recovered RAW bytes INLINE (RAM, stateless — the
/// replay queue is the only carrier). Return (5252, admissions).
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

// ---------------------------------------------------------------------------
// Relay dispatcher — the bridge's own UFS "server" for the console's GR2/GR3
// upload conversation. Everything it handles is consumed (never relayed
// upstream): the CM never speaks this legacy protocol.
// ---------------------------------------------------------------------------

pub fn ufs_relay_dispatch(
    broker: &mut UploadBrokerState,
    frame: &[u8],
    steamid: u64,
    minted_token: Option<u64>,
    export: &mut Vec<AdmittedUpload>,
    cloud: &mut super::sync_state::CloudSyncState,
) -> RelayInterceptResult {
    let mut out = RelayInterceptResult::default();
    // Delete-request state, hoisted so the deferred 5220 reply (built after
    // the match, per the jobid-pairing ground rule) can read the verdict.
    let mut replied_delete = false;
    let mut delete_ok = false;
    let _ = &mut delete_ok; // reassigned in the 5219 arm via shadowed local
    let mut delete_app: u32 = 0;
    let mut delete_name = String::new();
    let mut delete_reply_hdr: Vec<u8> = Vec::new();
    // True when the 5220 is deferred behind the Valve-side Cloud.Delete#1
    // reply (matched in observe_down_upload_leg / pumped on timeout).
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
            let app = p::uint(&bf, UREQ_APPID).ok().flatten().unwrap_or(0) as u32;
            let compressed_size = p::uint(&bf, UREQ_FILE_SIZE).ok().flatten().unwrap_or(0);
            let raw_size = p::uint(&bf, UREQ_RAW_SIZE).ok().flatten().unwrap_or(0);
            let sha = p::bytes(&bf, UREQ_SHA).ok().flatten().map(|b| b.to_vec());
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
                                  jobid: p::uint(&p::fields(&header).unwrap_or_default(), HDR_JOBID_SOURCE_FIELD).ok().flatten(),
                                  committed: false,
                                  sha_verified: false,
                                  finished: false,
                                  ..UploadTicket::default()
            });
            // Fresh ticket = fresh transfer: the RAM buffer starts empty
            // by construction (stateless — no stage_reset, no disk).
            broker.handshake.last_era_name = Some(name.clone());
            cs_event(
                "cloud_sync_ufs_upload_request",
                json!({"app": app, "name": name, "raw_size": raw_size, "compressed_size": compressed_size}),
            );
            out.consumed = true;
            let mut body_out = Vec::new();
            p::vi(1, 1, &mut body_out);
            if let Some(sha) = &sha {
                p::bin(2, sha, &mut body_out); // pair by SHA
            }
            p::vi(URESP_USE_HTTP, 0, &mut body_out); // socket chunks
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
            // No reply per era semantics.
        }

        EMSG_UFS_UPLOAD_COMMIT => {
            out.consumed = true;
            let (resp_frame, admitted) =
            relay_commit_finish(broker, &header, body);
            export.extend(admitted);
            out.console_frames.push(resp_frame);
        }

        EMSG_UFS_UPLOAD_FILE_FINISHED => {
            // Late/violating inbound 5205 (era direction is server->client).
            // Answer to keep silence impossible, but never treat it as the
            // transfer-complete signal — the console never sends one.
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
            // FEATURE-COMPLETE DOWNLOAD (2026-12-02): 5210 arrives on the
            // UFS relay leg (port 27056), not the CM leg — the CM-leg
            // handler in observe_up never fires for these. Provenance gate
            // identical to sync_download::handle_download_request.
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
            // FEATURE-COMPLETE DELETE (2026-12-02): the console sends 5219
            // immediately after every successful UFS logon (captures
            // 2026-12-02 08:28). Provenance gate, fail-closed: only a file
            // the console itself authored this session may be deleted, and
            // the delete executes in BOTH directions — the Valve cloud copy
            // (masked name) is tombstoned via Cloud.Delete downstream, and
            // the console's own staged/raw artifacts are removed.
            out.consumed = true;
            let bf = p::fields(body).unwrap_or_default();
            let app = p::uint(&bf, DEL_REQ_APP_ID_FIELD).ok().flatten().unwrap_or(0) as u32;
            let name = p::bytes(&bf, DEL_REQ_FILE_NAME_FIELD)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            .unwrap_or_default();
            replied_delete = true;
            delete_app = app;
            delete_name = name.clone();
            delete_reply_hdr = header.to_vec();

            // When the Valve-side Cloud.Delete#1 half is armed below, the
            // console's 5220 is DEFERRED: emitted from the 147 matcher (or
            // pump_delete_timeout) so delete_ok truly reflects Valve's
            // verdict. The synchronous reply here is then only for the
            // fail-closed/refused paths.
            // (deferred flag hoisted to the dispatcher scope)
            // PROVENANCE (widened 2026-12-02, capture 11:55): the console
            // re-sends 5219 across fresh UFS sessions for a file it deleted
            // locally, and the session store is empty after each restart —
            // the old origin=="console"-in-store gate refused it 6+ times
            // while the cloud copy survived, so the file reappeared in
            // every enumerate and the console looped forever. Trust rule
            // mirrors download rev-2: an era name that masks canonically
            // for OUR steamid to a name present in valve_files is our own
            // file by construction — accept the delete either way.
            // Stateless delete (2026-12-02 refactor): provenance is the
            // CANONICAL MASKED NAME in valve_files (the only memory is the
            // cloud itself); the in-RAM staged buffer is dropped along with
            // the ticket. No disk artifacts exist to remove.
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
            // Drop any in-RAM staging for this era name (stateless tidiness).
            broker
                .tickets
                .retain(|_, t| t.era_name != name || t.staged.is_empty() && t.bytes_written == 0);
            let delete_ok_local = masked_target.is_some();
            delete_ok = delete_ok_local;
            // ONE FLIGHT PER NAME PER SESSION (DELETE-RETRY POLICY): if a
            // 5220 verdict for this era name was already delivered this
            // session (the final reply block answers from cache), never arm
            // a fresh Cloud.Delete flight or push a fresh tombstone for a
            // repeat 5219 — the console learns "retry later" instead of
            // spawning flights in a loop.
            let verdict_cached = cloud.delete_verdict_cache.contains_key(&name);
            if let Some(ref masked) = masked_target {
                if !verdict_cached {
                // Suppress from every future manifest. The Valve-side half
                // now fires for real: Cloud.Delete#1 (mirrored from the
                // BeginHTTPUpload envelope), reply matched by jobid; on
                // Valve's failure the tombstone rolls back and the console
                // re-sends 5219 next session, closing the loop honestly.
                if !cloud.pending_deletes.contains(masked) {
                    cloud.pending_deletes.push(masked.clone());
                }
                if queue_cloud_delete(cloud, masked, app, &name, &header) {
                    // The 5220 is now Valve-gated: suppress the synchronous
                    // reply for this path; it flies from the 147 matcher.
                    delete_deferred_to_valve = true;
                }
                cloud.upload_queue.retain(|j| &j.masked_name != masked);
                cs_event(
                    "cloud_sync_ufs_delete_ok",
                    json!({"app": app, "name": name, "masked_name": masked,
                        "via": "canonical_cloud_copy"}),
                );
                } // !verdict_cached inner scope close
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

        _ => {} // not upload traffic; flows through normally
    }
    // Deferred 5220 reply (built here so the arm's verdicts settle first):
    // Valve-gated when a Cloud.Delete#1 is in flight (the reply flies from
    // the 147 matcher / timeout pump); OK when provenance allowed the
    // delete; FAIL otherwise — jobid echoed per the pairing ground rule,
    // using the request's own header.
        if replied_delete && !delete_deferred_to_valve {
        // DELETE-RETRY POLICY (2026-12-02, per operator): after ANY answered
        // 5220 for an era name (refusal above, or a Valve-FAILED verdict
        // matched by observe_down_upload_leg), the console must learn "the
        // cloud copy still exists, delete did not succeed" so it retries
        // LATER (next session/boot) — never a loop of fresh flights inside
        // one session. Cache the verdict per era name for this session:
        // subsequent 5219s for the same name get the identical 5220
        // immediately, no new Cloud.Delete arm.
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
            // Remember the verdict so the next 5219 for this name is
            // answered from cache — one Valve flight per name per session.
            cloud.delete_verdict_cache.insert(delete_name.clone(), delete_ok);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// CM-leg upload machine (bridge -> Steam Cloud): single-flight Begin ->
// CDN PUT -> Commit. Producers: probe, broker replay, harvest.
// ---------------------------------------------------------------------------

/// Drain the next queued upload job into the single-flight slot and send
/// the Begin leg. One Begin per idle tick; the 147 matcher advances it.
pub fn pump_upload_queue(state: &mut CloudSyncState) {
    if state.upload_phase != UploadPhase::Idle {
        return; // a leg is in flight
    }
    let Some(job) = state.upload_queue.pop_front() else { return };
    if job.kind == "harvest_fetch" {
        cs_event("cloud_sync_harvest_sentinel_dropped", json!({}));
        return;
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
    // UPLOAD REQUEST TAP (2026-12-02): full hex of the BeginHTTPUpload
    // we send upstream, so captures can field-walk the exact request
    // (appid, file_size, filename, file_sha, platforms) against
    // CCloud_BeginHTTPUpload_Request when a 29 comes back. The reply-side
    // tap lives in observe_down_upload_leg's begin-result event.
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

/// CM-thread entry: absorb broker admissions (gateway drains its
/// completed_uploads into pending_replay_jobs), convert each to an upload
/// job. Bytes ride inline in RAM (stateless — no data_abs_path, no disk).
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

/// 147 handler for the upload legs (Begin/Commit responses). Always
/// Withholds the 147: these are the bridge's own conversations with Valve.
/// Returns None when the frame is not one of ours.
pub(crate) fn observe_down_upload_leg(
    state: &mut CloudSyncState,
    message: &[u8],
    job_target: Option<u64>,
    eresult: u64,
) -> Option<std::io::Result<super::sync_state::DownAction>> {
    // Cloud.Delete reply (147) — matched FIRST: it is keyed by its own
    // jobid_target and is orthogonal to the upload Begin/Commit flight.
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
                    // Permanent when Valve agreed; otherwise roll the
                    // tombstone back so the next enumerate restores the
                    // entry and delete_ok looping cannot strand the file
                    // in a half-deleted limbo.
                    "tombstone_final": ok,
                }),
            );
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
                    // Failed verdict cached as delete_ok=false: repeat 5219s
                    // for this name this session are answered from cache
                    // ("cloud copy still exists, retry later") instead of
                    // arming fresh Cloud.Delete flights.
                    state.delete_verdict_cache.insert(era_for_cache, false);
                }
            } else {
                let era_for_cache = state.delete_in_flight.era_name.clone();
                if !era_for_cache.is_empty() {
                    // Success verdict cached as true: repeat 5219s for this
                    // name this session get an immediate OK 5220 from cache.
                    state.delete_verdict_cache.insert(era_for_cache, true);
                }
            }
            return Some(Ok(super::sync_state::DownAction::Withhold));
        }

    if state.upload_phase == UploadPhase::BeginSent
        && job_target.is_some_and(|j| Some(j) == state.upload_jobid)
        {
            state.upload_jobid = None;
            state.upload_phase = UploadPhase::Idle; // terminal unless success below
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
                    // FULL-REPLY TAP (2026-12-02): raw hex of the entire 147
                    // body so a failing Begin can be field-walked completely
                    // (eresult, host, path, headers) against
                    // CCloud_BeginHTTPUpload_Response instead of inferred
                    // from the empty-host symptom alone.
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
                // Per-filename pending-upload lock: an earlier Begin for this
                // name was abandoned before Commit. Abort the stale
                // reservation now instead of waiting out the expiry window.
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
                    // Keep the abort-commit in flight: the CommitSent
                    // matcher below needs upload_current populated to pair
                    // the 147 (previously this fell through to the shared
                    // `upload_current = None`, orphaning the abort reply).
                    return Some(Ok(super::sync_state::DownAction::Withhold));
                }
            } else {
                // 2026-12-02 capture: replays fail at Begin with eresult 29
                // (url_host empty, 0 headers returned). Leading hypothesis:
                // Valve's per-filename pending-upload lock left armed by a
                // session that died at BeginSent (the previous capture ends
                // exactly there) — and Valve signals the locked name with
                // 29 rather than BUSY, bypassing the recovery above.
                // Remedy: clear the reservation with an abort-commit
                // (succeeded=false) and requeue the job ONCE. A job already
                // marked abort=true has had its second chance — give up.
                if let Some(job) = state.upload_current.clone() {
                    // NEXT-SESSION RE-ARM (2026-12-02): a job that spent its
                    // abort+retry in a PREVIOUS session generation gets one
                    // fresh chance after the CM leg reopened — Valve's
                    // per-filename pending-upload lock from the dead session
                    // clears server-side, so the fresh Begin can succeed.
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
                    // STATELESS (2026-12-02): no StoreEntry bookkeeping —
                    // Valve's cloud IS the record. The next enumerate is
                    // the authoritative manifest; the era client reconciles
                    // against it with its live local files. The harvest
                    // notify tuple (name, size, sha1) rides harvest_done
                    // because there is no store to look it up later.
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

/// Parse a 147 body's BeginHTTPUpload response into (host, path, headers).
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

/// One-shot probe (policy-gated): a tiny inert .ps3sav blob through the
/// proven chain, timestamped to sidestep Valve's pending-upload lock.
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
