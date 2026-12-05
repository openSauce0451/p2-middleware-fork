// sync_state.rs — the sync engine core: per-session state, the up/down
// observers (console<->CM translation), stateless manifest translation
// (5206 -> 151 -> 147 -> 5207), harvest, and the session pushes (850/880/
// 783/5501). Transport invariants preserved from the proven file:
//   * 5206 swallowed -> 151 Cloud.EnumerateUserFiles#1 injected upstream on
//     the already-authenticated CM session -> 147 matched by jobid,
//     withheld, converted to a legacy 5207. NEVER the WebAPI path; NEVER a
//     146 envelope.
//   * Silence is the enemy: every swallowed request is eventually answered
//     (manifest / Busy on timeout / FileNotFound refusals).
//   * Every 147 matching OUR pending jobid is withheld even on parse failure.
//   * The refresh token never enters the logger or leaves the CM pipe path.

use crate::protocol as p;
use super::sync_helpers::{
    back_translate_masked_name, build_masked_filename, cs_event, masked_filename_is_canonical,
    put_bytes_field, put_string_field, session_varint, sha1_bytes, to_hex, cs_event_pub,
};
use super::sync_tap::{audit_frame_5207, audit_frame_880, cloud_sync_tap, tap_payload};
use super::sync_upload::{
    observe_down_upload_leg, pump_delete_timeout, pump_replay_jobs, pump_upload_queue,
    AdmittedUpload, DeleteInFlight,
};
use super::sync_download::{
    build_frame_5211, fetch_cdn_file, fetch_sha1, handle_download_request,
    handle_single_file_info, parse_transfer_request, ps3_half_populated,
};
use super::sync_wire::*;
use serde_json::json;
use std::io;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Policy + phases + types.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct CloudSyncPolicy {
    pub armed: bool,
    /// Empty/tombstone-only manifest answers Busy (never OK-empty) — the
    /// manifest-layer shield. Superseded in the synthesis arm by
    /// ok_empty_manifest, but kept as the Busy-on-timeout fallback.
    pub empty_manifest_guard: bool,
    pub synthesize_on_silence: bool,
    /// Mode B: answer every 5206 instantly with Busy, no upstream enumerate.
    pub busy_stub: bool,
    pub appinfo_probe: bool,
    pub synth_appinfo: bool,
    pub wake_push: bool,
    pub upload_probe: bool,
    /// Master switch for the upload broker (console GR2/GR3 leg + replay).
    pub upload_broker: bool,
    /// Reachable-backend + empty PS3 half => OK-empty 5207 (upload trigger).
    pub ok_empty_manifest: bool,
    /// Bridge-initiated mirroring of cloud-resident files into PS3-half
    /// names once per session (unilateral upload trigger).
    pub harvest_upload: bool,
    /// Mint+push our own 850 when Valve sends none (default true).
    pub mint_session_token: bool,
}

impl Default for CloudSyncPolicy {
    fn default() -> Self {
        Self {
            armed: false,
            empty_manifest_guard: true,
            synthesize_on_silence: true,
            busy_stub: false,
            appinfo_probe: false,
            synth_appinfo: true,
            wake_push: true,
            upload_probe: false,
            upload_broker: false,
            ok_empty_manifest: false,
            harvest_upload: false,
            mint_session_token: true,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Phase {
    Idle,
    AwaitingManifest,
    ManifestDelivered,
    TransfersInProgress,
    GuardTripped,
}

/// The ONE upstream-upload state machine (probe / replay / harvest share it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UploadPhase {
    Idle,
    BeginSent,
    CommitSent,
}

#[derive(Clone, Debug)]
pub struct UploadJob {
    pub masked_name: String,
    pub sha_hex: String,
    pub payload: Vec<u8>,
    pub kind: &'static str, // "probe" | "replay" | "harvest"
    /// Console's real era name for replay jobs (None for probe/harvest).
    pub era_name: Option<String>,
    pub abort: bool,
    /// Session generation in which the abort+retry budget was spent.
    /// `None` = budget not yet spent; `Some(gen)` where gen < the current
    /// session generation means the job is eligible for one fresh Begin
    /// attempt after the CM leg reopened (see NEXT-SESSION RE-ARM).
    pub abort_spent_gen: Option<u64>,
}

/// One cloud file as seen in Valve's enumerate / our 5207.
#[derive(Clone, Debug)]
pub struct CloudFile {
    pub name: String,
    pub size: u32,
    pub sha: Option<Vec<u8>>,
    pub time_stamp: u64,
    pub explicit_delete: bool,
    pub url: Option<String>,
}

pub struct CloudSyncState {
    pub(crate) policy: CloudSyncPolicy,
    pub(crate) phase: Phase,
    pub(crate) awaiting_since: Option<Instant>,
    pub(crate) unanswered_logged: bool,
    pub last_ufs_jobid: Option<u64>,
    pub(crate) hdr_steamid: Option<u64>,
    pub(crate) hdr_session: Option<u64>,
    pub(crate) remote_files_total: u64,
    pub(crate) last_manifest: Vec<CloudFile>,
    /// Raw (pre-filter) enumerate result — the harvest's source list.
    pub(crate) valve_files: Vec<CloudFile>,
    pub(crate) pending_cm_jobid: Option<u64>,
    pub(crate) self_jobid_next: u64,
    pub(crate) last_failure_at: Option<Instant>,
    pub(crate) last_error: Option<&'static str>,
    pub(crate) ufs_session_token: Option<u64>,
    /// Genuine AM token relayed from Valve (850), if ever pushed.
    pub(crate) valve_session_token: Option<u64>,
    pub(crate) ufs_logged_in: bool,
    pub(crate) last_login_token: Option<u64>,
    pub(crate) ufs_announced_list: bool,
    pub(crate) ufs_endpoint: Option<(u32, u16)>,
    pub(crate) ufs_announced: bool,
    pub(crate) cml_announced: bool,
    pub(crate) appinfo_injected_at: Option<Instant>,
    pub(crate) manifest_delivered_at: Option<Instant>,
    pub(crate) wake_pushes_done: u32,
    pub(crate) session_started_at: Instant,
    pub(crate) pending_console_frames: Vec<Vec<u8>>,
    pub(crate) pending_upstream_frames: Vec<Vec<u8>>,
    pub(crate) last_5501_frame: Option<Vec<u8>>,
    // ---- consolidated upstream-upload machine --------------------------
    pub(crate) upload_phase: UploadPhase,
    pub(crate) upload_jobid: Option<u64>,
    pub(crate) upload_current: Option<UploadJob>,
    pub(crate) upload_queue: std::collections::VecDeque<UploadJob>,
    /// In-session admissions awaiting CM-leg replay (RAW bytes inline, RAM).
    pub(crate) pending_replay_jobs: Vec<AdmittedUpload>,
    /// Cache of answered 5220 verdicts this session, keyed by era name
    /// (DELETE-RETRY POLICY): one Cloud.Delete flight per name per
    /// session; repeats are answered from cache so the console learns
    /// "still exists, retry later" instead of looping fresh flights.
    pub delete_verdict_cache: std::collections::HashMap<String, bool>,
    /// next 5207 synthesis as explicit-delete entries and consumed by the
    /// Cloud.Delete replay when the enumerate arm fires.
    pub pending_deletes: Vec<String>,
    /// Single-flight Cloud.Delete#1 conversation with Valve, keyed by our
    /// strict-canonical jobid (reply 147 matched by jobid_target).
    pub delete_in_flight: DeleteInFlight,
    /// Harvest commits this session: (masked_name, size, sha1) — the data
    /// rides the tuple because no store exists to look it up later.
    pub(crate) harvest_done: Vec<(String, u32, Vec<u8>)>,
    pub(crate) harvest_fetch_list: Vec<(String, u32, String, String)>,
    pub(crate) harvest_index: usize,
    pub(crate) last_live_appinfo_kv: Option<Vec<u8>>,
}

impl Default for CloudSyncState {
    fn default() -> Self {
        Self::new(CloudSyncPolicy::default())
    }
}

impl CloudSyncState {
    pub fn new(policy: CloudSyncPolicy) -> Self {
        // Harvest => enumerate normalization (operator invariant).
        let policy = if policy.harvest_upload && !policy.synthesize_on_silence {
            CloudSyncPolicy {
                synthesize_on_silence: true,
                ..policy
            }
        } else {
            policy
        };
        Self {
            policy,
            phase: Phase::Idle,
            awaiting_since: None,
            unanswered_logged: false,
            last_ufs_jobid: None,
            hdr_steamid: None,
            hdr_session: None,
            remote_files_total: 0,
            last_manifest: Vec::new(),
            valve_files: Vec::new(),
            pending_cm_jobid: None,
            self_jobid_next: {
                let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
                let secs_since_2005 = now.saturating_sub(GLOBALID_EPOCH_2005) & 0x3FFF_FFFF;
                SELF_JOBID_BASE | (secs_since_2005 << 20) | 1
            },
            last_failure_at: None,
            last_error: None,
            ufs_session_token: None,
            valve_session_token: None,
            ufs_logged_in: false,
            last_login_token: None,
            ufs_announced_list: false,
            ufs_endpoint: None,
            ufs_announced: false,
            cml_announced: false,
            appinfo_injected_at: None,
            manifest_delivered_at: None,
            wake_pushes_done: 0,
            session_started_at: Instant::now(),
            pending_console_frames: Vec::new(),
            pending_upstream_frames: Vec::new(),
            last_5501_frame: None,
            upload_phase: UploadPhase::Idle,
            upload_jobid: None,
            upload_current: None,
            upload_queue: std::collections::VecDeque::new(),
            pending_replay_jobs: Vec::new(),
            pending_deletes: Vec::new(),
            delete_verdict_cache: std::collections::HashMap::new(),
            delete_in_flight: DeleteInFlight::default(),
            harvest_done: Vec::new(),
            harvest_fetch_list: Vec::new(),
            harvest_index: 0,
            last_live_appinfo_kv: None,
        }
    }

    /// Compatibility shim for the gateway call site (no-op: the CM-route
    /// design needs no credential handoff).
    pub fn set_credentials(&mut self, _refresh_token: &str) {}

    /// Record the bridge's console-facing address as the advertised UFS
    /// endpoint (set by the gateway right after the 751 lands).
    pub fn set_ufs_endpoint(&mut self, ip_be: u32, port: u16) {
        self.ufs_endpoint = Some((ip_be, port));
    }

    pub fn suppression_override(&self, id: u32) -> bool {
        self.policy.armed && id != 5463 && CURRENTLY_SUPPRESSED.contains(&id)
    }

    /// UFS-leg gate: is the sync engine armed for this session? Read once
    /// by the relay-leg thread at attach time (gateway.rs) to decide
    /// observe-only vs. full dispatch. The flag is fixed for the session's
    /// lifetime (set from --sync-engine at serve time), so a single read
    /// is race-free by construction.
    pub fn policy_armed_cached(&self) -> bool {
        self.policy.armed
    }

    /// Strict-canonical GlobalID allocation (+1 = sequence bump).
    pub(crate) fn allocate_jobid(&mut self) -> u64 {
        let job = self.self_jobid_next;
        self.self_jobid_next = self.self_jobid_next.wrapping_add(1);
        job
    }
}

// ---------------------------------------------------------------------------
// Header helpers — every synthesized frame echoes the console's identity;
// eresult rides header field 13 and frames carrying it go out via Respond
// (the generic scrub strips it).
// ---------------------------------------------------------------------------

pub(crate) fn push_identity_header(state: &CloudSyncState, header: &mut Vec<u8>) {
    if let Some(steamid) = state.hdr_steamid {
        p::fixed64(HDR_STEAMID_FIELD, steamid, header);
    }
    if let Some(session) = state.hdr_session {
        p::vi(HDR_SESSION_FIELD, session_varint(session as u32), header);
    }
}

pub(crate) fn push_ereply_header(
    state: &CloudSyncState,
    req_jobid: Option<u64>,
    eresult: u32,
    header: &mut Vec<u8>,
) {
    push_identity_header(state, header);
    if let Some(jobid) = req_jobid {
        p::fixed64(HDR_JOBID_TARGET_FIELD, jobid, header);
    }
    p::vi(HDR_ERESULT_FIELD, eresult as u64, header);
}

/// Upstream service-call header: steamid, session, our jobid_source, and the
/// target_job_name that routes the call (SteamKit SendMessage form).
pub(crate) fn push_service_header(
    state: &CloudSyncState,
    jobid: u64,
    method: &str,
    header: &mut Vec<u8>,
) {
    push_identity_header(state, header);
    p::fixed64(HDR_JOBID_SOURCE_FIELD, jobid, header);
    put_string_field(header, HDR_TARGET_JOB_NAME_FIELD, method);
}

// ---------------------------------------------------------------------------
// Frame drains (public API used by gateway.rs).
// ---------------------------------------------------------------------------

pub fn drain_pending_console_frames(state: &mut CloudSyncState) -> Vec<Vec<u8>> {
    std::mem::take(&mut state.pending_console_frames)
}

pub fn drain_pending_upstream_frames(state: &mut CloudSyncState) -> Vec<Vec<u8>> {
    std::mem::take(&mut state.pending_upstream_frames)
}

// ---------------------------------------------------------------------------
// 5207 synthesis — proto-verified legacy manifest.
// ---------------------------------------------------------------------------

fn build_file_list_response(
    state: &CloudSyncState,
    manifest: &[CloudFile],
    eresult: u32,
) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    for f in manifest {
        let mut file_msg: Vec<u8> = Vec::new();
        p::vi(UFS_FILE_APP_ID_FIELD, APP_PORTAL2 as u64, &mut file_msg);
        put_string_field(&mut file_msg, UFS_FILE_NAME_FIELD, &f.name);
        if let Some(sha) = &f.sha {
            put_bytes_field(&mut file_msg, UFS_FILE_SHA_FIELD, sha);
        }
        p::vi(UFS_FILE_TIME_STAMP_FIELD, f.time_stamp, &mut file_msg);
        p::vi(UFS_FILE_RAW_FILE_SIZE_FIELD, f.size as u64, &mut file_msg);
        if f.explicit_delete {
            p::vi(UFS_FILE_IS_EXPLICIT_DELETE_FIELD, 1, &mut file_msg);
        }
        // All-platforms mask: any narrower mask would skip PS3-only files.
        p::vi(UFS_FILE_PLATFORMS_TO_SYNC_FIELD, PLATFORMS_ALL as u64, &mut file_msg);
        put_bytes_field(&mut body, UFS_FILES_FIELD, &file_msg);
    }
    p::bin(UFS_PATH_PREFIXES_FIELD, b"", &mut body); // identity prefixes

    let mut header: Vec<u8> = Vec::new();
    push_identity_header(state, &mut header);
    if let Some(jobid) = state.last_ufs_jobid {
        p::fixed64(HDR_JOBID_TARGET_FIELD, jobid, &mut header);
    }
    p::vi(HDR_ERESULT_FIELD, eresult as u64, &mut header);
    p::message(EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE, &header, &body)
}

fn guard_empty_manifest(manifest: &[CloudFile], policy: &CloudSyncPolicy) -> Option<u32> {
    let destructive = manifest.is_empty() || manifest.iter().all(|f| f.explicit_delete);
    if destructive && policy.empty_manifest_guard {
        return Some(ERESULT_BUSY);
    }
    None
}

/// Build the upstream enumerate request (151, no wrapper — the proven form).
pub fn build_enumerate_request(steamid: u64, session: u32, jobid: u64) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    p::vi(CLOUD_REQ_APPID_FIELD, APP_PORTAL2 as u64, &mut body);
    p::vi(CLOUD_REQ_EXTENDED_DETAILS_FIELD, 1, &mut body);
    p::vi(CLOUD_REQ_COUNT_FIELD, CLOUD_ENUMERATE_COUNT as u64, &mut body);
    let mut header: Vec<u8> = Vec::new();
    p::fixed64(HDR_STEAMID_FIELD, steamid, &mut header);
    p::vi(HDR_SESSION_FIELD, session as u64, &mut header);
    p::fixed64(HDR_JOBID_SOURCE_FIELD, jobid, &mut header);
    put_string_field(&mut header, HDR_TARGET_JOB_NAME_FIELD, CLOUD_METHOD_NAME);
    p::message(EMSG_SERVICE_METHOD_CALL_FROM_CLIENT, &header, &body)
}

// ---------------------------------------------------------------------------
// Upstream observer (client/console -> Steam).
// ---------------------------------------------------------------------------

pub enum UpAction {
    /// Forward (possibly modified) bytes upstream.
    Continue(Vec<u8>),
    /// Swallow; write this complete frame to the console via Respond path.
    Respond(Vec<u8>),
    /// Swallow; write this frame upstream (authenticated CM session).
    Inject(Vec<u8>),
}

pub fn observe_up(
    id: u32,
    message: &[u8],
    state: &mut CloudSyncState,
) -> io::Result<Option<UpAction>> {
    cloud_sync_tap("client", id, message.len());
    tap_payload("client", id, message);
    check_silence(state);

    pump_replay_jobs(state);   // absorb broker admissions (gateway drain)
    pump_harvest(state);       // fetch next harvest source into the queue
    pump_upload_queue(state);  // send at most one Begin per idle tick
    pump_delete_timeout(state); // deferred 5220 timeout armor (Cloud.Delete)

    // ---- timeout armor: never leave the console awaiting ---------------
    if state.awaiting_since.is_some()
        && state.unanswered_logged
        && state.last_ufs_jobid.is_some()
        {
            state.awaiting_since = None;
            state.phase = Phase::GuardTripped;
            let frame = build_file_list_response(state, &[], ERESULT_BUSY);
            cs_event(
                "cloud_sync_timeout_busy_fallback",
                json!({
                    "eresult": ERESULT_BUSY,
                    "jobid_echoed": state.last_ufs_jobid,
                    "bytes": frame.len(),
                }),
            );
            tap_payload("client", EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE, &frame);
            return Ok(Some(UpAction::Respond(frame)));
        }

        if state.policy.armed {
            // ---- 5213 UFS login: answer OK, record token comparison ------
            if id == EMSG_UFS_LOGIN_REQUEST {
                if let Ok((_, _header, body)) = p::proto(message) {
                    let bf = p::fields(&body).ok();
                    let presented = bf
                    .as_ref()
                    .and_then(|f| p::uint(f, UFS_LOGIN_AM_SESSION_TOKEN_FIELD).ok().flatten());
                    let token_matches = presented.is_some_and(|t| {
                        Some(t) == state.valve_session_token
                        || Some(t) == state.ufs_session_token
                    });
                    state.last_login_token = presented;
                    state.ufs_logged_in = true;
                    cs_event(
                        "cloud_sync_ufs_login_answered",
                        json!({
                            "token_presented": presented.is_some(),
                            "token_matches_minted_or_valve": token_matches,
                            "reply_eresult": ERESULT_OK,
                        }),
                    );
                    let req = parse_transfer_request(message);
                    let frame = build_ufs_login_response(state, req.req_jobid, ERESULT_OK);
                    tap_payload("client", EMSG_UFS_LOGIN_RESPONSE, &frame);
                    return Ok(Some(UpAction::Respond(frame)));
                }
            }

            // ---- 5210 download + 5230 single-file-info: gated handlers ---
            if id == EMSG_UFS_DOWNLOAD_REQUEST {
                if let Some(frame) = handle_download_request(state, message)? {
                    return Ok(Some(UpAction::Respond(frame)));
                }
            }
            if id == EMSG_UFS_GET_SINGLE_FILE_INFO {
                if let Some(frame) = handle_single_file_info(state, message)? {
                    return Ok(Some(UpAction::Respond(frame)));
                }
            }
        }

        match id {
            EMSG_UFS_GET_FILE_LIST_FOR_APP => {
                state.awaiting_since = Some(Instant::now());
                state.unanswered_logged = false;
                state.phase = Phase::AwaitingManifest;
                state.last_manifest.clear();

                if let Ok((_, header, _body)) = p::proto(message) {
                    if let Ok(hf) = p::fields(&header) {
                        state.hdr_steamid = p::uint(&hf, HDR_STEAMID_FIELD).ok().flatten();
                        state.hdr_session = p::uint(&hf, HDR_SESSION_FIELD).ok().flatten();
                        state.last_ufs_jobid = p::uint(&hf, HDR_JOBID_SOURCE_FIELD).ok().flatten();
                    }
                }
                cs_event(
                    "cloud_sync_ufs_request",
                    json!({
                        "emsg": id,
                        "bytes": message.len(),
                        "phase": "awaiting",
                        "jobid": state.last_ufs_jobid,
                        "armed": state.policy.armed,
                    }),
                );

                // Mode B: instant Busy stub (discriminating experiment).
                if state.policy.armed && state.policy.busy_stub {
                    state.awaiting_since = None;
                    state.phase = Phase::GuardTripped;
                    let frame = build_file_list_response(state, &[], ERESULT_BUSY);
                    cs_event(
                        "cloud_sync_busy_stub_answered",
                        json!({"bytes": frame.len(), "eresult": ERESULT_BUSY}),
                    );
                    tap_payload("client", EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE, &frame);
                    return Ok(Some(UpAction::Respond(frame)));
                }

                // Swallow + inject: the proven transport. One in flight;
                // 60s backoff after a failed enumerate.
                if state.policy.armed && state.policy.synthesize_on_silence {
                    let on_backoff = state
                    .last_failure_at
                    .is_some_and(|t| t.elapsed() < BACKOFF_AFTER_FAILURE);
                    if on_backoff {
                        cs_event("cloud_sync_backend_skipped", json!({"reason": "backoff"}));
                    } else if let (Some(steamid), Some(session)) =
                        (state.hdr_steamid, state.hdr_session)
                        {
                            if state.pending_cm_jobid.is_none() {
                                let jobid = state.allocate_jobid();
                                state.pending_cm_jobid = Some(jobid);
                                state.last_error = None;
                                let injected = build_enumerate_request(steamid, session as u32, jobid);
                                cs_event(
                                    "cloud_sync_cm_enumerate_sent",
                                    json!({"jobid": jobid, "bytes": injected.len()}),
                                );
                                return Ok(Some(UpAction::Inject(injected)));
                            }
                        }
                }
            }
            _ => {}
        }

        Ok(Some(UpAction::Continue(message.to_vec())))
}

/// Era 5214 for a console 5213.
fn build_ufs_login_response(
    state: &CloudSyncState,
    req_jobid: Option<u64>,
    eresult: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(UFS_LOGIN_RESP_ERESULT_FIELD, eresult as u64, &mut body);
    let mut header = Vec::new();
    push_ereply_header(state, req_jobid, eresult, &mut header);
    p::message(EMSG_UFS_LOGIN_RESPONSE, &header, &body)
}

/// DISABLED-ENGINE BUSY REPLIES (2026-12-02): with --sync-engine false the
/// bridge must never leave a console UFS request unanswered — silence is
/// what historically let the era client reconcile (wipe) local PS3 saves.
/// Instead, answer every known request emsg with a Busy-shaped era reply:
/// "cloud temporarily unavailable, do not touch local files." Replies only;
/// no state mutation, no manifest synthesis, no admitted/deleted anything.
/// Called from the gateway's disabled UFS leg with the session locked.
pub fn disabled_busy_reply(state: &mut CloudSyncState, message: &[u8]) -> Option<Vec<u8>> {
    let id = p::id(message).ok()?;
    let (_, header, _body) = p::proto(message).ok()?;
    let hf = p::fields(&header).ok()?;
    let job = p::uint(&hf, HDR_JOBID_SOURCE_FIELD).ok().flatten();
    let app = p::proto(message).ok()
        .and_then(|(_, _, b)| p::fields(&b).ok())
        .and_then(|bf| p::uint(&bf, 1).ok().flatten())
        .unwrap_or(APP_PORTAL2 as u64) as u32;
    let name = p::proto(message).ok()
        .and_then(|(_, _, b)| p::fields(&b).ok())
        .and_then(|bf| {
            p::bytes(&bf, 2)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
        })
        .unwrap_or_default();

    let busy_reply = |emsg: u32, body: Vec<u8>| -> Vec<u8> {
        let mut h = Vec::new();
        push_ereply_header(state, job, ERESULT_BUSY, &mut h);
        p::message(emsg, &h, &body)
    };

    match id {
        // 5206 manifest: Busy 5207 with EMPTY files — the manifest-layer
        // shield (never an OK-empty list, which is what caused wipes).
        EMSG_UFS_GET_FILE_LIST_FOR_APP => {
            state.phase = Phase::GuardTripped;
            state.awaiting_since = None;
            Some(build_file_list_response(state, &[], ERESULT_BUSY))
        }
        // 5213 UFS logon: Busy 5214 (the client retries, never syncs).
        EMSG_UFS_LOGIN_REQUEST => {
            let mut body = Vec::new();
            p::vi(UFS_LOGIN_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
            Some(busy_reply(EMSG_UFS_LOGIN_RESPONSE, body))
        }
        // 5202 upload request: Busy 5203 (transfer never starts, nothing
        // staged, nothing overwritten).
        EMSG_UFS_UPLOAD_FILE_REQUEST => {
            let mut body = Vec::new();
            p::vi(1, ERESULT_BUSY as u64, &mut body);
            Some(busy_reply(EMSG_UFS_UPLOAD_FILE_RESPONSE, body))
        }
        // 5210 download: Busy 5211 — no redirect, no file data, so the
        // console can never overwrite a local save with cloud content.
        EMSG_UFS_DOWNLOAD_REQUEST => {
            let mut body = Vec::new();
            p::vi(DL_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
            p::vi(DL_RESP_APP_ID_FIELD, app as u64, &mut body);
            Some(busy_reply(EMSG_UFS_DOWNLOAD_RESPONSE, body))
        }
        // 5230 single-file info: Busy 5231 (no digests -> no
        // download-if-cloud-newer reconciliation).
        EMSG_UFS_GET_SINGLE_FILE_INFO => {
            let mut body = Vec::new();
            p::vi(DL_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
            p::vi(SF_RESP_APP_ID_FIELD, app as u64, &mut body);
            if !name.is_empty() {
                put_string_field(&mut body, SF_RESP_FILE_NAME_FIELD, &name);
            }
            Some(busy_reply(EMSG_UFS_GET_SINGLE_FILE_INFO_RESPONSE, body))
        }
        // 5251 commit: Busy 5252 (admission refused — the engine is off).
        EMSG_UFS_UPLOAD_COMMIT => {
            let mut body = Vec::new();
            p::vi(DL_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
            Some(busy_reply(EMSG_UFS_UPLOAD_COMMIT_RESPONSE, body))
        }
        // 5219 delete: FAIL 5220 — with the engine off nothing may ever
        // be deleted, locally or remotely. Fail (not Busy) so the client
        // does not retry-loop the delete.
        EMSG_UFS_DELETE_FILE_REQUEST => {
            let mut body = Vec::new();
            p::vi(DEL_RESP_ERESULT_FIELD, ERESULT_FAIL as u64, &mut body);
            p::vi(DEL_RESP_APP_ID_FIELD, app as u64, &mut body);
            if !name.is_empty() {
                put_string_field(&mut body, DEL_RESP_FILE_NAME_FIELD, &name);
            }
            let mut h = Vec::new();
            push_ereply_header(state, job, ERESULT_FAIL, &mut h);
            Some(p::message(EMSG_UFS_DELETE_FILE_RESPONSE, &h, &body))
        }
        _ => None, // chunks/heartbeats/responses: nothing to answer
    }
}

// ---------------------------------------------------------------------------
// Downstream observer (Steam -> console).
// ---------------------------------------------------------------------------

pub enum DownAction {
    Deliver(Vec<u8>),
    Withhold,
    /// Swallow; write this complete frame console-ward.
    Respond(Vec<u8>),
    Abort(&'static str),
}

/// Parse a 147 header into (jobid_target, eresult).
pub(crate) fn parse_147_head(message: &[u8]) -> Option<(Option<u64>, u64)> {
    let (_, header, _body) = p::proto(message).ok()?;
    let hf = p::fields(&header).ok()?;
    let job_target = p::uint(&hf, HDR_JOBID_TARGET_FIELD).ok().flatten();
    let eresult = p::uint(&hf, HDR_ERESULT_FIELD).ok().flatten().unwrap_or(0);
    Some((job_target, eresult))
}

pub fn observe_down(
    id: u32,
    message: &[u8],
    state: &mut CloudSyncState,
) -> io::Result<DownAction> {
    cloud_sync_tap("server", id, message.len());
    tap_payload("server", id, message);
    check_silence(state);
    // Newly committed harvest files: one unsolicited era-valid 5211 each.
    if !state.harvest_done.is_empty() {
        harvest_notify_push(state);
    }

    if id == 5501 {
        state.last_5501_frame = Some(message.to_vec());
    }

    // ---- Genuine AM session token (Path A): record, always deliver -------
    if id == EMSG_CLIENT_SESSION_TOKEN {
        let token = p::proto(message)
        .ok()
        .and_then(|(_, _, body)| p::fields(&body).ok())
        .and_then(|f| p::uint(&f, 1).ok().flatten());
        match token {
            Some(token) => {
                state.valve_session_token = Some(token);
                cs_event(
                    "cloud_sync_valve_session_token",
                    json!({"supersedes_minted": state.ufs_session_token.is_some()}),
                );
            }
            None => cs_event("cloud_sync_valve_session_token_malformed", json!({})),
        }
        return Ok(DownAction::Deliver(message.to_vec()));
    }

    // ---- UFS availability splice -----------------------------------------
    if id == EMSG_CLIENT_SERVERS_AVAILABLE
        && state.policy.armed
        && state.ufs_endpoint.is_some()
        {
            match splice_5501_ufs_available(message) {
                Ok(Some(spliced)) => {
                    tap_payload("client", 5501, &spliced);
                    if !state.ufs_announced {
                        state.ufs_announced = true;
                        cs_event("cloud_sync_ufs_availability_spliced", json!({}));
                    }
                    return Ok(DownAction::Deliver(spliced));
                }
                _ => {}
            }
        }

        // ---- 147: our own service-method replies ---------------------------
        if id == EMSG_SERVICE_METHOD_RESPONSE {
            let Some((job_target, eresult)) = parse_147_head(message) else {
                return Ok(DownAction::Deliver(message.to_vec()));
            };

            if let Some(action) = observe_down_upload_leg(state, message, job_target, eresult) {
                return action;
            }

            // OUR pending enumerate: withhold even on parse failure.
            if state.pending_cm_jobid.is_some() {
                let job_match = job_target.is_some_and(|jt| Some(jt) == state.pending_cm_jobid);
                if job_match {
                    state.pending_cm_jobid = None;
                    let parsed = p::proto(message).ok().map(|(_, _, body)| body);
                    return match parsed.and_then(|body| parse_cloud_enumerate(body).ok().flatten()) {
                        Some(manifest) => {
                            deliver_synthesized_manifest(state, eresult, manifest)
                        }
                        None => {
                            state.last_failure_at = Some(Instant::now());
                            state.last_error = Some("cloud_enumerate_parse");
                            cs_event("cloud_sync_backend_failed", json!({"kind": "cm_parse"}));
                            Ok(DownAction::Withhold)
                        }
                    };
                }
            }
        }

        if !state.policy.armed {
            return Ok(DownAction::Deliver(message.to_vec()));
        }

        if id == EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE {
            state.awaiting_since = None;
            state.phase = Phase::ManifestDelivered;
            if state.manifest_delivered_at.is_none() {
                state.manifest_delivered_at = Some(Instant::now());
            }
            if let Ok((_, _, body)) = p::proto(message) {
                if let Ok(fields) = p::fields(&body) {
                    state.remote_files_total =
                    fields.iter().filter(|f| f.number == UFS_FILES_FIELD).count() as u64;
                }
            }
            cs_event(
                "cloud_sync_remote_manifest",
                json!({"bytes": message.len(), "total_files": state.remote_files_total}),
            );
        }

        if id == EMSG_CLIENT_APP_INFO_RESPONSE || id == EMSG_CLIENT_APP_INFO_UPDATE {
            state.appinfo_injected_at = None;
            let (_, _, body) = match p::proto(message) {
                Ok(v) => v,
                Err(_) => {
                    cs_event("cloud_sync_appinfo_unparsable", json!({"emsg": id}));
                    return Ok(DownAction::Deliver(message.to_vec()));
                }
            };
            // Cache the live UFS section so wake pushes transliterate real values.
            if let Ok(bf) = p::fields(&body) {
                for app_msg in bf.iter().filter(|f| f.number == APPI_APPS_FIELD && f.wire == 2) {
                    let Ok(af) = p::fields(app_msg.value) else { continue };
                    if p::uint(&af, APPI_APP_ID_FIELD).ok().flatten() != Some(APP_PORTAL2 as u64) {
                        continue;
                    }
                    for sec in af.iter().filter(|f| f.number == APPI_APP_SECTIONS_FIELD && f.wire == 2) {
                        let Ok(sf) = p::fields(sec.value) else { continue };
                        if p::uint(&sf, APPI_SECTION_ID_FIELD).ok().flatten() == Some(APPINFO_SECTION_UFS as u64) {
                            if let Some(kv) = p::bytes(&sf, APPI_SECTION_KV_FIELD).ok().flatten().filter(|k| !k.is_empty()) {
                                state.last_live_appinfo_kv = Some(kv.to_vec());
                                // VALVE APPINFO STRUCTURAL TAP (2026-12-02):
                                // the genuine UFS-section KV as TEXT plus
                                // hex, emitted once when first captured —
                                // lets us diff savefiles patterns/platforms
                                // mask/quota against our fallback without
                                // hand-decoding. (The generic hex dump
                                // below remains for completeness.)
                                cs_event(
                                    "cloud_sync_appinfo_valve_kv_tap",
                                    json!({
                                        "app": APP_PORTAL2,
                                        "bytes": kv.len(),
                                        "text": String::from_utf8_lossy(kv),
                                        "hex": to_hex(kv),
                                    }),
                                );
                                // APPINFO FORENSICS (task: why do config resets
                                // persist?): dump Valve's GENUINE UFS-section KV
                                // blob in full hex so it can be compared
                                // field-by-field against the synthesized
                                // appinfo_kv_blob_for_app fallback. Expect
                                // deltas in: savefiles patterns/roots, the
                                // platforms mask bits, quota/maxnumfiles, and
                                // any root aliases the era client resolves
                                // differently than our hand-built blob assumes.
                                cs_event(
                                    "cloud_sync_appinfo_kv_dump",
                                    json!({
                                        "app": APP_PORTAL2,
                                        "section": "ufs",
                                        "bytes": kv.len(),
                                        "hex": to_hex(kv),
                                    }),
                                );
                                cs_event("cloud_sync_appinfo_kv_live_cached", json!({"bytes": kv.len()}));
                            }
                        }
                    }
                }
            }
            return Ok(DownAction::Deliver(message.to_vec()));
        }

        if matches!(
            id,
            EMSG_UFS_DOWNLOAD_REQUEST | EMSG_UFS_DOWNLOAD_RESPONSE | EMSG_UFS_DOWNLOAD_CHUNK
        ) {
            state.phase = Phase::TransfersInProgress;
        }

        Ok(DownAction::Deliver(message.to_vec()))
}

/// Parse a CCloud_EnumerateUserFiles_Response body.
fn parse_cloud_enumerate(body: &[u8]) -> io::Result<Option<Vec<CloudFile>>> {
    let fields = p::fields(body)?;
    let mut files = Vec::new();
    for f in &fields {
        if f.number == CLOUD_RESP_FILES_FIELD && f.wire == 2 {
            let uf = p::fields(f.value)?;
            let name = p::bytes(&uf, CLOUD_USERFILE_FILENAME_FIELD)?
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            .filter(|s| !s.is_empty() && s.len() <= 1024)
            .ok_or_else(|| crate::bad("cloud_enum_filename"))?;
            let size = p::uint(&uf, CLOUD_USERFILE_FILE_SIZE_FIELD)?
            .unwrap_or(0)
            .min(u32::MAX as u64) as u32;
            let stamp = p::uint(&uf, CLOUD_USERFILE_TIMESTAMP_FIELD)?.unwrap_or(0);
            let url = p::bytes(&uf, CLOUD_USERFILE_URL_FIELD)?
            .and_then(|b| String::from_utf8(b.to_vec()).ok());
            // VALVE'S OWN DIGEST (CCloud_UserFile.file_sha, field 10):
            // hex-string SHA-1 of the cloud copy. Ground truth for the
            // manifest — no CDN re-hash can supersede it.
            let enumerate_sha = p::bytes(&uf, CLOUD_USERFILE_SHA_FIELD)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            .map(|s| super::sync_helpers::hex_to_bytes(&s))
            .filter(|b| b.len() == 20);
            files.push(CloudFile {
                name,
                size,
                sha: enumerate_sha,
                time_stamp: stamp,
                explicit_delete: false,
                url,
            });
        }
    }
    Ok(Some(files))
}

// ---------------------------------------------------------------------------
// Manifest translation: CDN sha-fill + stateless back-translation.
// ---------------------------------------------------------------------------

/// SHA-FILL from signed CDN URLs (failures contained per-file): for each
/// entry lacking a sha but carrying a URL, fetch the bytes (tokenless,
/// https-only, cdn.steamusercontent.com-pinned, size-bounded, 5s timeout
/// — sync_download::fetch_sha1) and record SHA-1 of the cloud copy. A
/// fetch miss leaves the entry sha-less with an event — never hold the
/// 5207 hostage to the CDN. Runs BEFORE the merge so the cloud-vs-local
/// SHA1 comparison (below) has the cloud digests in hand.
fn fill_shas_from_cdn(files: &mut [CloudFile]) {
    for f in files.iter_mut() {
        if f.sha.is_some() {
            continue;
        }
        let Some(url) = f.url.clone() else { continue };
        let started = Instant::now();
        match fetch_sha1(&url, f.size) {
            Some(sha) => {
                cs_event(
                    "cloud_sync_sha_filled",
                    json!({
                        "name": f.name,
                        "sha_prefix": to_hex(&sha[..4]),
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                    }),
                );
                f.sha = Some(sha);
            }
            None => cs_event("cloud_sync_sha_failed", json!({"name": f.name})),
        }
    }
}

/// The console-facing manifest assembly, run once per successful enumerate.
fn deliver_synthesized_manifest(
    state: &mut CloudSyncState,
    _upstream_eresult: u64,
    manifest: Vec<CloudFile>,
) -> io::Result<DownAction> {
    state.valve_files = manifest.clone();
    let remote_total = manifest.len();

    // DELETE PROPAGATION (2026-12-02, proto-verified): era UFS syncs
    // deletes via is_explicit_delete tombstones in the manifest
    // (GetFileListForAppResponse.File field 6). Once the console has
    // declared a delete (5219), the file must be suppressed from all
    // future manifests — otherwise it back-translates from the Valve
    // enumerate forever, the console re-deletes it every session, and
    // deletion never converges. Drop tombstoned names here, before the
    // back-translation pass can resurrect them.
    let tombstoned: Vec<String> = state.pending_deletes.clone();
    let valve_files: Vec<CloudFile> = state
    .valve_files
    .iter()
    .filter(|f| !tombstoned.contains(&f.name))
    .cloned()
    .collect();

    // STATELESS TRANSLATION (2026-12-02): the 5207 is a faithful 1:1
    // translation of Valve's enumerate. The era client is the sync engine —
    // it compares manifest SHAs/timestamps against its LIVE local files and
    // decides downloads (5210) and uploads itself. The bridge has no local
    // store, no opinions, no fabricated entries: Valve's bytes and digests
    // pass through with only deterministic name back-translation.
    // Tombstones are the sole per-session overlay: a file the console
    // deleted moments ago must not reappear in THIS session's manifest
    // while the Cloud.Delete round-trip is still in flight.
    let mut translated: Vec<CloudFile> = valve_files
    .iter()
    .filter_map(|f| {
        // Our own committed PS3-half uploads (.ps3sav/.ps3cfg) are
        // back-translated to era names so the console sees its native
        // save set; everything else (PC files, configs) passes through
        // under Valve's own name — the client filters by its appinfo
        // savefiles patterns, which is the era-verified behavior.
        // Unknown steamid => no ownership proof => pass through unchanged.
        let era = state
            .hdr_steamid
            .and_then(|steamid| back_translate_masked_name(f.name.as_str(), steamid));
        let name = era.unwrap_or_else(|| f.name.clone());
        Some(CloudFile {
            name,
            size: f.size,
            sha: f.sha.clone(),
            time_stamp: f.time_stamp,
            explicit_delete: false,
            url: f.url.clone(),
        })
    })
    .filter(|f| !tombstoned.contains(&f.name))
    .collect();

    // DUPLICATE-TWIN SUPPRESSION (2026-12-02, capture 22:39): the audit
    // shows the same save twice in one 5207 — once era-named
    // (000000006b102a77.sav, back-translated) and once still masked
    // (%GameInstall%portal2/SAVE/76560000000000001/000000006b102a77
    // .ps3sav). Root cause: Valve's enumerate lists BOTH the era-named
    // copy (created through our bridge earlier today) AND the masked
    // name our own uploads register — but the earlier name (the
    // capital-W Windows tags from this afternoon's session) doesn't
    // match against lowercase "windows" on overwrite Begins, so the
    // flow worked all afternoon for fresh names only. The era client
    // reconciles 1:1 by name: a masked twin it cannot own is noise
    // that fouls the SHA/timestamp comparison. Drop the masked twin
    // whenever its era back-translation exists in this manifest.
    // (TWIN-DROP fix uses an OWNED name set: borrowing `translated`
    // immutably while retaining mutably is E0502; String set avoids it.)
    let era_names: std::collections::HashSet<String> =
    translated.iter().map(|f| f.name.clone()).collect();
    let before_twin_drop = translated.len();
    translated.retain(|f| {
        let Some(steamid) = state.hdr_steamid else { return true };
        let era = back_translate_masked_name(f.name.as_str(), steamid);
        match era {
            Some(era) => !era_names.contains(era.as_str()),
            None => true,
        }    });
    if before_twin_drop != translated.len() {
        cs_event(
            "cloud_sync_manifest_twin_drop",
            json!({"dropped": before_twin_drop - translated.len()}),
        );
    }

    // SHA-fill (manifest fidelity, not policy): Valve's own file_sha where
    // present, tokenless CDN fetch otherwise — the client cannot reconcile
    // sha-less entries, so fill everything fillable before delivery.
    fill_shas_from_cdn(&mut translated);

    cs_event(
        "cloud_sync_manifest_translated",
        json!({
            "remote_files": remote_total,
            "delivered": translated.len(),
            "tombstones": tombstoned.len(),
            "hidden": remote_total.saturating_sub(translated.len()),
        }),
    );

    let manifest = translated;
    if manifest.is_empty() {
        cs_event(
            "cloud_sync_manifest_ps3_half_empty",
            json!({
                "remote_files": remote_total,
                "answer": if state.policy.ok_empty_manifest { "ok_empty" } else { "busy_via_guard" },
            }),
        );
    }

    let eresult = if manifest.is_empty() && state.policy.ok_empty_manifest {
        cs_event("cloud_sync_manifest_ok_empty", json!({}));
        ERESULT_OK
    } else {
        match guard_empty_manifest(&manifest, &state.policy) {
            Some(e) => e,
            None => ERESULT_OK,
        }
    };

    state.last_manifest = manifest;
    state.remote_files_total = state.last_manifest.len() as u64;
    state.awaiting_since = None;
    state.phase = if eresult == ERESULT_OK {
        Phase::ManifestDelivered
    } else {
        Phase::GuardTripped
    };
    if state.manifest_delivered_at.is_none() {
        state.manifest_delivered_at = Some(Instant::now());
    }

    cs_event(
        "cloud_sync_sync_mode",
        json!({
            "ps3_half_files": state.last_manifest.len(),
            "mode": if state.last_manifest.is_empty() { "upload_only" } else { "bidirectional" },
        }),
    );

    let frame = build_file_list_response(state, &state.last_manifest, eresult);
    audit_frame_5207(&frame, state);
    cs_event(
        "cloud_sync_manifest_synthesized",
        json!({
            "files": state.remote_files_total,
            "eresult": eresult,
            "frame_bytes": frame.len(),
            "jobid_echoed": state.last_ufs_jobid,
        }),
    );
    tap_payload("client", EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE, &frame);

    super::sync_upload::start_upload_probe(state);
    arm_harvest(state);

    Ok(DownAction::Respond(frame))
}

// ---------------------------------------------------------------------------
// Harvest — the unilateral upload trigger (once per session, PS3 half empty).
// ---------------------------------------------------------------------------

fn arm_harvest(state: &mut CloudSyncState) {
    if !state.policy.harvest_upload || ps3_half_populated(state) {
        return;
    }
    if !state.upload_queue.is_empty() || state.upload_phase != UploadPhase::Idle {
        return;
    }
    let Some(steamid) = state.hdr_steamid else { return };
    let mut jobs = Vec::new();
    for vf in state.valve_files.iter() {
        if vf.name.contains("ps3cloud_probe") {
            continue;
        }
        let Some(url) = &vf.url else { continue };
        let leaf = vf.name.rsplit('/').next().unwrap_or(&vf.name).to_string();
        if !leaf.ends_with(".sav") && !leaf.ends_with(".cfg") {
            continue;
        }
        let masked = build_masked_filename(steamid, &leaf);
        if !masked_filename_is_canonical(&masked, steamid) {
            continue;
        }
        jobs.push((vf.url.clone().unwrap_or_default(), vf.size, masked, leaf));
        let _ = url;
    }
    if jobs.is_empty() {
        return;
    }
    cs_event(
        "cloud_sync_harvest_armed",
        json!({"jobs": jobs.len()}),
    );
    state.upload_queue.push_back(UploadJob {
        masked_name: "__harvest_fetch__".to_string(), // sentinel
        sha_hex: String::new(),
        payload: Vec::new(),
        kind: "harvest_fetch",
        era_name: None,
        abort: false,
        abort_spent_gen: None,
    });
    state.harvest_fetch_list = jobs;
    state.harvest_index = 0;
}

pub fn pump_harvest(state: &mut CloudSyncState) {
    if !state.policy.harvest_upload || state.harvest_fetch_list.is_empty() {
        return;
    }
    if state
    .upload_queue
    .front()
    .is_some_and(|j| j.kind == "harvest_fetch")
    {
        state.upload_queue.pop_front();
    }
    if state.upload_phase != UploadPhase::Idle || !state.upload_queue.is_empty() {
        return;
    }
    while state.harvest_index < state.harvest_fetch_list.len() {
        let (url, size, masked, leaf) = state.harvest_fetch_list[state.harvest_index].clone();
        state.harvest_index += 1;
        let Some(bytes) = fetch_cdn_file(&url, size) else {
            cs_event("cloud_sync_harvest_failed", json!({"masked_name": masked, "stage": "fetch"}));
            continue;
        };
        state.upload_queue.push_back(UploadJob {
            masked_name: masked.clone(),
            sha_hex: to_hex(&sha1_bytes(&bytes)),
            payload: bytes,
            kind: "harvest",
            era_name: None,
            abort: false,
        abort_spent_gen: None,
        });
        cs_event(
            "cloud_sync_harvest_begin_queued",
            json!({"masked_name": masked, "source_leaf": leaf, "size": size}),
        );
        break; // one real job per tick
    }
}

/// Unsolicited era-valid 5211 per harvested file (post-commit notify).
pub(crate) fn harvest_notify_push(state: &mut CloudSyncState) {
    if state.harvest_done.is_empty() {
        return;
    }
    let harvested: Vec<(String, u32, Vec<u8>)> = std::mem::take(&mut state.harvest_done);
    for (masked, size, sha1) in harvested {
        let f = CloudFile {
            name: masked.clone(),
            size,
            sha: if sha1.is_empty() { None } else { Some(sha1.clone()) },
            time_stamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
            explicit_delete: false,
            url: None,
        };
        let sha = sha1;
        let frame = build_frame_5211(state, &f, &sha);
        state.pending_console_frames.push(frame);
        cs_event(
            "cloud_sync_download_pushed",
            json!({"masked_name": masked, "note": "unsolicited 5211"}),
        );
    }
}

// ---------------------------------------------------------------------------
// Session pushes: 850 token mint, 880 server list, 783 CM list, 5501 splice.
// ---------------------------------------------------------------------------

fn splice_5501_ufs_available(message: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let (id, header, body) = p::proto(message)?;
    if id != EMSG_CLIENT_SERVERS_AVAILABLE {
        return Ok(None);
    }
    let mut entry = Vec::new();
    p::vi(SAV_ENTRY_SERVER_FIELD, SERVER_TYPE_UFS as u64, &mut entry);
    p::vi(SAV_ENTRY_CHANGED_FIELD, 1, &mut entry);
    let mut body = body.to_vec();
    put_bytes_field(&mut body, SAV_SERVER_TYPES_FIELD, &entry);
    Ok(Some(p::message(id, header, &body)))
}

pub fn ufs_availability_push_frame(
    state: &mut CloudSyncState,
    steamid: u64,
    session: u32,
) -> Option<Vec<u8>> {
    if !state.policy.armed || state.ufs_endpoint.is_none() || state.ufs_announced {
        return None;
    }
    state.ufs_announced = true;
    if let Some(cached) = state.last_5501_frame.clone() {
        if let Ok(Some(spliced)) = splice_5501_ufs_available(&cached) {
            tap_payload("client", EMSG_CLIENT_SERVERS_AVAILABLE, &spliced);
            return Some(spliced);
        }
    }
    let mut entry = Vec::new();
    p::vi(SAV_ENTRY_SERVER_FIELD, SERVER_TYPE_UFS as u64, &mut entry);
    p::vi(SAV_ENTRY_CHANGED_FIELD, 1, &mut entry);
    let mut body = Vec::new();
    put_bytes_field(&mut body, SAV_SERVER_TYPES_FIELD, &entry);
    let mut header = Vec::new();
    p::fixed64(HDR_STEAMID_FIELD, steamid, &mut header);
    p::vi(HDR_SESSION_FIELD, session_varint(session), &mut header);
    let frame = p::message(EMSG_CLIENT_SERVERS_AVAILABLE, &header, &body);
    tap_payload("client", EMSG_CLIENT_SERVERS_AVAILABLE, &frame);
    Some(frame)
}

/// Mint the AM session token once per CM session (850 the modern CM never
/// sends to this client presentation).
pub fn session_token_frame(
    state: &mut CloudSyncState,
    steamid: u64,
    session: u32,
) -> Option<Vec<u8>> {
    if !state.policy.mint_session_token {
        cs_event_pub(
            "cloud_sync_mint_disabled",
            json!({"note": "observing whether Valve issues a genuine 850"}),
        );
        return None;
    }
    if state.ufs_session_token.is_some() {
        return None;
    }
    let token = rand::random::<u64>();
    state.ufs_session_token = Some(token);
    cs_event("cloud_sync_session_token_minted", json!({}));
    Some(build_frame_850(steamid, session, token))
}

fn build_frame_850(steamid: u64, session: u32, token: u64) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(1, token, &mut body);
    let mut header = Vec::new();
    p::fixed64(HDR_STEAMID_FIELD, steamid, &mut header);
    p::vi(HDR_SESSION_FIELD, session_varint(session), &mut header);
    p::message(EMSG_CLIENT_SESSION_TOKEN, &header, &body)
}

/// The AM session token minted this session (None until the 850 is built).
pub fn minted_am_session_token(state: &CloudSyncState) -> Option<u64> {
    state.ufs_session_token
}

pub fn server_list_frame(
    state: &mut CloudSyncState,
    steamid: u64,
    session: u32,
    ip_be: u32,
    port: u16,
) -> Option<Vec<u8>> {
    if state.ufs_announced_list || state.ufs_endpoint.is_none() {
        return None;
    }
    state.ufs_announced_list = true;
    let frame = build_frame_880(steamid, session, ip_be, port);
    tap_payload("client", EMSG_CLIENT_SERVER_LIST, &frame);
    audit_frame_880(&frame);
    Some(frame)
}

fn build_frame_880(steamid: u64, session: u32, ip_be: u32, port: u16) -> Vec<u8> {
    let mut body = Vec::new();
    for entry in [
        build_880_server_entry(SERVER_TYPE_CM, ip_be, ERA_CM_PORT),
        build_880_server_entry(SERVER_TYPE_UFS, ip_be, port),
    ] {
        put_bytes_field(&mut body, SVR_SERVERS_FIELD, &entry);
    }
    let mut header = Vec::new();
    p::fixed64(HDR_STEAMID_FIELD, steamid, &mut header);
    p::vi(HDR_SESSION_FIELD, session_varint(session), &mut header);
    p::message(EMSG_CLIENT_SERVER_LIST, &header, &body)
}

fn build_880_server_entry(stype: u32, ip_be: u32, port: u16) -> Vec<u8> {
    let mut e = Vec::new();
    p::vi(SVR_SERVER_TYPE_FIELD, stype as u64, &mut e);
    p::vi(SVR_SERVER_IP_FIELD, ip_be as u64, &mut e);
    p::vi(SVR_SERVER_PORT_FIELD, port as u64, &mut e);
    e
}

pub fn cm_list_frame(
    state: &mut CloudSyncState,
    steamid: u64,
    session: u32,
    servers: &[(u32, u16)],
) -> Option<Vec<u8>> {
    if state.cml_announced || servers.is_empty() {
        return None;
    }
    state.cml_announced = true;
    let frame = build_frame_783(steamid, session, servers);
    tap_payload("client", EMSG_CLIENT_CM_LIST, &frame);
    cs_event(
        "cloud_sync_cm_list_pushed",
        json!({"bytes": frame.len()}),
    );
    Some(frame)
}

fn build_frame_783(steamid: u64, session: u32, servers: &[(u32, u16)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (ip_be, _) in servers {
        let mut addr = Vec::new();
        p::vi(CML_IPADDR_V4_FIELD, *ip_be as u64, &mut addr);
        put_bytes_field(&mut body, CML_CM_SERVERS_FIELD, &addr);
    }
    for (_, port) in servers {
        p::vi(2, *port as u64, &mut body);
    }
    let mut header = Vec::new();
    p::fixed64(HDR_STEAMID_FIELD, steamid, &mut header);
    p::vi(HDR_SESSION_FIELD, session_varint(session), &mut header);
    p::message(EMSG_CLIENT_CM_LIST, &header, &body)
}

// ---------------------------------------------------------------------------
// Silence checks + wake push.
// ---------------------------------------------------------------------------

pub fn check_silence(state: &mut CloudSyncState) {
    if let Some(started) = state.awaiting_since {
        if !state.unanswered_logged && started.elapsed() > UFS_REPLY_TIMEOUT {
            state.unanswered_logged = true;
            cs_event(
                "cloud_sync_ufs_unanswered",
                json!({
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "jobid": state.last_ufs_jobid,
                    "pending_cm_jobid": state.pending_cm_jobid,
                    "last_error": state.last_error,
                }),
            );
        }
    }
    if let Some(pending) = state.pending_cm_jobid {
        if let Some(started) = state.awaiting_since {
            if started.elapsed() > UFS_REPLY_TIMEOUT && state.unanswered_logged {
                cs_event("cloud_sync_cm_enumerate_timeout", json!({"jobid": pending}));
                state.pending_cm_jobid = None;
            }
        }
    }
}

pub fn check_wake(state: &mut CloudSyncState) {
    if !state.policy.wake_push {
        return;
    }
    let Some(delivered) = state.manifest_delivered_at else { return };
    let delay = match state.wake_pushes_done {
        0 => WAKE_PUSH_DELAY,
        1 => WAKE_PUSH_SECOND_DELAY,
        _ => return,
    };
    if delivered.elapsed() < delay {
        return;
    }
    state.wake_pushes_done += 1;
    let change_number = state.session_started_at.elapsed().as_secs() + 100
    + u64::from(state.wake_pushes_done);
    let frame = appinfo_update_frame(state, change_number);
    // APPINFO PUSH TAP (2026-12-02): full hex of the 841 we relay to the
    // console + WHICH kv source it carries, so captures distinguish
    // Valve's genuine UFS section (source=valve_live) from our synthetic
    // fallback (source=fallback_synthetic) without hand-decoding the
    // truncated generic head_hex tap.
    cs_event(
        "cloud_sync_appinfo_push_tap",
        json!({
            "n": state.wake_pushes_done,
            "change_number": change_number,
            "source": if state.last_live_appinfo_kv.is_some() { "valve_live" } else { "fallback_synthetic" },
            "kv_bytes": state.last_live_appinfo_kv.as_ref().map_or(0, |k| k.len()),
            "frame_bytes": frame.len(),
            "hex": to_hex(&frame),
        }),
    );
    tap_payload("client", EMSG_CLIENT_APP_INFO_RESPONSE, &frame);
    state.pending_console_frames.push(frame);
    cs_event(
        "cloud_sync_wake_push",
        json!({
            "n": state.wake_pushes_done,
            "change_number": change_number,
            "elapsed_s": delivered.elapsed().as_secs(),
        }),
    );
}

fn appinfo_update_frame(state: &CloudSyncState, change_number: u64) -> Vec<u8> {
    let kv = state
    .last_live_appinfo_kv
    .clone()
    .unwrap_or_else(|| appinfo_kv_blob_for_app(APP_PORTAL2));
    build_frame_841(state, change_number, APPINFO_SECTION_UFS, &kv)
}

fn build_frame_841(
    state: &CloudSyncState,
    change_number: u64,
    section_id: u32,
    kv_blob: &[u8],
) -> Vec<u8> {
    let mut section: Vec<u8> = Vec::new();
    p::vi(APPI_SECTION_ID_FIELD, section_id as u64, &mut section);
    put_bytes_field(&mut section, APPI_SECTION_KV_FIELD, kv_blob);

    let mut app: Vec<u8> = Vec::new();
    p::vi(APPI_APP_ID_FIELD, APP_PORTAL2 as u64, &mut app);
    p::vi(APPI_CHANGE_NUMBER_FIELD, change_number, &mut app);
    put_bytes_field(&mut app, APPI_APP_SECTIONS_FIELD, &section);

    let mut body: Vec<u8> = Vec::new();
    put_bytes_field(&mut body, APPI_APPS_FIELD, &app);

    let mut header: Vec<u8> = Vec::new();
    push_identity_header(state, &mut header);
    p::message(EMSG_CLIENT_APP_INFO_RESPONSE, &header, &body)
}

/// Hand-built ufs/cloud config section for Portal 2 (offline FALLBACK only;
/// observe_down caches the console's own live UFS section).
// PLAN B (2026-12-02): the cfg/*.cfg pattern is REMOVED. Captures show
// the era PS3 client never uploads configs (only SAVE/*.sav, ever), so
// registering the pattern only taught the game's Auto-Cloud to expect
// a cloud config — which never materialized, and the reconciliation on
// every boot fell back to defaults. Without the pattern the game
// treats cfg/*.cfg as purely local and stops resetting it.
pub fn appinfo_kv_blob_for_app(_app: u32) -> Vec<u8> {
    let kv: &str = r#""620"
    {
    "ufs"
    {
    "quota"				"104857600"
    "maxnumfiles"			"1000"
    "platforms_to_sync"		"4"
    "max_platforms_to_sync"	"-1"
    "savefiles"
    {
    "0"
    {
    "root"		"gameinstall"
    "pattern"		"SAVE/*"
    "platforms"		"-1"
    "recursive"		"1"
}
}
}
}"#;
    kv.as_bytes().to_vec()
}

/// RETIRED 840 appinfo probe: stub kept so gateway call sites compile; the
/// console's own healthy PICS session made it redundant.
pub fn appinfo_probe_frame(state: &mut CloudSyncState) -> Option<Vec<u8>> {
    let _ = state;
    None
}

/// Facade re-export for gateway compatibility (dropped features trimmed).
pub fn summary(state: &CloudSyncState) -> serde_json::Value {
    json!({
        "phase": format!("{:?}", state.phase),
        "manifest_files": state.last_manifest.len(),
        "remote_files_total": state.remote_files_total,
        "ufs_logged_in": state.ufs_logged_in,
        "login_token_seen": state.last_login_token.is_some(),
        "last_ufs_jobid": state.last_ufs_jobid,
        "pending_cm_jobid": state.pending_cm_jobid,
        "last_error": state.last_error,
        "upload_phase": format!("{:?}", state.upload_phase),
        "upload_queued": state.upload_queue.len(),
        "replay_pending": state.pending_replay_jobs.len(),
        "harvest_pushed": state.harvest_done.len(),
    })
}

// Re-exports so gateway.rs / main.rs keep compiling against the engine's
// single entry module (sync_core); no module outside the sync_* family is
// expected to reference sync_state/sync_upload directly.

// Module-level coordination exports (see sync_core for startup wiring).
