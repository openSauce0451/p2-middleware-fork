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

#[derive(Clone, Copy, Debug)]
pub struct CloudSyncPolicy {
    pub armed: bool,

    pub empty_manifest_guard: bool,
    pub synthesize_on_silence: bool,

    pub busy_stub: bool,
    pub appinfo_probe: bool,
    pub synth_appinfo: bool,
    pub wake_push: bool,
    pub upload_probe: bool,

    pub upload_broker: bool,

    pub ok_empty_manifest: bool,

    pub harvest_upload: bool,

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

            wake_push: false,
            upload_probe: false,
            upload_broker: false,
            ok_empty_manifest: true,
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
    pub kind: &'static str,

    pub era_name: Option<String>,
    pub abort: bool,

    pub abort_spent_gen: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct CloudFile {
    pub name: String,
    pub size: u32,
    pub sha: Option<Vec<u8>>,
    pub time_stamp: u64,
    pub explicit_delete: bool,
    pub url: Option<String>,

    pub platforms: u32,
}

pub struct CloudSyncState {
    pub(crate) policy: CloudSyncPolicy,
    pub(crate) phase: Phase,
    pub(crate) awaiting_since: Option<Instant>,
    pub(crate) unanswered_logged: bool,
    pub last_ufs_jobid: Option<u64>,
    pub(crate) hdr_steamid: Option<u64>,
    pub(crate) hdr_session: Option<u64>,

    pub(crate) send_path_prefixes: bool,
    pub(crate) remote_files_total: u64,
    pub(crate) last_manifest: Vec<CloudFile>,

    pub(crate) valve_files: Vec<CloudFile>,
    pub(crate) pending_cm_jobid: Option<u64>,
    pub(crate) self_jobid_next: u64,
    pub(crate) last_failure_at: Option<Instant>,
    pub(crate) last_error: Option<&'static str>,
    pub(crate) ufs_session_token: Option<u64>,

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
    pub(crate) pending_console_frames: Vec<Vec<u8>>,
    pub(crate) pending_upstream_frames: Vec<Vec<u8>>,
    pub(crate) last_5501_frame: Option<Vec<u8>>,

    pub(crate) upload_phase: UploadPhase,
    pub(crate) upload_jobid: Option<u64>,
    pub(crate) upload_current: Option<UploadJob>,
    pub(crate) upload_queue: std::collections::VecDeque<UploadJob>,

    pub(crate) launch_intent_jobid: Option<u64>,

    pub(crate) pending_replay_jobs: Vec<AdmittedUpload>,

    pub delete_verdict_cache: std::collections::HashMap<String, bool>,

    pub pending_deletes: Vec<String>,

    pub delete_in_flight: DeleteInFlight,

    pub(crate) harvest_done: Vec<(String, u32, Vec<u8>)>,
    pub(crate) harvest_fetch_list: Vec<(String, u32, String, String)>,
    pub(crate) harvest_index: usize,

    pub(crate) enumerate_completed_ok: bool,

    pub(crate) last_enumerate_eresult: Option<u32>,
    pub(crate) last_live_appinfo_kv: Option<Vec<u8>>,

    pub(crate) change_number_current: Option<u64>,

    pub(crate) sha_cache: std::collections::HashMap<String, Vec<u8>>,
}

impl Default for CloudSyncState {
    fn default() -> Self {
        Self::new(CloudSyncPolicy::default())
    }
}

impl CloudSyncState {
    pub fn new(policy: CloudSyncPolicy) -> Self {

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
            send_path_prefixes: false,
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
            pending_console_frames: Vec::new(),
            pending_upstream_frames: Vec::new(),
            last_5501_frame: None,
            upload_phase: UploadPhase::Idle,
            upload_jobid: None,
            upload_current: None,
            upload_queue: std::collections::VecDeque::new(),
            launch_intent_jobid: None,
            pending_replay_jobs: Vec::new(),
            pending_deletes: Vec::new(),
            delete_verdict_cache: std::collections::HashMap::new(),
            delete_in_flight: DeleteInFlight::default(),
            harvest_done: Vec::new(),
            harvest_fetch_list: Vec::new(),
            harvest_index: 0,
            enumerate_completed_ok: false,
            last_enumerate_eresult: None,
            last_live_appinfo_kv: None,
            change_number_current: None,
            sha_cache: std::collections::HashMap::new(),
        }
    }

    pub fn set_credentials(&mut self, _refresh_token: &str) {}

    pub fn set_ufs_endpoint(&mut self, ip_be: u32, port: u16) {
        if std::env::var("P2M_NO_UFS_ENDPOINT").ok().as_deref() == Some("1") {
            cs_event(
                "cloud_sync_ufs_endpoint_experiment",
                json!({"mode": "no_ufs_endpoint", "note": "880 type-21 and 5501 UFS announcement suppressed; watching for CM-leg UFS fallback"}),
            );
            return;
        }
        self.ufs_endpoint = Some((ip_be, port));
    }

    pub fn suppression_override(&self, id: u32) -> bool {
        self.policy.armed && id != 5463 && CURRENTLY_SUPPRESSED.contains(&id)
    }

    pub fn policy_armed_cached(&self) -> bool {
        self.policy.armed
    }

    pub(crate) fn allocate_jobid(&mut self) -> u64 {
        let job = self.self_jobid_next;
        self.self_jobid_next = self.self_jobid_next.wrapping_add(1);
        job
    }

    pub fn journal_spool_upload(&self, entry: &AdmittedUpload) {
        super::sync_journal::spool_upload(entry);

        if let (Some(steamid), Some(ts)) = (self.hdr_steamid, entry.declared_ts) {
            super::sync_stamp_ledger::store_upload_ts(steamid, &entry.masked_name, ts);
        }

        super::sync_known_registry::remember_upload(
            &super::sync_known_registry::KnownFileRecord {
                era_name: entry.era_name.clone(),
                masked_name: entry.masked_name.clone(),
                sha1_hex: super::sync_helpers::to_hex(&entry.sha1),
                size: entry.size,
                declared_ts: entry.declared_ts,
            },
        );
    }

    pub fn journal_replay_on_attach(&mut self) {
        let (uploads, deletes) = super::sync_journal::load_all();
        let uploads_queued = uploads.len();
        let delete_count = deletes.len();
        for u in uploads {
            let entry = u.0;

            if let (Some(steamid), Some(ts)) = (self.hdr_steamid, entry.declared_ts) {
                super::sync_stamp_ledger::store_upload_ts(
                    steamid,
                    &entry.masked_name,
                    ts,
                );
            }
            self.upload_queue.push_back(UploadJob {
                masked_name: entry.masked_name.clone(),
                sha_hex: super::sync_helpers::to_hex(&entry.sha1),
                payload: entry.raw,
                kind: "replay",
                era_name: Some(entry.era_name),
                abort: false,
                abort_spent_gen: None,
            });
        }
        for d in deletes {
            let record = d.0;
            if !self.pending_deletes.contains(&record.masked_name) {
                self.pending_deletes.push(record.masked_name.clone());
            }
        }
        if uploads_queued > 0 || delete_count > 0 {
            super::sync_tap::cs_event(
                "cloud_sync_journal_replay_armed",
                serde_json::json!({
                    "uploads_queued": uploads_queued,
                    "delete_tombstones_restored": delete_count,
                }),
            );
        }
    }

    pub fn journal_clear_upload(&self, masked_name: &str, sha1: &[u8]) {
        super::sync_journal::clear_upload(masked_name, sha1);
    }

    pub fn journal_clear_upload_by_digest(&self, masked_name: &str) {
        super::sync_journal::clear_upload_by_digest(masked_name);
    }

    pub(crate) fn next_wake_change_number(&mut self) -> u64 {
        let Some(steamid) = self.hdr_steamid else {

            let next = self.change_number_current.map_or(wallclock_seed(), |c| c + 1);
            self.change_number_current = Some(next);
            return next;
        };
        if self.change_number_current.is_none() {

            let next = match super::sync_stamp_ledger::load_change_number(steamid) {
                Some(persisted) => {
                    cs_event(
                        "cloud_sync_change_number_seeded_persisted",
                        json!({"note": "resuming above the last consumed seed"}),
                    );
                    persisted.saturating_add(1)
                }
                None => {
                    cs_event(
                        "cloud_sync_change_number_seeded_wallclock",
                        json!({"note": "no persisted seed; wall-clock domain base"}),
                    );
                    wallclock_seed()
                }
            };
            self.change_number_current = Some(next);
            return next;
        }
        let next = self.change_number_current.map_or(wallclock_seed(), |c| c + 1);
        self.change_number_current = Some(next);
        next
    }

    pub(crate) fn bridge_now_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub(crate) fn authored_upload_ts(&self, masked_name: &str) -> Option<u64> {
        let steamid = self.hdr_steamid?;
        let ts = super::sync_stamp_ledger::load_upload_ts(steamid, masked_name)?;
        Some(ts.min(self.bridge_now_secs()))
    }
}

fn wallclock_seed() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.saturating_sub(GLOBALID_EPOCH_2005)
}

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

pub fn drain_pending_console_frames(state: &mut CloudSyncState) -> Vec<Vec<u8>> {
    std::mem::take(&mut state.pending_console_frames)
}

pub fn drain_pending_upstream_frames(state: &mut CloudSyncState) -> Vec<Vec<u8>> {
    std::mem::take(&mut state.pending_upstream_frames)
}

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

        let served_mask = f.platforms | PLATFORM_PS3;
        if served_mask != PLATFORMS_ALL {
            cs_event(
                "cloud_sync_platforms_mask_widened",
                json!({
                    "stored_mask": f.platforms,
                    "served_mask": served_mask,
                }),
            );
        }
        p::vi(UFS_FILE_PLATFORMS_TO_SYNC_FIELD, served_mask as u64, &mut file_msg);
        put_bytes_field(&mut body, UFS_FILES_FIELD, &file_msg);
    }

    if state.send_path_prefixes {
        p::bin(UFS_PATH_PREFIXES_FIELD, b"", &mut body);
    }

    let mut header: Vec<u8> = Vec::new();
    push_identity_header(state, &mut header);
    if let Some(jobid) = state.last_ufs_jobid {
        p::fixed64(HDR_JOBID_TARGET_FIELD, jobid, &mut header);
    }
    p::vi(HDR_ERESULT_FIELD, eresult as u64, &mut header);
    p::message(EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE, &header, &body)
}

fn guard_empty_manifest(
    manifest: &[CloudFile],
    policy: &CloudSyncPolicy,
    enumerate_completed_ok: bool,
) -> Option<u32> {
    let destructive = manifest.is_empty() || manifest.iter().all(|f| f.explicit_delete);
    if destructive && policy.empty_manifest_guard {
        return Some(ERESULT_BUSY);
    }

    if destructive && !enumerate_completed_ok {
        return Some(ERESULT_BUSY);
    }
    None
}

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

#[derive(Debug)]
pub enum UpAction {

    Continue(Vec<u8>),

    Respond(Vec<u8>),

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

    pump_replay_jobs(state);
    pump_harvest(state);
    pump_upload_queue(state);
    pump_delete_timeout(state);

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

                state.send_path_prefixes =
                    p::proto(message).ok().map_or(false, |(_, _, body)| {
                        p::fields(&body)
                            .ok()
                            .and_then(|bf| p::uint(&bf, UFS_SEND_PATH_PREFIXES_FIELD).ok().flatten())
                            .unwrap_or(0)
                            != 0
                    });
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

                if state.policy.busy_stub {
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

        EMSG_UFS_GET_FILE_LIST_FOR_APP => {
            state.phase = Phase::GuardTripped;
            state.awaiting_since = None;
            Some(build_file_list_response(state, &[], ERESULT_BUSY))
        }

        EMSG_UFS_LOGIN_REQUEST => {
            let mut body = Vec::new();
            p::vi(UFS_LOGIN_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
            Some(busy_reply(EMSG_UFS_LOGIN_RESPONSE, body))
        }

        EMSG_UFS_UPLOAD_FILE_REQUEST => {
            let mut body = Vec::new();
            p::vi(1, ERESULT_BUSY as u64, &mut body);
            Some(busy_reply(EMSG_UFS_UPLOAD_FILE_RESPONSE, body))
        }

        EMSG_UFS_DOWNLOAD_REQUEST => {
            let mut body = Vec::new();
            p::vi(DL_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
            p::vi(DL_RESP_APP_ID_FIELD, app as u64, &mut body);
            Some(busy_reply(EMSG_UFS_DOWNLOAD_RESPONSE, body))
        }

        EMSG_UFS_GET_SINGLE_FILE_INFO => {
            let mut body = Vec::new();
            p::vi(DL_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
            p::vi(SF_RESP_APP_ID_FIELD, app as u64, &mut body);
            if !name.is_empty() {
                put_string_field(&mut body, SF_RESP_FILE_NAME_FIELD, &name);
            }
            Some(busy_reply(EMSG_UFS_GET_SINGLE_FILE_INFO_RESPONSE, body))
        }

        EMSG_UFS_UPLOAD_COMMIT => {
            let mut body = Vec::new();
            p::vi(DL_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
            Some(busy_reply(EMSG_UFS_UPLOAD_COMMIT_RESPONSE, body))
        }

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
        _ => None,
    }
}

#[derive(Debug)]
pub enum DownAction {
    Deliver(Vec<u8>),
    Withhold,

    Respond(Vec<u8>),
    Abort(&'static str),
}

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

    if !state.harvest_done.is_empty() {
        harvest_notify_push(state);
    }

    if id == 5501 {
        state.last_5501_frame = Some(message.to_vec());
    }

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

        if id == EMSG_SERVICE_METHOD_RESPONSE {
            let Some((job_target, eresult)) = parse_147_head(message) else {
                return Ok(DownAction::Deliver(message.to_vec()));
            };

            if let Some(action) = observe_down_upload_leg(state, message, job_target, eresult) {
                return action;
            }

            if state.pending_cm_jobid.is_some() {
                let job_match = job_target.is_some_and(|jt| Some(jt) == state.pending_cm_jobid);
                if job_match {
                    state.pending_cm_jobid = None;
                    state.last_enumerate_eresult = Some(eresult as u32);

                    if eresult != ERESULT_OK as u64 {
                        state.last_failure_at = Some(Instant::now());
                        state.last_error = Some("cloud_enumerate_eresult");
                        state.phase = Phase::GuardTripped;
                        let frame = build_file_list_response(state, &[], ERESULT_BUSY);
                        cs_event(
                            "cloud_sync_enumerate_non_ok_busy",
                            json!({
                                "eresult": eresult,
                                "jobid": job_target,
                                "bytes": frame.len(),
                            }),
                        );
                        tap_payload("client", EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE, &frame);
                        return Ok(DownAction::Respond(frame));
                    }
                    let parsed = p::proto(message).ok().map(|(_, _, body)| body);
                    return match parsed.and_then(|body| parse_cloud_enumerate(body).ok().flatten()) {
                        Some(manifest) => {

                            state.enumerate_completed_ok = true;

                            for f in manifest.iter() {
                                if let Some(sha) = &f.sha {
                                    state
                                        .sha_cache
                                        .entry(f.name.clone())
                                        .or_insert_with(|| sha.clone());
                                }
                            }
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

        if id == EMSG_CLIENT_APP_INFO_RESPONSE
            || id == EMSG_CLIENT_APP_INFO_UPDATE
            || id == EMSG_CLIENT_APP_INFO_CHANGES
        {
            state.appinfo_injected_at = None;
            let (_, _, body) = match p::proto(message) {
                Ok(v) => v,
                Err(_) => {
                    cs_event("cloud_sync_appinfo_unparsable", json!({"emsg": id}));
                    return Ok(DownAction::Deliver(message.to_vec()));
                }
            };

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

                                cs_event(
                                    "cloud_sync_appinfo_valve_kv_tap",
                                    json!({
                                        "app": APP_PORTAL2,
                                        "bytes": kv.len(),
                                        "text": String::from_utf8_lossy(kv),
                                        "hex": to_hex(kv),
                                    }),
                                );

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

            let enumerate_sha = p::bytes(&uf, CLOUD_USERFILE_SHA_FIELD)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            .map(|s| super::sync_helpers::hex_to_bytes(&s))
            .filter(|b| b.len() == 20);

            let mut recognized_bits: u32 = 0;
            let mut saw_platform_string = false;
            let mut saw_unrecognized = false;
            for pf in uf.iter().filter(|f| f.number == CLOUD_USERFILE_PLATFORMS_FIELD && f.wire == 2) {
                let s = String::from_utf8(pf.value.to_vec()).unwrap_or_default();
                if s.is_empty() {
                    saw_unrecognized = true;
                    continue;
                }
                saw_platform_string = true;
                match s.as_str() {
                    "Windows" => recognized_bits |= PLATFORM_WINDOWS,
                    "MacOS" | "macOS" => recognized_bits |= PLATFORM_OSX,
                    "Linux" => recognized_bits |= PLATFORM_LINUX,
                    _ => saw_unrecognized = true,
                }
            }
            let platforms = if saw_platform_string && !saw_unrecognized {
                recognized_bits
            } else {
                PLATFORMS_ALL
            };
            files.push(CloudFile {
                name,
                size,
                sha: enumerate_sha,
                time_stamp: stamp,
                explicit_delete: false,
                url,
                platforms,
            });
        }
    }
    Ok(Some(files))
}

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

fn parse_sha1_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() != 40 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(20);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn deliver_synthesized_manifest(
    state: &mut CloudSyncState,
    _upstream_eresult: u64,
    mut manifest: Vec<CloudFile>,
) -> io::Result<DownAction> {

    {
        let enumerated: std::collections::HashSet<&str> =
            manifest.iter().map(|f| f.name.as_str()).collect();
        let known = super::sync_known_registry::load_all();
        let mut preserved: Vec<CloudFile> = Vec::new();
        for k in &known {
            let present_under_either = enumerated.contains(k.masked_name.as_str())
                || enumerated.contains(k.era_name.as_str());
            if present_under_either {
                continue;
            }
            if state.pending_deletes.contains(&k.masked_name) {
                continue;
            }
            let sha = parse_sha1_hex(&k.sha1_hex);
            preserved.push(CloudFile {
                name: k.era_name.clone(),
                size: k.size,
                sha,
                time_stamp: k.declared_ts.unwrap_or(0),
                explicit_delete: false,
                url: None,
                platforms: PLATFORMS_ALL,
            });
        }
        if !preserved.is_empty() {
            super::sync_tap::cs_event(
                "cloud_sync_manifest_preserved_files",
                serde_json::json!({
                    "count": preserved.len(),
                    "names": preserved.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
                    "reason": "absent_from_modern_enumerate_but_console_declared",
                }),
            );
        }

        let mut union_manifest = manifest;
        union_manifest.extend(preserved);
        manifest = union_manifest;
    }
    state.valve_files = manifest.clone();
    let remote_total = manifest.len();

    let tombstoned: Vec<String> = state.pending_deletes.clone();
    let valve_files: Vec<CloudFile> = state
    .valve_files
    .iter()
    .filter(|f| !tombstoned.contains(&f.name))
    .cloned()
    .collect();

    let mut mask_pairs: Vec<(String, String)> = Vec::new();
    let mut translated: Vec<CloudFile> = valve_files
    .iter()
    .filter_map(|f| {

        let era = state
            .hdr_steamid
            .and_then(|steamid| back_translate_masked_name(f.name.as_str(), steamid));
        let era_written = era.is_some();

        if let Some(era_name) = &era {
            mask_pairs.push((era_name.clone(), f.name.clone()));
        }
        let name = era.unwrap_or_else(|| f.name.clone());

        let authored_ts = era_written
            .then(|| state.authored_upload_ts(&f.name))
            .flatten();
        if let Some(console_ts) = authored_ts {
            let skew = f.time_stamp.abs_diff(console_ts);
            if skew > super::sync_stamp_ledger::CLOCK_SKEW_REPORT_SECS {
                cs_event(
                    "clock_skew_detected",
                    json!({
                        "masked_name": f.name,
                        "console_declared_ts": console_ts,
                        "valve_stored_ts": f.time_stamp,
                        "skew_secs": skew,
                        "note": "replay latency or console/Valve clock divergence",
                    }),
                );
            }
        }
        Some(CloudFile {
            name,
            size: f.size,
            sha: f.sha.clone(),
            time_stamp: authored_ts.unwrap_or(f.time_stamp),
            explicit_delete: false,
            url: f.url.clone(),
            platforms: f.platforms,
        })
    })
    .filter(|f| !tombstoned.contains(&f.name))
    .collect();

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

    fill_shas_from_cdn(&mut translated);

    for f in translated.iter() {
        let Some(sha) = &f.sha else { continue };
        state
            .sha_cache
            .entry(f.name.clone())
            .or_insert_with(|| sha.clone());
        if let Some(masked) = mask_pairs.iter().find(|(m, _)| m == &f.name).map(|(_, d)| d) {
            state
            .sha_cache
            .entry(masked.clone())
            .or_insert_with(|| sha.clone());
        }
    }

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
            "ok_empty_manifest_answered",
            json!({
                "enumerate_eresult": state.last_enumerate_eresult,
                "valve_files_n": remote_total,
                "ps3_half_n": manifest.len(),
            }),
        );
        cs_event(
            "cloud_sync_manifest_ps3_half_empty",
            json!({
                "remote_files": remote_total,
                "answer": if state.policy.ok_empty_manifest && state.enumerate_completed_ok { "ok_empty" } else { "busy_via_guard" },
            }),
        );
    }

    let ok_empty_allowed =
        manifest.is_empty() && state.policy.ok_empty_manifest && state.enumerate_completed_ok;
    let eresult = if ok_empty_allowed {
        cs_event("cloud_sync_manifest_ok_empty", json!({}));
        ERESULT_OK
    } else {
        match guard_empty_manifest(&manifest, &state.policy, state.enumerate_completed_ok) {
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
        masked_name: "__harvest_fetch__".to_string(),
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

        file_content_tap(&masked, &bytes);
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
        break;
    }
}

const CONTENT_TAP_MAX: usize = 4096;

pub(crate) fn file_content_tap(masked_name: &str, bytes: &[u8]) {

    let head = &bytes[..bytes.len().min(512)];
    let printable = head.iter().filter(|b| {
        let c = **b;
        c == 0x0a || c == 0x0d || c == 0x09 || (0x20..0x7f).contains(&c)
    }).count();
    let text_shaped = !head.is_empty() && printable * 10 >= head.len() * 7;

    let head_hex = to_hex(&bytes[..bytes.len().min(64)]);
    let mut body = serde_json::Map::new();
    body.insert("name".into(), json!(masked_name));
    body.insert("bytes".into(), json!(bytes.len()));
    body.insert("sha1".into(), json!(to_hex(&sha1_bytes(bytes))));
    body.insert("head_hex".into(), json!(head_hex));
    if text_shaped {

        let mut strings: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut budget = CONTENT_TAP_MAX;
        for &b in bytes {
            if b == 0x0a || b == 0x0d {
                b' ';
            }
            let ch = b as char;
            if (0x20..0x7f).contains(&b) || b == 0x09 {
                cur.push(ch);
            } else {
                if cur.len() >= 4 {
                    let t = cur.trim().to_string();
                    if !t.is_empty() {
                        budget = budget.saturating_sub(t.len() + 1);
                        if budget > 0 {
                            strings.push(t);
                        } else {
                            break;
                        }
                    }
                }
                cur.clear();
            }
        }
        if cur.len() >= 4 && budget > 0 {
            strings.push(cur.trim().to_string());
        }
        body.insert("text".into(), json!(strings.join("\n")));
    } else {
        body.insert("binary".into(), json!(true));
    }
    super::sync_tap::cs_event("cloud_sync_file_content_tap", serde_json::Value::Object(body));
}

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

            platforms: PLATFORM_PS3,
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

    let change_number = state.next_wake_change_number();
    if let Some(steamid) = state.hdr_steamid {
        super::sync_stamp_ledger::store_change_number(steamid, change_number);
    }
    let frame = appinfo_update_frame(state, change_number);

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
    tap_payload("client", EMSG_CLIENT_APP_INFO_CHANGES, &frame);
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

    let mut body: Vec<u8> = Vec::new();
    p::vi(APPI_CHANGE_NUMBER_FIELD, change_number, &mut body);

    p::vi(APPI_FORCE_FULL_UPDATE_FIELD, 0, &mut body);
    p::vi(APPI_APP_IDS_FIELD, APP_PORTAL2 as u64, &mut body);

    let mut header: Vec<u8> = Vec::new();
    push_identity_header(state, &mut header);
    p::message(EMSG_CLIENT_APP_INFO_CHANGES, &header, &body)
}

#[allow(dead_code)]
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

pub fn appinfo_probe_frame(state: &mut CloudSyncState) -> Option<Vec<u8>> {
    let _ = state;
    None
}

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

#[cfg(test)]
mod step2_tests {

    use super::*;

    fn armed_policy(ok_empty: bool) -> CloudSyncPolicy {
        CloudSyncPolicy {
            armed: true,
            empty_manifest_guard: true,
            synthesize_on_silence: true,
            ok_empty_manifest: ok_empty,

            wake_push: true,
            ..CloudSyncPolicy::default()
        }
    }

    fn frame(id: u32, header_fields: &[(u32, u64)], body: &[u8]) -> Vec<u8> {
        let mut h = Vec::new();
        for (n, v) in header_fields {
            if *n == HDR_STEAMID_FIELD {
                p::fixed64(*n, *v, &mut h);
            } else {
                p::vi(*n, *v, &mut h);
            }
        }
        p::message(id, &h, body)
    }

    fn ereply(id: u32, jobid_target: u64, eresult: u64, body: &[u8]) -> Vec<u8> {
        frame(
            id,
            &[(HDR_JOBID_TARGET_FIELD, jobid_target), (HDR_ERESULT_FIELD, eresult)],
            body,
        )
    }

    fn request_manifest(state: &mut CloudSyncState, jobid: u64) {
        let msg = frame(
            EMSG_UFS_GET_FILE_LIST_FOR_APP,
            &[
                (HDR_STEAMID_FIELD, 0x0110_0001_2345_6789),
                (HDR_SESSION_FIELD, 77),
                (HDR_JOBID_SOURCE_FIELD, jobid),
            ],
            &[],
        );
        let action = observe_up(EMSG_UFS_GET_FILE_LIST_FOR_APP, &msg, state)
            .unwrap()
            .expect("5206 must produce an action");
        assert!(
            matches!(action, UpAction::Inject(_)),
            "armed+synthesize must inject the enumerate, got {action:?}"
        );
        assert!(state.pending_cm_jobid.is_some());
    }

    fn reply_eresult_of(respond_frame: &[u8]) -> u64 {
        let (_, header, _) = p::proto(respond_frame).unwrap();
        let hf = p::fields(header).unwrap();
        p::uint(&hf, HDR_ERESULT_FIELD).unwrap().unwrap()
    }

    #[test]
    fn non_ok_enumerate_answers_busy_never_ok_empty() {
        let mut state = CloudSyncState::new(armed_policy(true));
        request_manifest(&mut state, 1000);
        let Some(job) = state.pending_cm_jobid else {
            panic!("enumerate must be in flight");
        };

        let reply = ereply(EMSG_SERVICE_METHOD_RESPONSE, job, ERESULT_FAIL as u64, &[]);
        let action = observe_down(EMSG_SERVICE_METHOD_RESPONSE, &reply, &mut state).unwrap();
        match action {
            DownAction::Respond(f) => {
                assert_eq!(reply_eresult_of(&f), ERESULT_BUSY as u64);
                assert_eq!(p::id(&f).unwrap(), EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE);
                assert_eq!(state.phase, Phase::GuardTripped);
                assert!(!state.enumerate_completed_ok);
            }
            other => panic!("non-OK enumerate must Respond(Busy 5207), got {other:?}"),
        }
    }

    #[test]
    fn ok_empty_enumerate_grounded_gets_ok_empty_answer() {

        let mut state = CloudSyncState::new(armed_policy(true));
        request_manifest(&mut state, 2000);
        let job = state.pending_cm_jobid.unwrap();

        let reply = ereply(EMSG_SERVICE_METHOD_RESPONSE, job, ERESULT_OK as u64, &[]);
        let action = observe_down(EMSG_SERVICE_METHOD_RESPONSE, &reply, &mut state).unwrap();
        match action {
            DownAction::Respond(f) => {
                assert_eq!(reply_eresult_of(&f), ERESULT_OK as u64);
                assert!(state.enumerate_completed_ok);
                assert!(state.last_manifest.is_empty());
            }
            other => panic!("grounded OK-empty enumerate must Respond(OK 5207), got {other:?}"),
        }
    }

    #[test]
    fn ok_empty_enumerate_ungrounded_stays_busy() {

        let mut state = CloudSyncState::new(armed_policy(false));
        request_manifest(&mut state, 3000);
        let job = state.pending_cm_jobid.unwrap();
        let reply = ereply(EMSG_SERVICE_METHOD_RESPONSE, job, ERESULT_OK as u64, &[]);
        let action = observe_down(EMSG_SERVICE_METHOD_RESPONSE, &reply, &mut state).unwrap();
        match action {
            DownAction::Respond(f) => {
                assert_eq!(reply_eresult_of(&f), ERESULT_BUSY as u64);
                assert!(state.enumerate_completed_ok);
            }
            other => panic!("shielded empty manifest must Respond(Busy 5207), got {other:?}"),
        }
    }

    #[test]
    fn download_before_enumerate_answers_busy_not_filenotfound() {
        let mut state = CloudSyncState::new(armed_policy(true));
        state.hdr_steamid = Some(0x0110_0001_2345_6789);
        let body = {
            let mut b = Vec::new();
            p::vi(DL_REQ_APP_ID_FIELD, APP_PORTAL2 as u64, &mut b);
            p::bin(DL_REQ_FILE_NAME_FIELD, b"SAVE/123/x.sav", &mut b);
            b
        };
        let msg = frame(
            EMSG_UFS_DOWNLOAD_REQUEST,
            &[(HDR_JOBID_SOURCE_FIELD, 9001)],
            &body,
        );
        let action = observe_up(EMSG_UFS_DOWNLOAD_REQUEST, &msg, &mut state)
            .unwrap()
            .expect("5210 must be answered");
        match action {
            UpAction::Respond(f) => {
                assert_eq!(p::id(&f).unwrap(), EMSG_UFS_DOWNLOAD_RESPONSE);
                assert_eq!(
                    reply_eresult_of(&f),
                    ERESULT_BUSY as u64,
                    "pre-enumerate 5210 must answer Busy, never FileNotFound"
                );
            }
            other => panic!("pre-enumerate 5210 must Respond(Busy 5211), got {other:?}"),
        }
    }

    #[test]
    fn single_file_info_before_enumerate_answers_busy_not_filenotfound() {
        let mut state = CloudSyncState::new(armed_policy(true));
        state.hdr_steamid = Some(0x0110_0001_2345_6789);
        let body = {
            let mut b = Vec::new();
            p::vi(DL_REQ_APP_ID_FIELD, APP_PORTAL2 as u64, &mut b);
            p::bin(DL_REQ_FILE_NAME_FIELD, b"SAVE/123/x.sav", &mut b);
            b
        };
        let msg = frame(
            EMSG_UFS_GET_SINGLE_FILE_INFO,
            &[(HDR_JOBID_SOURCE_FIELD, 9002)],
            &body,
        );
        let action = observe_up(EMSG_UFS_GET_SINGLE_FILE_INFO, &msg, &mut state)
            .unwrap()
            .expect("5230 must be answered");
        match action {
            UpAction::Respond(f) => {
                assert_eq!(p::id(&f).unwrap(), EMSG_UFS_GET_SINGLE_FILE_INFO_RESPONSE);
                assert_eq!(
                    reply_eresult_of(&f),
                    ERESULT_BUSY as u64,
                    "pre-enumerate 5230 must answer Busy, never FileNotFound"
                );
            }
            other => panic!("pre-enumerate 5230 must Respond(Busy 5231), got {other:?}"),
        }
    }
}

#[cfg(test)]
mod step3_tests {

    use super::*;

    fn temp_ledger(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("p2-step3-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn armed_policy() -> CloudSyncPolicy {
        CloudSyncPolicy {
            armed: true,
            synthesize_on_silence: true,

            wake_push: true,
            ..CloudSyncPolicy::default()
        }
    }

    #[test]
    fn change_numbers_ascending_within_and_across_sessions() {
        let _g = super::super::sync_stamp_ledger::STAMP_LEDGER_TEST_LOCK.lock().unwrap();
        let dir = temp_ledger("cn-asc");

        unsafe { std::env::set_var("P2_SYNC_STAMP_LEDGER", &dir) };
        let steamid = 0x0110_0001_ABCD_0001u64;
        let mut s1 = CloudSyncState::new(armed_policy());
        s1.hdr_steamid = Some(steamid);
        s1.manifest_delivered_at = Some(Instant::now() - WAKE_PUSH_DELAY);
        check_wake(&mut s1);
        s1.manifest_delivered_at = Some(Instant::now() - WAKE_PUSH_SECOND_DELAY);
        check_wake(&mut s1);
        let cn1 = s1.change_number_current.unwrap();

        let mut s2 = CloudSyncState::new(armed_policy());
        s2.hdr_steamid = Some(steamid);
        s2.manifest_delivered_at = Some(Instant::now() - WAKE_PUSH_DELAY);
        check_wake(&mut s2);
        let cn2 = s2.change_number_current.unwrap();
        assert!(cn2 > cn1, "cross-session change_number must ascend: {cn2} vs {cn1}");

        assert!(super::super::sync_stamp_ledger::load_change_number(steamid).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn authored_file_serves_console_declared_ts_not_valve_replay_ts() {
        let _g = super::super::sync_stamp_ledger::STAMP_LEDGER_TEST_LOCK.lock().unwrap();
        let dir = temp_ledger("ts-authored");

        unsafe { std::env::set_var("P2_SYNC_STAMP_LEDGER", &dir) };
        let steamid = 0x0110_0001_ABCD_0002u64;

        let era = "SAVE/123/testfile.sav";
        let masked = build_masked_filename(steamid, era);
        let console_ts = 1_700_000_000u64;

        super::super::sync_stamp_ledger::store_upload_ts(steamid, &masked, console_ts);

        let mut state = CloudSyncState::new(armed_policy());
        state.hdr_steamid = Some(steamid);
        state.enumerate_completed_ok = true;

        let replay_ts = console_ts + 7_200;
        state.valve_files = vec![CloudFile {
            name: masked.clone(),
            size: 16,
            sha: None,
            time_stamp: replay_ts,
            explicit_delete: false,
            url: Some("https://cdn.steamusercontent.com/x".into()),

            platforms: PLATFORM_WINDOWS,
        }];

        let body = {
            let mut b = Vec::new();
            p::vi(DL_REQ_APP_ID_FIELD, APP_PORTAL2 as u64, &mut b);
            p::bin(DL_REQ_FILE_NAME_FIELD, era.as_bytes(), &mut b);
            b
        };
        let hf = [(HDR_STEAMID_FIELD, steamid)];
        let mut h = Vec::new();
        for (n, v) in hf {
            p::fixed64(n, v, &mut h);
        }
        let msg = p::message(EMSG_UFS_GET_SINGLE_FILE_INFO, &h, &body);
        let action = observe_up(EMSG_UFS_GET_SINGLE_FILE_INFO, &msg, &mut state)
            .unwrap()
            .expect("5230 must be answered");
        let UpAction::Respond(frame) = action else {
            panic!("5230 must Respond, got {action:?}")
        };
        let (_, _, resp_body) = p::proto(&frame).unwrap();
        let bf = p::fields(&resp_body).unwrap();
        let served_ts = p::uint(&bf, SF_RESP_TIME_STAMP_FIELD).unwrap().unwrap();
        assert_eq!(
            served_ts, console_ts,
            "5231 for a bridge-authored file must serve the console's 5202 declaration"
        );
        assert_ne!(served_ts, replay_ts);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn authored_ts_clamped_to_bridge_now() {
        let _g = super::super::sync_stamp_ledger::STAMP_LEDGER_TEST_LOCK.lock().unwrap();
        let dir = temp_ledger("ts-clamp");

        unsafe { std::env::set_var("P2_SYNC_STAMP_LEDGER", &dir) };
        let steamid = 0x0110_0001_ABCD_0003u64;
        let masked = "%GameInstall%portal2/SAVE/123/future.ps3sav";

        let future_ts = state_future_now_plus_year();
        super::super::sync_stamp_ledger::store_upload_ts(steamid, masked, future_ts);
        let mut state = CloudSyncState::new(armed_policy());
        state.hdr_steamid = Some(steamid);
        let served = state.authored_upload_ts(masked).expect("ledgered entry must resolve");
        assert!(
            served <= state.bridge_now_secs(),
            "served ts must never be newer than bridge-now (got {served})"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn state_future_now_plus_year() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() + 31_557_600)
            .unwrap_or(u64::MAX / 2)
    }

    #[test]
    fn non_authored_file_keeps_valve_stamp() {
        let _g = super::super::sync_stamp_ledger::STAMP_LEDGER_TEST_LOCK.lock().unwrap();
        let dir = temp_ledger("ts-foreign");

        unsafe { std::env::set_var("P2_SYNC_STAMP_LEDGER", &dir) };
        let steamid = 0x0110_0001_ABCD_0004u64;
        let masked = "%GameInstall%portal2/SAVE/999/foreign.ps3sav";
        let mut state = CloudSyncState::new(armed_policy());
        state.hdr_steamid = Some(steamid);
        assert_eq!(state.authored_upload_ts(masked), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod step4_platforms_tests {

    use super::*;

    fn armed_policy(ok_empty: bool) -> CloudSyncPolicy {
        CloudSyncPolicy {
            armed: true,
            empty_manifest_guard: true,
            synthesize_on_silence: true,
            ok_empty_manifest: ok_empty,
            ..CloudSyncPolicy::default()
        }
    }

    fn frame(id: u32, header_fields: &[(u32, u64)], body: &[u8]) -> Vec<u8> {
        let mut h = Vec::new();
        for (n, v) in header_fields {
            if *n == HDR_STEAMID_FIELD {
                p::fixed64(*n, *v, &mut h);
            } else {
                p::vi(*n, *v, &mut h);
            }
        }
        p::message(id, &h, body)
    }

    fn enumerate_body(filename: &str, platforms: &[&str]) -> Vec<u8> {
        let mut uf: Vec<u8> = Vec::new();
        p::vi(CLOUD_USERFILE_APPID_FIELD, APP_PORTAL2 as u64, &mut uf);
        put_string_field(&mut uf, CLOUD_USERFILE_FILENAME_FIELD, filename);
        p::vi(CLOUD_USERFILE_TIMESTAMP_FIELD, 1_700_000_000, &mut uf);
        p::vi(CLOUD_USERFILE_FILE_SIZE_FIELD, 16, &mut uf);
        for s in platforms {
            put_string_field(&mut uf, CLOUD_USERFILE_PLATFORMS_FIELD, s);
        }
        let mut body: Vec<u8> = Vec::new();
        put_bytes_field(&mut body, CLOUD_RESP_FILES_FIELD, &uf);
        body
    }

    fn run_manifest_roundtrip(platforms: &[&str]) -> Vec<u8> {
        let mut state = CloudSyncState::new(armed_policy(false));
        let req = frame(
            EMSG_UFS_GET_FILE_LIST_FOR_APP,
            &[
                (HDR_STEAMID_FIELD, 0x0110_0001_BEAF_0001),
                (HDR_SESSION_FIELD, 77),
                (HDR_JOBID_SOURCE_FIELD, 42_000),
            ],
            &[],
        );
        let action = observe_up(EMSG_UFS_GET_FILE_LIST_FOR_APP, &req, &mut state)
            .unwrap()
            .expect("5206 must produce an action");
        assert!(matches!(action, UpAction::Inject(_)));
        let job = state.pending_cm_jobid.expect("enumerate must be in flight");
        let reply = frame(
            EMSG_SERVICE_METHOD_RESPONSE,
            &[
                (HDR_JOBID_TARGET_FIELD, job),
                (HDR_ERESULT_FIELD, ERESULT_OK as u64),
            ],
            &enumerate_body("000000006b102a77.sav", platforms),
        );
        match observe_down(EMSG_SERVICE_METHOD_RESPONSE, &reply, &mut state).unwrap() {
            DownAction::Respond(f) => {
                assert_eq!(p::id(&f).unwrap(), EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE);
                f
            }
            other => panic!("OK enumerate must Respond a 5207, got {other:?}"),
        }
    }

    fn served_platforms_of(reply_5207: &[u8]) -> u64 {
        let (_, _, body) = p::proto(reply_5207).unwrap();
        let bf = p::fields(&body).unwrap();
        let files: Vec<_> =
            bf.iter().filter(|f| f.number == UFS_FILES_FIELD && f.wire == 2).collect();
        assert_eq!(files.len(), 1, "exactly one delivered entry expected");
        let uf = p::fields(files[0].value).unwrap();
        p::uint(&uf, UFS_FILE_PLATFORMS_TO_SYNC_FIELD).ok().flatten()
            .expect("5207 entry must carry the platform mask")
    }

    #[test]
    fn windows_tagged_entry_is_widened_with_ps3() {

        let f = run_manifest_roundtrip(&["Windows"]);
        assert_eq!(
            served_platforms_of(&f),
            (PLATFORM_WINDOWS | PLATFORM_PS3) as u64,
            "Windows-tagged entry must serve Windows|PS3"
        );
    }

    #[test]
    fn recognized_multi_platform_entry_serves_union_with_ps3() {
        let f = run_manifest_roundtrip(&["Windows", "MacOS", "Linux"]);
        assert_eq!(
            served_platforms_of(&f),
            (PLATFORM_WINDOWS | PLATFORM_OSX | PLATFORM_LINUX | PLATFORM_PS3) as u64
        );
    }

    #[test]
    fn no_platforms_list_serves_all() {

        let f = run_manifest_roundtrip(&[]);
        assert_eq!(served_platforms_of(&f), PLATFORMS_ALL as u64);
    }

    #[test]
    fn unrecognized_platform_string_falls_back_to_all() {

        let f = run_manifest_roundtrip(&["Windows", "Nintendo64"]);
        assert_eq!(served_platforms_of(&f), PLATFORMS_ALL as u64);
    }
}
