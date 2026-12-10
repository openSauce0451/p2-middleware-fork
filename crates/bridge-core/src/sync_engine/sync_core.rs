pub use super::sync_state::{
    appinfo_kv_blob_for_app, appinfo_probe_frame, build_enumerate_request, check_silence,
    check_wake, cm_list_frame, disabled_busy_reply, drain_pending_console_frames,
    drain_pending_upstream_frames, minted_am_session_token, observe_down, observe_up,
    server_list_frame, session_token_frame, summary, ufs_availability_push_frame, CloudFile,
    CloudSyncPolicy, CloudSyncState, DownAction, UpAction, UploadJob, UploadPhase,
};
pub use super::sync_upload::{
    bump_replay_session_generation, pump_delete_timeout, pump_upload_heartbeats,
    try_finish_console_uploads, ufs_relay_dispatch, AdmittedUpload, RelayInterceptResult,
    UploadBrokerState, UploadHandshake, UploadTicket, DeleteInFlight,
};
pub use super::sync_http_broker::{
    dispatch_5202_http_handoff, http_intake_tick, set_http_broker_handle, spawn_http_intake_listener,
    UFS_HTTP_PORT,
};
pub use super::sync_tap::cs_event_pub;
pub use super::sync_tap::{is_ufs_family, tap_payload, tap_raw};
pub use super::sync_wire::{
    EMSG_CLIENT_APP_INFO_REQUEST, EMSG_CLIENT_APP_INFO_RESPONSE, EMSG_CLIENT_APP_INFO_UPDATE,
    EMSG_CLIENT_APP_INFO_CHANGES,
    EMSG_UFS_TRANSFER_HEARTBEAT, HDR_STEAMID_FIELD, UFS_RELAY_PORT, UFS_MESSAGES,
};

use super::sync_helpers::cs_event;
use serde_json::json;
use std::time::Duration;

pub fn boot(ttl: Duration) {

    crate::gateway::spawn_ufs_listener(super::sync_wire::ufs_relay_port(), ttl);

    crate::sync_engine::sync_http_broker::spawn_http_intake_listener(
        crate::sync_engine::sync_http_broker::ufs_http_port(),
        ttl,
    );
    cs_event(
        "cloud_sync_engine_booted",
        json!({
            "ufs_port": super::sync_wire::ufs_relay_port(),
            "http_intake_port": crate::sync_engine::sync_http_broker::ufs_http_port(),
            "ttl_secs": ttl.as_secs(),
            "modules": "wire|helpers|tap|upload|download|state|core|http_broker",
        }),
    );
}

pub fn tick(state: &mut super::sync_state::CloudSyncState) -> Vec<Vec<u8>> {
    check_silence(state);
    check_wake(state);
    drain_pending_console_frames(state)
}

pub fn tick_upstream(state: &mut super::sync_state::CloudSyncState) -> Vec<Vec<u8>> {
    drain_pending_upstream_frames(state)
}

pub fn shutdown() {
    cs_event("cloud_sync_engine_stopped", json!({}));
}
