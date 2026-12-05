// sync_core.rs — sync engine startup and coordination.
//
// Owns the questions "when does the sync engine boot, and who drives it":
//   * boots the console-facing UFS listener (the era 27056 leg),
//   * runs the periodic wake/silence scheduler for each live session,
//   * exposes the one-stop entry point main.rs calls at session start,
//   * re-exports the engine's public surface (the former cloud_sync facade)
//     so gateway/main reference ONE module: sync_core.
//
// The per-message observers live in sync_state (observe_up / observe_down);
// the transport machines in sync_upload / sync_download; this module is the
// coordinator — it holds no protocol knowledge itself.

// ---- public surface (former cloud_sync facade, retired 2026-12-01) --------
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
pub use super::sync_tap::cs_event_pub;
pub use super::sync_wire::{
    EMSG_CLIENT_APP_INFO_REQUEST, EMSG_CLIENT_APP_INFO_RESPONSE, EMSG_CLIENT_APP_INFO_UPDATE,
    EMSG_UFS_TRANSFER_HEARTBEAT, HDR_STEAMID_FIELD, UFS_RELAY_PORT, UFS_MESSAGES,
};

use super::sync_helpers::cs_event;
use serde_json::json;
use std::time::Duration;

/// Boot the console-leg UFS listener for this serve() lifetime. Idempotent:
/// calling twice for one session is harmless (gateway spawns once).
pub fn boot(ttl: Duration) {
    crate::gateway::spawn_ufs_listener(UFS_RELAY_PORT, ttl);
    cs_event(
        "cloud_sync_engine_booted",
        json!({
            "ufs_port": UFS_RELAY_PORT,
            "ttl_secs": ttl.as_secs(),
            "modules": "wire|helpers|tap|upload|download|state|core",
        }),
    );
}

/// Periodic scheduler tick for one live session: wake pushes and
/// Busy-on-silence armor. Returns any frames queued by the tick
/// (wake/appinfo pushes destined console-ward).
pub fn tick(state: &mut super::sync_state::CloudSyncState) -> Vec<Vec<u8>> {
    check_silence(state);
    check_wake(state);
    drain_pending_console_frames(state)
}

/// Frames queued upstream by a tick (kept symmetric for future legs).
pub fn tick_upstream(state: &mut super::sync_state::CloudSyncState) -> Vec<Vec<u8>> {
    drain_pending_upstream_frames(state)
}

/// Stop hook — symmetric with boot(); the listener dies with its TTL, so
/// this only emits the coordinated shutdown event.
pub fn shutdown() {
    cs_event("cloud_sync_engine_stopped", json!({}));
}
