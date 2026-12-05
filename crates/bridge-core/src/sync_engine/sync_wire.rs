// sync_wire.rs — every verified wire constant of the PS3⇄Steam Cloud bridge.
// Sources: SteamKit protos, era dump 4b99bb81, era_ufs_proto.txt, live
// captures. DO NOT change a number without a capture to justify it.

// -- EMsgs -------------------------------------------------------------------
pub const EMSG_SERVICE_METHOD: u32 = 146;
pub const EMSG_SERVICE_METHOD_CALL_FROM_CLIENT: u32 = 151;
/// Service-method RESPONSE is 147. (152 does not exist in this role.)
pub const EMSG_SERVICE_METHOD_RESPONSE: u32 = 147;

pub const EMSG_UFS_UPLOAD_FILE_REQUEST: u32 = 5202;
pub const EMSG_UFS_UPLOAD_FILE_RESPONSE: u32 = 5203;
pub const EMSG_UFS_UPLOAD_FILE_CHUNK: u32 = 5204;
pub const EMSG_UFS_UPLOAD_FILE_FINISHED: u32 = 5205;
pub const EMSG_UFS_GET_FILE_LIST_FOR_APP: u32 = 5206;
pub const EMSG_UFS_GET_FILE_LIST_FOR_APP_RESPONSE: u32 = 5207;
pub const EMSG_UFS_DOWNLOAD_REQUEST: u32 = 5210;
pub const EMSG_UFS_DOWNLOAD_RESPONSE: u32 = 5211;
pub const EMSG_UFS_DOWNLOAD_CHUNK: u32 = 5212;
pub const EMSG_UFS_LOGIN_REQUEST: u32 = 5213;
pub const EMSG_UFS_LOGIN_RESPONSE: u32 = 5214;
pub const EMSG_UFS_TRANSFER_HEARTBEAT: u32 = 5216;
pub const EMSG_UFS_DELETE_FILE_REQUEST: u32 = 5219;
pub const EMSG_UFS_DELETE_FILE_RESPONSE: u32 = 5220;
pub const EMSG_UFS_UPLOAD_COMMIT: u32 = 5251;
pub const EMSG_UFS_UPLOAD_COMMIT_RESPONSE: u32 = 5252;
pub const EMSG_UFS_GET_SINGLE_FILE_INFO: u32 = 5230;
pub const EMSG_UFS_GET_SINGLE_FILE_INFO_RESPONSE: u32 = 5231;

// -- Delete bodies (CMsgClientUFSDeleteFileRequest/Response, era proto) -------
pub const DEL_REQ_APP_ID_FIELD: u32 = 1;
pub const DEL_REQ_FILE_NAME_FIELD: u32 = 2;
pub const DEL_RESP_ERESULT_FIELD: u32 = 1;
pub const DEL_RESP_APP_ID_FIELD: u32 = 2;
pub const DEL_RESP_FILE_NAME_FIELD: u32 = 3;
pub const FINISH_RESP_ERESULT_FIELD: u32 = 1;   // 5205 { eresult=1, sha_file=2 }
pub const FINISH_RESP_SHA_FILE_FIELD: u32 = 2;

pub const UFS_MESSAGES: [u32; 15] = [
    5202, 5203, 5204, 5205, 5206, 5207, 5210, 5211, 5212, 5213, 5214, 5216,
5219, 5220, 5251,
];

// -- 5206/5207 bodies (steammessages_clientserver_ufs.proto) -----------------
pub const UFS_APPS_TO_QUERY_FIELD: u32 = 1;
pub const UFS_SEND_PATH_PREFIXES_FIELD: u32 = 2;
pub const UFS_FILES_FIELD: u32 = 1;
pub const UFS_PATH_PREFIXES_FIELD: u32 = 2;
pub const UFS_FILE_APP_ID_FIELD: u32 = 1;
pub const UFS_FILE_NAME_FIELD: u32 = 2;
pub const UFS_FILE_SHA_FIELD: u32 = 3;
pub const UFS_FILE_TIME_STAMP_FIELD: u32 = 4;
pub const UFS_FILE_RAW_FILE_SIZE_FIELD: u32 = 5;
pub const UFS_FILE_IS_EXPLICIT_DELETE_FIELD: u32 = 6;
pub const UFS_FILE_PLATFORMS_TO_SYNC_FIELD: u32 = 7;
pub const UFS_FILE_PATH_PREFIX_INDEX_FIELD: u32 = 8;

// -- Download-broker bodies (era proto 1029-1049, 1255-1268) -----------------
pub const DL_REQ_APP_ID_FIELD: u32 = 1;
pub const DL_REQ_FILE_NAME_FIELD: u32 = 2;
pub const DL_REQ_CAN_HANDLE_HTTP_FIELD: u32 = 3;
pub const DL_RESP_ERESULT_FIELD: u32 = 1;
pub const DL_RESP_APP_ID_FIELD: u32 = 2;
pub const DL_RESP_FILE_SIZE_FIELD: u32 = 3;
pub const DL_RESP_RAW_FILE_SIZE_FIELD: u32 = 4;
pub const DL_RESP_SHA_FILE_FIELD: u32 = 5;
pub const DL_RESP_TIME_STAMP_FIELD: u32 = 6;
pub const DL_RESP_USE_HTTP_FIELD: u32 = 8;
pub const DL_RESP_HTTP_HOST_FIELD: u32 = 9;
pub const DL_RESP_HTTP_URL_FIELD: u32 = 10;
pub const DL_RESP_USE_HTTPS_FIELD: u32 = 12;
// CMsgClientUFSGetSingleFileInfoResponse { eresult=1, app_id=2, file_name=3,
//   sha_file=4, time_stamp=5, raw_file_size=6, is_explicit_delete=7 }
pub const SF_RESP_APP_ID_FIELD: u32 = 2;
pub const SF_RESP_FILE_NAME_FIELD: u32 = 3;
pub const SF_RESP_SHA_FILE_FIELD: u32 = 4;
pub const SF_RESP_TIME_STAMP_FIELD: u32 = 5;
pub const SF_RESP_RAW_FILE_SIZE_FIELD: u32 = 6;

// -- CMsgClientUFSLoginRequest/Response (era proto 1051-1059) ----------------
pub const UFS_LOGIN_PROTOCOL_VERSION_FIELD: u32 = 1;
pub const UFS_LOGIN_AM_SESSION_TOKEN_FIELD: u32 = 2;
pub const UFS_LOGIN_APPS_FIELD: u32 = 3;
pub const UFS_LOGIN_RESP_ERESULT_FIELD: u32 = 1;

// -- 5202/5204/5251 upload bodies --------------------------------------------
// CMsgClientUFSUploadFileRequest { app_id=1, file_size=2, raw_file_size=3,
//   sha_file=4, time_stamp=5, file_name=6 }: file_size = COMPRESSED stream
// length (era SteamKit deflates before streaming); raw_file_size = raw;
// sha_file = SHA-1 of the RAW bytes; chunk file_start indexes the stream.
pub const UREQ_APPID: u32 = 1;
pub const UREQ_FILE_SIZE: u32 = 2;
pub const UREQ_RAW_SIZE: u32 = 3;
pub const UREQ_SHA: u32 = 4;
pub const UREQ_TS: u32 = 5;
pub const UREQ_NAME: u32 = 6;
pub const URESP_USE_HTTP: u32 = 3;
pub const CHUNK_SHA: u32 = 1;
pub const CHUNK_START: u32 = 2;
pub const CHUNK_DATA: u32 = 3;
pub const COMMIT_FILES: u32 = 1;
pub const COMMIT_F_ERESULT: u32 = 1;
pub const COMMIT_F_APP: u32 = 2;
pub const COMMIT_F_SHA: u32 = 3;
pub const COMMIT_F_CUB: u32 = 4;

// -- Proto header (steammessages_base.proto): steamid=1(fixed64),
//    client_sessionid=2, jobid_source=10, jobid_target=11,
//    target_job_name=12, eresult=13 -------------------------------------------
pub const HDR_STEAMID_FIELD: u32 = 1;
pub const HDR_SESSION_FIELD: u32 = 2;
pub const HDR_JOBID_SOURCE_FIELD: u32 = 10;
pub const HDR_JOBID_TARGET_FIELD: u32 = 11;
pub const HDR_TARGET_JOB_NAME_FIELD: u32 = 12;
pub const HDR_ERESULT_FIELD: u32 = 13;

// -- Cloud.EnumerateUserFiles (steammessages_cloud.steamworkssdk.proto) -----
pub const CLOUD_METHOD_NAME: &str = "Cloud.EnumerateUserFiles#1";
pub const CLOUD_REQ_APPID_FIELD: u32 = 1;
pub const CLOUD_REQ_EXTENDED_DETAILS_FIELD: u32 = 2;
pub const CLOUD_REQ_COUNT_FIELD: u32 = 3;
pub const CLOUD_RESP_FILES_FIELD: u32 = 1;
pub const CLOUD_RESP_TOTAL_FILES_FIELD: u32 = 2;
pub const CLOUD_USERFILE_APPID_FIELD: u32 = 1;
pub const CLOUD_USERFILE_FILENAME_FIELD: u32 = 3;
pub const CLOUD_USERFILE_TIMESTAMP_FIELD: u32 = 4;
pub const CLOUD_USERFILE_FILE_SIZE_FIELD: u32 = 5;
pub const CLOUD_USERFILE_URL_FIELD: u32 = 6;
/// CCloud_UserFile.file_sha — field 10, STRING (hex-encoded SHA-1 of the
/// file bytes, same convention as BeginHTTPUpload/CommitHTTPUpload file_sha).
/// This is Valve's OWN digest of the cloud copy — the authoritative truth
/// for manifest SHA crosschecks, superseding CDN-edge re-hashing when
/// present (SteamMsgCloud.cs, CCloud_UserFile).
pub const CLOUD_USERFILE_SHA_FIELD: u32 = 10;

// -- Cloud.BeginHTTPUpload / CommitHTTPUpload (steamclient.proto) ------------
pub const CLOUD_BEGIN_UPLOAD_METHOD_NAME: &str = "Cloud.BeginHTTPUpload#1";
/// Valve-side file deletion. CCloud_Delete_Request { filename=1 (string),
/// appid=2 (uint32), upload_batch_id=3 (uint64) } — per the SteamDatabase
/// steammessages_cloud.steamclient.proto that SteamKit generates from.
pub const CLOUD_DELETE_METHOD_NAME: &str = "Cloud.Delete#1";
// CCloud_Delete_Request { filename=1, appid=2, upload_batch_id=3 }.
pub const CD_REQ_FILENAME_FIELD: u32 = 1;
pub const CD_REQ_APPID_FIELD: u32 = 2;
pub const CD_REQ_UPLOAD_BATCH_ID_FIELD: u32 = 3;
pub const CLOUD_COMMIT_UPLOAD_METHOD_NAME: &str = "Cloud.CommitHTTPUpload#1";
pub const CU_REQ_APPID_FIELD: u32 = 1;
pub const CU_REQ_FILE_SIZE_FIELD: u32 = 2;
pub const CU_REQ_FILENAME_FIELD: u32 = 3;
pub const CU_REQ_FILE_SHA_FIELD: u32 = 4;
pub const CU_REQ_PLATFORMS_FIELD: u32 = 6;
// BeginResp: ugcid tolerated at 1 or 2 (observed both); host=3, path=4,
// use_https=5, request_headers=6 ({name=1,value=2}).
pub const CU_RESP_UGCID_FIELD: u32 = 1;
pub const CU_RESP_URL_HOST_FIELD: u32 = 3;
pub const CU_RESP_URL_PATH_FIELD: u32 = 4;
pub const CU_RESP_USE_HTTPS_FIELD: u32 = 5;
pub const CU_RESP_HEADERS_FIELD: u32 = 6;
pub const CU_HDR_NAME_FIELD: u32 = 1;
pub const CU_HDR_VALUE_FIELD: u32 = 2;
pub const CC_REQ_SUCCEEDED_FIELD: u32 = 1;
pub const CC_REQ_APPID_FIELD: u32 = 2;
pub const CC_REQ_FILE_SHA_FIELD: u32 = 3;
pub const CC_REQ_FILENAME_FIELD: u32 = 4;
pub const CC_RESP_COMMITTED_FIELD: u32 = 1;

// -- Appinfo (era proto, verified 4b99bb81) -----------------------------------
pub(crate) const APPI_APPS_FIELD: u32 = 1;
pub(crate) const APPI_APP_ID_FIELD: u32 = 1;
pub(crate) const APPI_CHANGE_NUMBER_FIELD: u32 = 2;
pub(crate) const APPI_APP_SECTIONS_FIELD: u32 = 3;
pub(crate) const APPI_SECTION_ID_FIELD: u32 = 1;
pub(crate) const APPI_SECTION_KV_FIELD: u32 = 2;
pub(crate) const APPINFO_SECTION_UFS: u32 = 10; // EAppInfoSection.UFS
pub const EMSG_CLIENT_APP_INFO_REQUEST: u32 = 840;
pub const EMSG_CLIENT_APP_INFO_RESPONSE: u32 = 841;
pub const EMSG_CLIENT_APP_INFO_UPDATE: u32 = 866;
pub const APPINFO_TAP_HEAD_BYTES: usize = 4096;

// -- Server-list / CM-list forges ---------------------------------------------
pub const EMSG_CLIENT_SERVER_LIST: u32 = 880;
pub const EMSG_CLIENT_SERVERS_AVAILABLE: u32 = 5501;
/// EServerType.UFS = 21 (NetHook2 steamtypes.h + SteamLanguage enums.steamd,
/// two independent sources). The old value 10 was EAppInfoSection.UFS — a
/// project-long bug: the console's GetServersOfType(UFS) matched nothing
/// and no UFS dial was ever possible.
pub const SERVER_TYPE_UFS: u32 = 21;
pub const SERVER_TYPE_CM: u32 = 7;
/// Era CM port — our relay alias listens there.
pub const ERA_CM_PORT: u16 = 27017;
pub const SVR_SERVERS_FIELD: u32 = 1;
pub const SVR_SERVER_TYPE_FIELD: u32 = 1;
pub const SVR_SERVER_IP_FIELD: u32 = 2;
pub const SVR_SERVER_PORT_FIELD: u32 = 3;
pub const SAV_SERVER_TYPES_FIELD: u32 = 1;
pub const SAV_ENTRY_SERVER_FIELD: u32 = 1;
pub const SAV_ENTRY_CHANGED_FIELD: u32 = 2;
pub const UFS_RELAY_PORT: u16 = 27056;
pub const EMSG_CLIENT_CM_LIST: u32 = 783;
pub const CML_CM_SERVERS_FIELD: u32 = 1;
pub const CML_IPADDR_V4_FIELD: u32 = 1;

// -- Misc ----------------------------------------------------------------------
pub const EMSG_CLIENT_SESSION_TOKEN: u32 = 850;
pub const ERESULT_OK: u32 = 1;
pub const ERESULT_FILE_NOT_FOUND: u32 = 9;
/// k_EResultFail = 2 (steamtypes.h).
pub const ERESULT_FAIL: u32 = 2;
/// k_EResultBusy = 10 (steamtypes.h / Open Steamworks EResult.h).
pub const ERESULT_BUSY: u32 = 10;
/// k_EResultNoMatch = 29 (steamtypes.h; observed live 2026-12-02: Begin
/// overwrite of an existing cloud file with a non-matching platform string,
/// and Cloud.Delete of an already-absent name).
pub const ERESULT_NOMATCH: u32 = 29;
pub const PLATFORM_PS3: u32 = 1 << 2;
pub const PLATFORMS_ALL: u32 = 0xFFFF_FFFF;
pub const APP_PORTAL2: u32 = 620;
pub const CURRENTLY_SUPPRESSED: [u32; 2] = [5463, 783];
// STORE_SUBDIR RETIRED (2026-12-02): the disk store is gone; the bridge is
// stateless (staging in RAM, Valve's cloud is the only memory).

// -- Timing / sizing budgets ----------------------------------------------------
pub(crate) const SHA_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const SHA_FETCH_SLACK: usize = 64;
pub(crate) const CDN_PUT_TIMEOUT: Duration = Duration::from_secs(10);
pub const UFS_REPLY_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const BACKOFF_AFTER_FAILURE: Duration = Duration::from_secs(60);
pub const CLOUD_ENUMERATE_COUNT: u32 = 500;
/// Wake push delays (notification-only 841 re-push at steady state).
pub(crate) const WAKE_PUSH_DELAY: Duration = Duration::from_secs(180);
pub(crate) const WAKE_PUSH_SECOND_DELAY: Duration = Duration::from_secs(420);
/// Harvest guard: never mirror one absurd payload to the CDN.
pub(crate) const HARVEST_MAX_BYTES: usize = 8 * 1024 * 1024;

// Strict-canonical client GlobalID jobids (SteamKit2 GetNextJobID/GlobalID.cs):
//   bits  0-19 SequentialCount, bits 20-49 StartTime (secs since 2005-01-01),
//   bits 50-53 ProcessID = 0, bits 54-63 BoxID = 0 (client convention).
pub(crate) const GLOBALID_EPOCH_2005: u64 = 1_104_537_600;
pub(crate) const SELF_JOBID_BASE: u64 = 0x0000_0000_0000_0000;

use std::time::Duration;
