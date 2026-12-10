pub const EMSG_SERVICE_METHOD: u32 = 146;
pub const EMSG_SERVICE_METHOD_CALL_FROM_CLIENT: u32 = 151;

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

pub const DEL_REQ_APP_ID_FIELD: u32 = 1;
pub const DEL_REQ_FILE_NAME_FIELD: u32 = 2;

pub const DEL_REQ_IS_EXPLICIT_DELETE_FIELD: u32 = 3;
pub const DEL_RESP_ERESULT_FIELD: u32 = 1;
pub const DEL_RESP_APP_ID_FIELD: u32 = 2;
pub const DEL_RESP_FILE_NAME_FIELD: u32 = 3;
pub const FINISH_RESP_ERESULT_FIELD: u32 = 1;
pub const FINISH_RESP_SHA_FILE_FIELD: u32 = 2;

pub const UFS_MESSAGES: [u32; 25] = [
    5202, 5203, 5204, 5205, 5206, 5207, 5210, 5211, 5212, 5213, 5214, 5216,
    5217, 5218, 5219, 5220, 5242, 5243, 5244, 5245, 5246, 5247, 5248, 5249,
    5251,
];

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

pub const SF_RESP_APP_ID_FIELD: u32 = 2;
pub const SF_RESP_FILE_NAME_FIELD: u32 = 3;
pub const SF_RESP_SHA_FILE_FIELD: u32 = 4;
pub const SF_RESP_TIME_STAMP_FIELD: u32 = 5;
pub const SF_RESP_RAW_FILE_SIZE_FIELD: u32 = 6;

pub const UFS_LOGIN_PROTOCOL_VERSION_FIELD: u32 = 1;
pub const UFS_LOGIN_AM_SESSION_TOKEN_FIELD: u32 = 2;
pub const UFS_LOGIN_APPS_FIELD: u32 = 3;
pub const UFS_LOGIN_RESP_ERESULT_FIELD: u32 = 1;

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

pub const HDR_STEAMID_FIELD: u32 = 1;
pub const HDR_SESSION_FIELD: u32 = 2;
pub const HDR_JOBID_SOURCE_FIELD: u32 = 10;
pub const HDR_JOBID_TARGET_FIELD: u32 = 11;
pub const HDR_TARGET_JOB_NAME_FIELD: u32 = 12;
pub const HDR_ERESULT_FIELD: u32 = 13;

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

pub const CLOUD_USERFILE_SHA_FIELD: u32 = 10;

pub const CLOUD_USERFILE_PLATFORMS_FIELD: u32 = 9;

pub const CLOUD_BEGIN_UPLOAD_METHOD_NAME: &str = "Cloud.BeginHTTPUpload#1";

pub const CLOUD_DELETE_METHOD_NAME: &str = "Cloud.Delete#1";

pub const CLOUD_APP_LAUNCH_INTENT_METHOD_NAME: &str = "Cloud.SignalAppLaunchIntent#1";

pub const CD_REQ_FILENAME_FIELD: u32 = 1;
pub const CD_REQ_APPID_FIELD: u32 = 2;
pub const CD_REQ_UPLOAD_BATCH_ID_FIELD: u32 = 3;
pub const CLOUD_COMMIT_UPLOAD_METHOD_NAME: &str = "Cloud.CommitHTTPUpload#1";
pub const CU_REQ_APPID_FIELD: u32 = 1;
pub const CU_REQ_FILE_SIZE_FIELD: u32 = 2;
pub const CU_REQ_FILENAME_FIELD: u32 = 3;
pub const CU_REQ_FILE_SHA_FIELD: u32 = 4;
pub const CU_REQ_PLATFORMS_FIELD: u32 = 6;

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

pub(crate) const APPI_APPS_FIELD: u32 = 1;
pub(crate) const APPI_APP_ID_FIELD: u32 = 1;
pub(crate) const APPI_CHANGE_NUMBER_FIELD: u32 = 2;
pub(crate) const APPI_APP_SECTIONS_FIELD: u32 = 3;
pub(crate) const APPI_SECTION_ID_FIELD: u32 = 1;
pub(crate) const APPI_SECTION_KV_FIELD: u32 = 2;

pub(crate) const APPI_FORCE_FULL_UPDATE_FIELD: u32 = 2;
pub(crate) const APPI_APP_IDS_FIELD: u32 = 3;
pub(crate) const APPINFO_SECTION_UFS: u32 = 10;

pub const EMSG_CLIENT_APP_INFO_REQUEST: u32 = 840;
pub const EMSG_CLIENT_APP_INFO_RESPONSE: u32 = 841;
pub const EMSG_CLIENT_APP_INFO_UPDATE: u32 = 866;
pub const EMSG_CLIENT_APP_INFO_CHANGES: u32 = 867;
pub const APPINFO_TAP_HEAD_BYTES: usize = 4096;

pub const EMSG_CLIENT_SERVER_LIST: u32 = 880;
pub const EMSG_CLIENT_SERVERS_AVAILABLE: u32 = 5501;

pub const SERVER_TYPE_UFS: u32 = 21;
pub const SERVER_TYPE_CM: u32 = 7;

pub const ERA_CM_PORT: u16 = 27017;
pub const SVR_SERVERS_FIELD: u32 = 1;
pub const SVR_SERVER_TYPE_FIELD: u32 = 1;
pub const SVR_SERVER_IP_FIELD: u32 = 2;
pub const SVR_SERVER_PORT_FIELD: u32 = 3;
pub const SAV_SERVER_TYPES_FIELD: u32 = 1;
pub const SAV_ENTRY_SERVER_FIELD: u32 = 1;
pub const SAV_ENTRY_CHANGED_FIELD: u32 = 2;
pub const UFS_RELAY_PORT: u16 = 27056;

pub fn ufs_relay_port() -> u16 {
    std::env::var("P2_UFS_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(UFS_RELAY_PORT)
}

pub const EMSG_CLIENT_CM_LIST: u32 = 783;
pub const CML_CM_SERVERS_FIELD: u32 = 1;
pub const CML_IPADDR_V4_FIELD: u32 = 1;

pub const EMSG_CLIENT_SESSION_TOKEN: u32 = 850;
pub const ERESULT_OK: u32 = 1;
pub const ERESULT_FILE_NOT_FOUND: u32 = 9;

pub const ERESULT_FAIL: u32 = 2;

pub const ERESULT_BUSY: u32 = 10;

pub const ERESULT_NOMATCH: u32 = 29;

pub const ERESULT_ACCESS_DENIED: u32 = 15;
pub const PLATFORM_PS3: u32 = 1 << 2;

pub const PLATFORM_WINDOWS: u32 = 1 << 0;
pub const PLATFORM_OSX: u32 = 1 << 1;
pub const PLATFORM_LINUX: u32 = 1 << 3;
pub const PLATFORMS_ALL: u32 = 0xFFFF_FFFF;
pub const APP_PORTAL2: u32 = 620;
pub const CURRENTLY_SUPPRESSED: [u32; 2] = [5463, 783];

pub(crate) const SHA_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const SHA_FETCH_SLACK: usize = 64;
pub(crate) const CDN_PUT_TIMEOUT: Duration = Duration::from_secs(10);
pub const UFS_REPLY_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const BACKOFF_AFTER_FAILURE: Duration = Duration::from_secs(60);
pub const CLOUD_ENUMERATE_COUNT: u32 = 500;

pub(crate) const WAKE_PUSH_DELAY: Duration = Duration::from_secs(180);
pub(crate) const WAKE_PUSH_SECOND_DELAY: Duration = Duration::from_secs(420);

pub(crate) const HARVEST_MAX_BYTES: usize = 8 * 1024 * 1024;

pub(crate) const GLOBALID_EPOCH_2005: u64 = 1_104_537_600;
pub(crate) const SELF_JOBID_BASE: u64 = 0x0000_0000_0000_0000;

use std::time::Duration;
