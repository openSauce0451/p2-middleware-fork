use crate::protocol as p;
use super::sync_helpers::{cs_event, put_string_field, put_bytes_field, session_varint, to_hex,
    build_masked_filename, masked_filename_is_canonical};
use super::sync_state::{
    CloudSyncState, CloudFile, push_ereply_header, push_identity_header,
};
use super::sync_wire::*;
use serde_json::json;
use std::io::Read;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(crate) const PS3_HALF_EXTENSIONS: [&str; 2] = [".ps3sav", ".ps3cfg"];

pub(crate) fn name_is_ps3_half(name: &str) -> bool {
    PS3_HALF_EXTENSIONS.iter().any(|ext| name.ends_with(ext))
}

pub(crate) fn visible_ps3_half_count(state: &CloudSyncState) -> usize {
    state.last_manifest.iter().filter(|f| name_is_ps3_half(&f.name)).count()
}

pub fn ps3_half_populated(state: &CloudSyncState) -> bool {

    let Some(steamid) = state.hdr_steamid else { return false };
    state
    .valve_files
    .iter()
    .any(|f| masked_filename_is_canonical(&f.name, steamid))
}

pub(crate) fn manifest_entry<'a>(state: &'a CloudSyncState, app: u32, name: &str) -> Option<&'a CloudFile> {
    state.last_manifest.iter().find(|f| f.name == name && app == APP_PORTAL2)
}

pub(crate) struct TransferRequest {
    pub app: u32,
    pub name: String,
    pub req_jobid: Option<u64>,
}

pub(crate) fn parse_transfer_request(message: &[u8]) -> TransferRequest {
    let mut out = TransferRequest { app: APP_PORTAL2, name: String::new(), req_jobid: None };
    if let Ok((_, header, body)) = p::proto(message) {
        let hf = p::fields(&header).ok();
        let bf = p::fields(&body).ok();
        out.app = bf
        .as_ref()
        .and_then(|f| p::uint(f, DL_REQ_APP_ID_FIELD).ok().flatten())
        .unwrap_or(APP_PORTAL2 as u64) as u32;
        out.name = bf
        .as_ref()
        .and_then(|f| p::bytes(f, DL_REQ_FILE_NAME_FIELD).ok().flatten())
        .and_then(|b| String::from_utf8(b.to_vec()).ok())
        .unwrap_or_default();
        out.req_jobid = hf
        .as_ref()
        .and_then(|f| p::uint(f, HDR_JOBID_SOURCE_FIELD).ok().flatten());
    }
    out
}

fn strip_scheme(url: &str) -> &str {
    url.split_once("://").map(|(_, rest)| rest).unwrap_or(url)
}

fn split_host_path(url: &str) -> (Option<String>, String) {
    let stripped = strip_scheme(url);
    match stripped.split_once('/') {
        Some((host, path)) => (Some(host.to_string()), format!("/{path}")),
        None => (Some(stripped.to_string()), "/".to_string()),
    }
}

fn build_download_redirect(
    state: &CloudSyncState,
    req_jobid: Option<u64>,
    f: &CloudFile,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(DL_RESP_ERESULT_FIELD, ERESULT_OK as u64, &mut body);
    p::vi(DL_RESP_APP_ID_FIELD, APP_PORTAL2 as u64, &mut body);
    p::vi(DL_RESP_FILE_SIZE_FIELD, f.size as u64, &mut body);
    p::vi(DL_RESP_RAW_FILE_SIZE_FIELD, f.size as u64, &mut body);
    if let Some(sha) = &f.sha {
        put_bytes_field(&mut body, DL_RESP_SHA_FILE_FIELD, sha);
    }
    p::vi(DL_RESP_TIME_STAMP_FIELD, f.time_stamp, &mut body);

    p::vi(DL_RESP_USE_HTTP_FIELD, 1, &mut body);
    if let Some(url) = &f.url {
        let (host, path) = split_host_path(url);
        if let Some(host) = host {
            put_string_field(&mut body, DL_RESP_HTTP_HOST_FIELD, &host);
        }
        put_string_field(&mut body, DL_RESP_HTTP_URL_FIELD, &path);
    }
    p::vi(DL_RESP_USE_HTTPS_FIELD, 1, &mut body);

    let mut header = Vec::new();
    push_ereply_header(state, req_jobid, ERESULT_OK, &mut header);
    p::message(EMSG_UFS_DOWNLOAD_RESPONSE, &header, &body)
}

fn build_download_refusal(
    state: &CloudSyncState,
    req_jobid: Option<u64>,
    app: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(DL_RESP_ERESULT_FIELD, ERESULT_FILE_NOT_FOUND as u64, &mut body);
    p::vi(DL_RESP_APP_ID_FIELD, app as u64, &mut body);
    let mut header = Vec::new();
    push_ereply_header(state, req_jobid, ERESULT_FILE_NOT_FOUND, &mut header);
    p::message(EMSG_UFS_DOWNLOAD_RESPONSE, &header, &body)
}

fn build_download_busy(
    state: &CloudSyncState,
    req_jobid: Option<u64>,
    app: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(DL_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
    p::vi(DL_RESP_APP_ID_FIELD, app as u64, &mut body);
    let mut header = Vec::new();
    push_ereply_header(state, req_jobid, ERESULT_BUSY, &mut header);
    p::message(EMSG_UFS_DOWNLOAD_RESPONSE, &header, &body)
}

fn build_single_file_info_busy(
    state: &CloudSyncState,
    req_jobid: Option<u64>,
    app: u32,
    name: &str,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(DL_RESP_ERESULT_FIELD, ERESULT_BUSY as u64, &mut body);
    p::vi(SF_RESP_APP_ID_FIELD, app as u64, &mut body);
    if !name.is_empty() {
        put_string_field(&mut body, SF_RESP_FILE_NAME_FIELD, name);
    }
    let mut header = Vec::new();
    push_ereply_header(state, req_jobid, ERESULT_BUSY, &mut header);
    p::message(EMSG_UFS_GET_SINGLE_FILE_INFO_RESPONSE, &header, &body)
}

fn build_download_refusal_5231(
    state: &CloudSyncState,
    req_jobid: Option<u64>,
    app: u32,
    name: &str,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(DL_RESP_ERESULT_FIELD, ERESULT_FILE_NOT_FOUND as u64, &mut body);
    p::vi(SF_RESP_APP_ID_FIELD, app as u64, &mut body);
    if !name.is_empty() {
        put_string_field(&mut body, SF_RESP_FILE_NAME_FIELD, name);
    }
    let mut header = Vec::new();
    push_ereply_header(state, req_jobid, ERESULT_FILE_NOT_FOUND, &mut header);
    p::message(EMSG_UFS_GET_SINGLE_FILE_INFO_RESPONSE, &header, &body)
}

fn build_single_file_info_response(
    state: &CloudSyncState,
    req_jobid: Option<u64>,
    app: u32,
    name: &str,
    fentry: &CloudFile,
) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(DL_RESP_ERESULT_FIELD, ERESULT_OK as u64, &mut body);
    p::vi(SF_RESP_APP_ID_FIELD, app as u64, &mut body);
    put_string_field(&mut body, SF_RESP_FILE_NAME_FIELD, name);
    if let Some(sha) = &fentry.sha {
        put_bytes_field(&mut body, SF_RESP_SHA_FILE_FIELD, sha);
    }
    p::vi(SF_RESP_TIME_STAMP_FIELD, fentry.time_stamp, &mut body);
    p::vi(SF_RESP_RAW_FILE_SIZE_FIELD, fentry.size as u64, &mut body);
    let mut header = Vec::new();
    push_ereply_header(state, req_jobid, ERESULT_OK, &mut header);
    p::message(EMSG_UFS_GET_SINGLE_FILE_INFO_RESPONSE, &header, &body)
}

pub fn build_frame_5211(state: &CloudSyncState, f: &CloudFile, sha: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    p::vi(DL_RESP_ERESULT_FIELD, ERESULT_OK as u64, &mut body);
    p::vi(DL_RESP_APP_ID_FIELD, APP_PORTAL2 as u64, &mut body);
    p::vi(DL_RESP_FILE_SIZE_FIELD, f.size as u64, &mut body);
    p::vi(DL_RESP_RAW_FILE_SIZE_FIELD, f.size as u64, &mut body);
    put_bytes_field(&mut body, DL_RESP_SHA_FILE_FIELD, sha);
    p::vi(DL_RESP_TIME_STAMP_FIELD, f.time_stamp, &mut body);
    p::vi(DL_RESP_USE_HTTP_FIELD, 1, &mut body);
    if let Some(url) = &f.url {
        let (host, path) = split_host_path(url);
        if let Some(host) = host {
            put_string_field(&mut body, DL_RESP_HTTP_HOST_FIELD, &host);
        }
        put_string_field(&mut body, DL_RESP_HTTP_URL_FIELD, &path);
    }
    p::vi(DL_RESP_USE_HTTPS_FIELD, 1, &mut body);
    let mut header = Vec::new();
    push_identity_header(state, &mut header);
    p::message(EMSG_UFS_DOWNLOAD_RESPONSE, &header, &body)
}

#[cfg(test)]
type ShaResolverFn = Box<dyn Fn(&str, u32) -> Option<Vec<u8>> + Send>;

#[cfg(test)]
static TEST_SHA_RESOLVER: std::sync::Mutex<Option<ShaResolverFn>> = std::sync::Mutex::new(None);

#[cfg(test)]
pub(crate) fn set_test_sha_resolver(f: impl Fn(&str, u32) -> Option<Vec<u8>> + Send + 'static) {
    *TEST_SHA_RESOLVER.lock().unwrap() = Some(Box::new(f));
}

#[cfg(test)]
pub(crate) fn clear_test_sha_resolver() {
    *TEST_SHA_RESOLVER.lock().unwrap() = None;
}

#[cfg(test)]
fn sha_resolver_available() -> bool {
    TEST_SHA_RESOLVER.lock().unwrap().is_some()
}

#[cfg(not(test))]
#[allow(dead_code)]
fn sha_resolver_available() -> bool {
    true
}

fn serving_sha_for(state: &mut CloudSyncState, vf: &CloudFile) -> Option<Vec<u8>> {

    if let Some(sha) = &vf.sha {
        return Some(sha.clone());
    }

    if let Some(sha) = state.sha_cache.get(&vf.name) {
        return Some(sha.clone());
    }
    if !sha_resolver_available() || vf.url.is_none() {
        return None;
    }

    #[cfg(test)]
    {
        let sha = TEST_SHA_RESOLVER
        .lock()
        .unwrap()
        .as_ref()?
        (vf.url.as_deref().unwrap_or(""), vf.size);
        if let Some(sha) = sha.filter(|s| s.len() == 20) {
            state
            .sha_cache
            .entry(vf.name.clone())
            .or_insert_with(|| sha.clone());
            return Some(sha);
        }
        None
    }
    #[cfg(not(test))]
    {
        let sha = fetch_sha1(vf.url.as_deref()?, vf.size);
        if let Some(sha) = sha.filter(|s| s.len() == 20) {
            state
            .sha_cache
            .entry(vf.name.clone())
            .or_insert_with(|| sha.clone());
            cs_event(
                "cloud_sync_sha_filled_on_demand",
                json!({"name": vf.name}),
            );
            return Some(sha);
        }
        None
    }
}

pub(crate) fn handle_download_request(
    state: &mut CloudSyncState,
    message: &[u8],
) -> std::io::Result<Option<Vec<u8>>> {
    let req = parse_transfer_request(message);

    if !state.enumerate_completed_ok {
        let frame = build_download_busy(state, req.req_jobid, req.app);
        cs_event(
            "cloud_sync_download_pre_enumerate_busy",
            json!({
                "app": req.app, "name": req.name,
                "eresult": ERESULT_BUSY,
                "note": "no same-session enumerate ground truth yet",
            }),
        );
        return Ok(Some(frame));
    }

    let is_own_ps3_half_name = |state: &CloudSyncState, name: &str| -> bool {
        let Some(steamid) = state.hdr_steamid else { return false };
        name.starts_with("%GameInstall%portal2/")
            && masked_filename_is_canonical(name, steamid)
            && (name.ends_with(".ps3sav") || name.ends_with(".ps3cfg"))
            && state.valve_files.iter().any(|vf| vf.name == name && vf.url.is_some())
    };
    let served = {

        let masked = state
        .hdr_steamid
        .map(|steamid| build_masked_filename(steamid, &req.name));
        match masked {
            Some(masked) => state
            .valve_files
            .iter()
            .find(|vf| vf.name == masked && is_own_ps3_half_name(state, &vf.name))

            .map(|vf| {
                let mut entry = vf.clone();
                entry.time_stamp = state
                .authored_upload_ts(&vf.name)
                .unwrap_or(vf.time_stamp);
                entry
            }),
            None => None,
        }
    };
    let refused_reason = if served.is_none() {
        Some("no_console_provenance_entry")
    } else {
        None
    };
    if let Some(reason) = refused_reason {
        let frame = build_download_refusal(state, req.req_jobid, req.app);
        cs_event(
            "cloud_sync_download_blocked",
            json!({
                "app": req.app, "name": req.name, "reason": reason,
                "ps3_half_files": visible_ps3_half_count(state),
                "eresult": ERESULT_FILE_NOT_FOUND,
                "note": "upload-only mode active; local saves protected",
            }),
        );
        return Ok(Some(frame));
    }

    if manifest_entry(state, req.app, &req.name).is_some() {
        {

            let mut vf = served.unwrap();
            let resolved_sha = serving_sha_for(state, &vf);
            if vf.sha.is_none() && resolved_sha.is_some() {
                vf.sha = resolved_sha;
            }
            #[cfg(feature = "web-auth")]
            if vf.sha.is_none() && vf.url.is_some() && sha_resolver_available() {
                let frame = build_download_busy(state, req.req_jobid, req.app);
                cs_event(
                    "cloud_sync_download_sha_busy",
                    json!({
                        "app": req.app, "name": req.name,
                        "eresult": ERESULT_BUSY,
                        "note": "digest unknown (cache miss + fetch fail)",
                    }),
                );
                return Ok(Some(frame));
            }
            let frame = build_download_redirect(state, req.req_jobid, &vf);
            cs_event(
                "cloud_sync_download_redirect",
                json!({
                    "app": req.app, "name": req.name,
                    "http": true, "bytes": frame.len(),
                }),
            );
            Ok(Some(frame))
        }
    } else {
        {
            if req.name.contains("ps3cloud_probe") {
                cs_event("cloud_sync_probe_download_blocked", json!({"name": req.name}));
            }
            let frame = build_download_refusal(state, req.req_jobid, req.app);
            cs_event(
                "cloud_sync_download_refused",
                json!({"app": req.app, "name": req.name, "eresult": ERESULT_FILE_NOT_FOUND}),
            );
            Ok(Some(frame))
        }
    }
}

pub(crate) fn handle_single_file_info(
    state: &mut CloudSyncState,
    message: &[u8],
) -> std::io::Result<Option<Vec<u8>>> {
    let req = parse_transfer_request(message);

    if !state.enumerate_completed_ok {
        let frame = build_single_file_info_busy(state, req.req_jobid, req.app, &req.name);
        cs_event(
            "cloud_sync_single_file_info_pre_enumerate_busy",
            json!({
                "app": req.app, "name": req.name,
                "eresult": ERESULT_BUSY,
            }),
        );
        return Ok(Some(frame));
    }

    let served = {
        let masked = state
        .hdr_steamid
        .map(|steamid| build_masked_filename(steamid, &req.name));
        match masked {
            Some(masked) => state
            .valve_files
            .iter()
            .find(|vf| vf.name == masked && vf.url.is_some())
            .map(|vf| {

                let mut entry = CloudFile {
                    name: req.name.clone(),
                    size: vf.size,
                    sha: vf.sha.clone(),
                    time_stamp: vf.time_stamp,
                    explicit_delete: false,
                    url: vf.url.clone(),
                    platforms: vf.platforms,
                };
                entry.time_stamp = state
                .authored_upload_ts(&vf.name)
                .unwrap_or(vf.time_stamp);
                entry
            }),
            None => None,
        }
    };
    match served {
        Some(mut fentry) => {

            let masked_lookup = state
            .hdr_steamid
            .map(|steamid| build_masked_filename(steamid, &req.name));
            if fentry.sha.is_none() {
                if let Some(masked) = &masked_lookup {

                    let probe = state
                    .valve_files
                    .iter()
                    .find(|vf| vf.name == *masked && vf.url.is_some())
                    .map(|vf| vf.clone());
                    if let Some(vf_owned) = probe {
                        let resolved = serving_sha_for(state, &vf_owned);
                        if resolved.is_some() {
                            fentry.sha = resolved;
                        }
                    }
                }
            }
            #[cfg(feature = "web-auth")]
            if fentry.sha.is_none() && fentry.url.is_some() && sha_resolver_available() {
                let frame = build_single_file_info_busy(state, req.req_jobid, req.app, &req.name);
                cs_event(
                    "cloud_sync_single_file_info_sha_busy",
                    json!({
                        "app": req.app, "name": req.name,
                        "eresult": ERESULT_BUSY,
                        "note": "digest unknown (cache miss + fetch fail)",
                    }),
                );
                return Ok(Some(frame));
            }
            let frame =
            build_single_file_info_response(state, req.req_jobid, req.app, &req.name, &fentry);
            cs_event(
                "cloud_sync_single_file_info_served",
                json!({
                    "app": req.app, "name": req.name,
                    "size": fentry.size, "time_stamp": fentry.time_stamp,
                    "bytes": frame.len(),
                }),
            );
            Ok(Some(frame))
        }
        None => {
            let reason = if !ps3_half_populated(state) {
                "empty_ps3_half"
            } else if !name_is_ps3_half(&req.name) {
                "not_ps3_half"
            } else {
                "no_entry_or_sha_unknown"
            };
            let frame = build_download_refusal_5231(state, req.req_jobid, req.app, &req.name);
            cs_event(
                "cloud_sync_single_file_info_refused",
                json!({"app": req.app, "name": req.name, "reason": reason}),
            );
            Ok(Some(frame))
        }
    }
}

#[cfg(feature = "web-auth")]
pub fn fetch_sha1(url: &str, expected_size: u32) -> Option<Vec<u8>> {

    let parsed = reqwest::Url::parse(url).ok()?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("cdn.steamusercontent.com")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        {
            return None;
        }
        let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(SHA_FETCH_TIMEOUT)
        .user_agent("Portal2LocalGateway/0.1")
        .build()
        .ok()?;
        let response = client.get(parsed).send().ok()?;
        if !response.status().is_success() {
            return None;
        }
        let limit = expected_size as usize + SHA_FETCH_SLACK;
        let mut buf = Zeroizing::new(Vec::new());
        let mut taken = response.take((limit + 1) as u64);
        taken.read_to_end(&mut buf).ok()?;
        drop(taken);
        if buf.len() > limit {
            return None;
        }
        Some(super::sync_helpers::sha1_bytes(&buf))
}

#[cfg(not(feature = "web-auth"))]
pub fn fetch_sha1(_url: &str, _expected_size: u32) -> Option<Vec<u8>> {
    None
}

#[cfg(feature = "web-auth")]
pub fn fetch_cdn_file(url: &str, expected_size: u32) -> Option<Vec<u8>> {
    let parsed = reqwest::Url::parse(url).ok()?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("cdn.steamusercontent.com")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        {
            return None;
        }
        if expected_size as usize > HARVEST_MAX_BYTES {
            return None;
        }
        let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .user_agent("Portal2LocalGateway/0.1")
        .build()
        .ok()?;
        let response = client.get(parsed).send().ok()?;
        if !response.status().is_success() {
            return None;
        }
        let mut buf: Vec<u8> = Vec::new();
        let mut taken = response.take((HARVEST_MAX_BYTES as u64) + 1);
        taken.read_to_end(&mut buf).ok()?;
        drop(taken);
        if buf.len() > HARVEST_MAX_BYTES {
            return None;
        }
        if (buf.len() as i64 - expected_size as i64).abs() > 4096 {
            return None;
        }
        Some(buf)
}

#[cfg(not(feature = "web-auth"))]
pub fn fetch_cdn_file(_url: &str, _expected_size: u32) -> Option<Vec<u8>> {
    None
}

#[cfg(feature = "web-auth")]
pub fn probe_cdn_put(
    host: &str,
    path: &str,
    headers: &[(String, String)],
    bytes: &[u8],
) -> Option<u16> {

    let host_shape_ok = host.starts_with("steamcloud")
    && (host.ends_with(".amazonaws.com")
    || host.ends_with(".storage.googleapis.com")
    || host.ends_with(".blob.core.windows.net"));
    let host_legacy_ok = ["steamusercontent.com", "steamcontent.com", "steampowered.com"]
    .iter()
    .any(|s| host == *s || host.ends_with(&format!(".{s}")));
    if !(host_shape_ok || host_legacy_ok) {
        cs_event(
            "cloud_sync_probe_host_refused",
            json!({"host": host, "note": "outside evidenced storage host classes"}),
        );
        return Some(0);
    }
    let url = format!("https://{host}{path}");
    let client = reqwest::blocking::Client::builder()
    .https_only(true)
    .redirect(reqwest::redirect::Policy::none())
    .no_proxy()
    .timeout(CDN_PUT_TIMEOUT)
    .user_agent("Portal2LocalGateway/0.1")
    .build()
    .ok()?;
    let mut req = client.put(&url).body(bytes.to_vec());
    for (n, v) in headers {
        req = req.header(n, v);
    }
    let response = req.send().ok()?;
    Some(response.status().as_u16())
}

#[cfg(not(feature = "web-auth"))]
pub fn probe_cdn_put(
    _host: &str,
    _path: &str,
    _headers: &[(String, String)],
    _bytes: &[u8],
) -> Option<u16> {
    None
}

#[allow(dead_code)]
fn _keep() {
    let _ = (session_varint as fn(u32) -> u64, to_hex as fn(&[u8]) -> String, Instant::now());
}

#[cfg(test)]
mod step4_tests {

    use super::*;
    use crate::protocol as p;
    use super::super::sync_state::{
        CloudSyncPolicy, CloudSyncState, CloudFile, observe_up, UpAction,
    };
    use super::super::sync_helpers::build_masked_filename;

    static SH4_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn armed_policy() -> CloudSyncPolicy {
        CloudSyncPolicy {
            armed: true,
            synthesize_on_silence: true,
            ..CloudSyncPolicy::default()
        }
    }

    const STEAMID: u64 = 0x0110_0001_0004_0001u64;

    fn sha_less_entry(era: &str) -> (String, CloudFile) {
        let masked = build_masked_filename(STEAMID, era);
        let vf = CloudFile {
            name: masked.clone(),
            size: 16,
            sha: None,
            time_stamp: 1_700_000_000,
            explicit_delete: false,
            url: Some("https://cdn.steamusercontent.com/x".into()),

            platforms: PLATFORM_WINDOWS,
        };
        (masked, vf)
    }

    fn state_with(era: &str) -> (CloudSyncState, String) {
        let (masked, vf) = sha_less_entry(era);
        let mut state = CloudSyncState::new(armed_policy());
        state.hdr_steamid = Some(STEAMID);
        state.enumerate_completed_ok = true;
        state.valve_files = vec![vf];
        state.last_manifest = vec![CloudFile {
            name: era.to_string(),
            size: 16,
            sha: None,
            time_stamp: 1_700_000_000,
            explicit_delete: false,
            url: Some("https://cdn.steamusercontent.com/x".into()),
            platforms: PLATFORM_WINDOWS,
        }];
        (state, masked)
    }

    fn request_body(era: &str) -> Vec<u8> {
        let mut b = Vec::new();
        p::vi(DL_REQ_APP_ID_FIELD, APP_PORTAL2 as u64, &mut b);
        p::bin(DL_REQ_FILE_NAME_FIELD, era.as_bytes(), &mut b);
        b
    }

    fn run_5210(state: &mut CloudSyncState, era: &str) -> UpAction {
        let mut h = Vec::new();
        p::fixed64(HDR_STEAMID_FIELD, STEAMID, &mut h);
        let msg = p::message(EMSG_UFS_DOWNLOAD_REQUEST, &h, &request_body(era));
        observe_up(EMSG_UFS_DOWNLOAD_REQUEST, &msg, state)
            .unwrap()
            .expect("5210 must be answered")
    }

    macro_rules! sh4_guard {
        () => {
            let _g = SH4_LOCK.lock().unwrap();
            let _gl = super::super::sync_stamp_ledger::STAMP_LEDGER_TEST_LOCK.lock().unwrap();
        };
    }

    #[test]
    fn download_sha_less_with_url_serves_resolved_sha_and_caches_it() {
        sh4_guard!();
        let era = "SAVE/123/sha_a.sav";
        let (mut state, _masked) = state_with(era);

        let marker: [u8; 20] = [0xAB; 20];
        let resolver = move |_url: &str, _size: u32| Some(marker.to_vec());
        set_test_sha_resolver(resolver);
        let mut h = Vec::new();
        p::fixed64(HDR_STEAMID_FIELD, STEAMID, &mut h);
        let msg = p::message(
            EMSG_UFS_DOWNLOAD_REQUEST,
            &h,
            &request_body(era),
        );
        let action = observe_up(EMSG_UFS_DOWNLOAD_REQUEST, &msg, &mut state)
            .unwrap()
            .expect("5210 must be answered");
        let UpAction::Respond(frame) = action else {
            panic!("5210 must Respond, got {action:?}")
        };
        let (_, _, resp_body) = p::proto(&frame).unwrap();
        let bf = p::fields(&resp_body).unwrap();
        let served_sha = p::bytes(&bf, DL_RESP_SHA_FILE_FIELD).ok().flatten();
        assert_eq!(
            served_sha.as_deref(),
            Some(&marker[..]),
            "5211 for a sha-less-with-URL entry must carry the resolved digest"
        );

        set_test_sha_resolver(|_u, _s| None);
        let msg2 = p::message(
            EMSG_UFS_DOWNLOAD_REQUEST,
            &h,
            &request_body(era),
        );
        let action2 = observe_up(EMSG_UFS_DOWNLOAD_REQUEST, &msg2, &mut state)
            .unwrap()
            .expect("5210 must be answered");
        let UpAction::Respond(frame2) = action2 else {
            panic!("second 5210 must Respond, got {action2:?}")
        };
        let (_, _, rb2) = p::proto(&frame2).unwrap();
        let bf2 = p::fields(&rb2).unwrap();
        assert_eq!(
            p::bytes(&bf2, DL_RESP_SHA_FILE_FIELD).ok().flatten().as_deref(),
            Some(&marker[..]),
            "the digest from the first answer must be served from cache on repeat"
        );
        clear_test_sha_resolver();
    }

    #[test]
    fn fetch_miss_with_resolver_answers_busy_never_filenotfound() {
        sh4_guard!();
        let era = "SAVE/123/sha_b.sav";
        let (mut state, _masked) = state_with(era);

        set_test_sha_resolver(|_u, _s| None);
        let mut h = Vec::new();
        p::fixed64(HDR_STEAMID_FIELD, STEAMID, &mut h);
        let msg = p::message(
            EMSG_UFS_DOWNLOAD_REQUEST,
            &h,
            &request_body(era),
        );
        let action = observe_up(EMSG_UFS_DOWNLOAD_REQUEST, &msg, &mut state)
            .unwrap()
            .expect("5210 must be answered");
        let UpAction::Respond(frame) = action else {
            panic!("5210 must Respond, got {action:?}")
        };
        let (_, hdr, _b) = p::proto(&frame).unwrap();
        let hf = p::fields(hdr).unwrap();
        assert_eq!(
            p::uint(&hf, HDR_ERESULT_FIELD).unwrap().unwrap(),
            ERESULT_BUSY as u64,
            "digest-unknown 5211 must answer Busy, never FileNotFound"
        );
        clear_test_sha_resolver();
    }

    #[test]
    fn single_file_info_sha_agrees_with_download_sha() {
        sh4_guard!();
        let era = "SAVE/123/sha_c.sav";
        let (mut state, _masked) = state_with(era);
        let marker: [u8; 20] = [0xCD; 20];
        set_test_sha_resolver(move |_u, _s| Some(marker.to_vec()));
        let mut h = Vec::new();
        p::fixed64(HDR_STEAMID_FIELD, STEAMID, &mut h);

        let msg = p::message(
            EMSG_UFS_GET_SINGLE_FILE_INFO,
            &h,
            &request_body(era),
        );
        let action = observe_up(EMSG_UFS_GET_SINGLE_FILE_INFO, &msg, &mut state)
            .unwrap()
            .expect("5230 must be answered");
        let UpAction::Respond(frame) = action else {
            panic!("5230 must Respond, got {action:?}")
        };
        let (_, _, rb) = p::proto(&frame).unwrap();
        let bf = p::fields(&rb).unwrap();
        assert_eq!(
            p::bytes(&bf, SF_RESP_SHA_FILE_FIELD).ok().flatten().as_deref(),
            Some(&marker[..]),
            "5231 must carry the resolved digest"
        );

        set_test_sha_resolver(|_u, _s| None);
        let msg2 = p::message(
            EMSG_UFS_DOWNLOAD_REQUEST,
            &h,
            &request_body(era),
        );
        let action2 = observe_up(EMSG_UFS_DOWNLOAD_REQUEST, &msg2, &mut state)
            .unwrap()
            .expect("5210 must be answered");
        let UpAction::Respond(frame2) = action2 else {
            panic!("5210 must Respond, got {action2:?}")
        };
        let (_, _, rb2) = p::proto(&frame2).unwrap();
        let bf2 = p::fields(&rb2).unwrap();
        assert_eq!(
            p::bytes(&bf2, DL_RESP_SHA_FILE_FIELD).ok().flatten().as_deref(),
            Some(&marker[..]),
            "5211 must serve the SAME digest the 5231 served (cache)"
        );
        clear_test_sha_resolver();
    }

    #[test]
    fn no_resolver_keeps_legacy_sha_less_serving() {

        sh4_guard!();
        let era = "SAVE/123/sha_d.sav";
        let (mut state, _masked) = state_with(era);
        let UpAction::Respond(frame) = run_5210(&mut state, era) else {
            panic!("5210 must Respond")
        };
        let (_, hdr, _b) = p::proto(&frame).unwrap();
        let hf = p::fields(hdr).unwrap();
        assert_eq!(
            p::uint(&hf, HDR_ERESULT_FIELD).unwrap().unwrap(),
            ERESULT_OK as u64,
            "no-resolver 5211 must stay the legacy sha-less OK redirect"
        );
        clear_test_sha_resolver();
    }
}
