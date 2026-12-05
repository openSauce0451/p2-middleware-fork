// sync_download.rs — the download direction: console 5210/5230 requests are
// gated by provenance (ONLY console-authored entries are ever served), then
// answered either with a redirect to Valve's signed CDN URL (HTTP leg the
// era client handles natively) or a FileNotFound refusal. Local saves can
// never be wiped by cloud data — the gates are fail-closed.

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

// -- sync direction gate (rev B): upload-only while the PS3 half is empty ----

pub(crate) const PS3_HALF_EXTENSIONS: [&str; 2] = [".ps3sav", ".ps3cfg"];

pub(crate) fn name_is_ps3_half(name: &str) -> bool {
    PS3_HALF_EXTENSIONS.iter().any(|ext| name.ends_with(ext))
}

pub(crate) fn visible_ps3_half_count(state: &CloudSyncState) -> usize {
    state.last_manifest.iter().filter(|f| name_is_ps3_half(&f.name)).count()
}

pub fn ps3_half_populated(state: &CloudSyncState) -> bool {
    // STATELESS (2026-12-02): the PS3 half is populated when our own
    // canonical masked names exist in Valve's enumerate — the cloud is the
    // only memory. No store, no session-local copy.
    let Some(steamid) = state.hdr_steamid else { return false };
    state
    .valve_files
    .iter()
    .any(|f| masked_filename_is_canonical(&f.name, steamid))
}

/// Look up a manifest entry by app+name from the last delivered manifest.
pub(crate) fn manifest_entry<'a>(state: &'a CloudSyncState, app: u32, name: &str) -> Option<&'a CloudFile> {
    state.last_manifest.iter().find(|f| f.name == name && app == APP_PORTAL2)
}

/// Request fields common to 5210/5230 console transfer requests.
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
// console_authored_entry RETIRED (2026-12-02 stateless refactor): downloads
// are provenance-gated via the canonical masked name in valve_files (below);
// 5231 single-file-info now serves the same enumerate-derived truth.

// -- frame builders -----------------------------------------------------------

fn strip_scheme(url: &str) -> &str {
    url.split_once("://").map(|(_, rest)| rest).unwrap_or(url)
}

/// Split a full URL into (host, schemeless path) for the era host/url pair.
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
    // The redirect fields — the entire point of this broker.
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

/// OK 5231 — gives Auto-Cloud the digest/size/timestamp it needs to compare
/// the cloud copy against the local file (download-if-cloud-newer,
/// upload-if-local-newer).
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

/// Unsolicited era-valid 5211 push (post-harvest notification).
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

// -- the gated request handlers (called from sync_state::observe_up) ----------

pub(crate) fn handle_download_request(
    state: &mut CloudSyncState,
    message: &[u8],
) -> std::io::Result<Option<Vec<u8>>> {
    let req = parse_transfer_request(message);
    // Provenance (stateless rev 3, 2026-12-02): a back-translated cloud
    // copy — a canonical <our-steamid> masked name in valve_files with a
    // real URL. Console-authored by construction: no foreign file can
    // occupy our steamid-scoped save path in the canonical masked form.
    let is_own_ps3_half_name = |state: &CloudSyncState, name: &str| -> bool {
        let Some(steamid) = state.hdr_steamid else { return false };
        name.starts_with("%GameInstall%portal2/")
            && masked_filename_is_canonical(name, steamid)
            && (name.ends_with(".ps3sav") || name.ends_with(".ps3cfg"))
            && state.valve_files.iter().any(|vf| vf.name == name && vf.url.is_some())
    };
    let served = {
        // Translate the era name the console asked for into the masked
        // cloud name and serve the Valve URL. Trust: the name is canonical
        // for OUR steamid and present in the Valve enumerate. Unknown
        // steamid => None => refusal path (never silence).
        let masked = state
        .hdr_steamid
        .map(|steamid| build_masked_filename(steamid, &req.name));
        match masked {
            Some(masked) => state
            .valve_files
            .iter()
            .find(|vf| vf.name == masked && is_own_ps3_half_name(state, &vf.name))
            .cloned(),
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
    match manifest_entry(state, req.app, &req.name) {
        Some(_fentry) => {
            let frame = build_download_redirect(state, req.req_jobid, &served.unwrap());
            cs_event(
                "cloud_sync_download_redirect",
                json!({
                    "app": req.app, "name": req.name,
                    "http": true, "bytes": frame.len(),
                }),
            );
            Ok(Some(frame))
        }
        None => {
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
    // STATELESS (2026-12-02): the 5231 serves the same enumerate-derived
    // truth the 5207 carried — masked name in valve_files (with our
    // steamid's canonical form), digest/size/timestamp from Valve.
    let served = {
        let masked = state
        .hdr_steamid
        .map(|steamid| build_masked_filename(steamid, &req.name));
        match masked {
            Some(masked) => state
            .valve_files
            .iter()
            .find(|vf| vf.name == masked && vf.url.is_some())
            .map(|vf| CloudFile {
                name: req.name.clone(),
                size: vf.size,
                sha: vf.sha.clone(),
                time_stamp: vf.time_stamp,
                explicit_delete: false,
                url: vf.url.clone(),
            }),
            None => None,
        }
    };
    match served {
        Some(fentry) => {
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

// -- CDN access legs (moved verbatim; tokenless public CDN bytes only) --------

#[cfg(feature = "web-auth")]
pub fn fetch_sha1(url: &str, expected_size: u32) -> Option<Vec<u8>> {
    // A forged manifest entry must not turn the middleware into an SSRF probe.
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
            return None; // larger than declared — wrong file
        }
        Some(super::sync_helpers::sha1_bytes(&buf))
}

#[cfg(not(feature = "web-auth"))]
pub fn fetch_sha1(_url: &str, _expected_size: u32) -> Option<Vec<u8>> {
    None // minimal build: manifest is delivered sha-less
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
    // Provider-shape rule, never provider-pin: Valve's balancer spans AWS S3,
    // GCS, AND Azure Blob (capture 2026-12-02 23:15: Begin eresult 1 with
    // host steamcloudfrankfurt.blob.core.windows.net, SharedKey auth via
    // x-ms-* headers — refused by the two-shape gate and the upload failed
    // at cdn_put). Signing differences ride the returned request_headers.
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

// unused-marker (session_varint/to_hex retained for audit call sites)
#[allow(dead_code)]
fn _keep() {
    let _ = (session_varint as fn(u32) -> u64, to_hex as fn(&[u8]) -> String, Instant::now());
}
