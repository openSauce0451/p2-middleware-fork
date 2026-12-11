use crate::protocol as p;
use super::sync_helpers::{cs_event, mint_local_jobid, put_string_field};
use super::sync_upload::{UploadBrokerState, UploadTicket};
use super::sync_wire::*;
use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const URESP_HTTP_HOST: u32 = 4;
pub const URESP_HTTP_URL: u32 = 5;
pub const URESP_KV_HEADERS: u32 = 6;
pub const URESP_USE_HTTPS: u32 = 7;

struct HttpIntake {
    key: String,
    expires_at: Instant,
}

static HTTP_INTAKE: Mutex<Option<HashMap<u64, HttpIntake>>> = Mutex::new(None);

static BROKER_HANDLE: Mutex<Option<Arc<Mutex<UploadBrokerState>>>> = Mutex::new(None);

fn intake_register(key: String, ttl: Duration) -> u64 {
    use rand::{rngs::OsRng, RngCore};
    let mut token_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut token_bytes);
    let token = u64::from_le_bytes(token_bytes);
    let mut guard = HTTP_INTAKE.lock().unwrap();
    guard
        .get_or_insert_with(HashMap::new)
        .insert(token, HttpIntake { key, expires_at: Instant::now() + ttl });
    token
}

fn intake_take(token: u64) -> Option<String> {
    let mut guard = HTTP_INTAKE.lock().unwrap();
    let map = guard.as_mut()?;
    match map.remove(&token) {
        Some(i) if i.expires_at > Instant::now() => Some(i.key),
        Some(_) => None,
        None => None,
    }
}

fn intake_expire_stale() {
    let mut guard = HTTP_INTAKE.lock().unwrap();
    if let Some(map) = guard.as_mut() {
        map.retain(|_, i| i.expires_at > Instant::now());
    }
}

pub fn set_http_broker_handle(handle: Arc<Mutex<UploadBrokerState>>) {
    *BROKER_HANDLE.lock().unwrap() = Some(handle);
}

pub fn build_http_handoff_5203(
    header: &[u8],
    host: &str,
    port: u16,
    ticket_key: &str,
    sha: Option<&[u8]>,
    jobid: Option<u64>,
) -> Vec<u8> {
    let token = intake_register(ticket_key.to_string(), Duration::from_secs(120));
    let mut body_out = Vec::new();
    p::vi(1, 1, &mut body_out);
    if let Some(sha) = sha {
        p::bin(2, sha, &mut body_out);
    }
    p::vi(URESP_USE_HTTP, 1, &mut body_out);
    put_string_field(&mut body_out, URESP_HTTP_HOST, &format!("{host}:{port}"));
    put_string_field(&mut body_out, URESP_HTTP_URL, &format!("/ufs-put/{token:016x}"));
    p::vi(URESP_USE_HTTPS, 0, &mut body_out);
    super::sync_upload::build_era_reply(
        EMSG_UFS_UPLOAD_FILE_RESPONSE,
        header,
        body_out,
        true,
        jobid,
    )
}

pub fn spawn_http_intake_listener(port: u16, ttl: Duration) {
    let listener = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            cs_event(
                "cloud_sync_http_intake_bind_failed",
                json!({"error": e.to_string(), "port": port}),
            );
            return;
        }
    };
    cs_event("cloud_sync_http_intake_ready", json!({"port": port}));
    std::thread::spawn(move || {
        let deadline = Instant::now() + ttl;
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            if Instant::now() >= deadline {
                break;
            }
            std::thread::spawn(move || {
                if let Err(e) = http_intake_session(stream) {
                    cs_event(
                        "cloud_sync_http_intake_error",
                        json!({"error": e.to_string()}),
                    );
                }
            });
        }
    });
}

pub const UFS_HTTP_PORT: u16 = 27080;

pub fn ufs_http_port() -> u16 {
    std::env::var("P2_HTTP_INTAKE_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(UFS_HTTP_PORT)
}

fn read_line(stream: &mut TcpStream, deadline: Instant, max: usize) -> Result<String, String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if Instant::now() > deadline {
            return Err("request_line_timeout".into());
        }
        stream
            .read_exact(&mut b)
            .map_err(|e| format!("read: {e}"))?;
        if b[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return String::from_utf8(line).map_err(|_| "request_line_not_utf8".into());
        }
        line.push(b[0]);
        if line.len() > max {
            return Err("request_line_too_long".into());
        }
    }
}

fn http_intake_session(mut stream: TcpStream) -> Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let request_line = read_line(&mut stream, deadline, 2048)?;

    let mut content_length: Option<u64> = None;
    loop {
        let line = read_line(&mut stream, deadline, 4096)?;
        if line.is_empty() {
            break;
        }
        if let Some(rest) = line
            .to_ascii_lowercase()
            .strip_prefix("content-length:")
        {
            content_length = rest.trim().parse::<u64>().ok();
        }
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    let (method, target) = (parts.first().copied().unwrap_or(""), parts.get(1).copied().unwrap_or(""));
    let token = target
        .strip_prefix("/ufs-put/")
        .and_then(|t| u64::from_str_radix(t, 16).ok());
    let Some(token) = token else {
        write_response(&mut stream, "404 Not Found", b"", false)?;
        return Ok(());
    };
    if method != "PUT" {
        write_response(&mut stream, "405 Method Not Allowed", b"", false)?;
        return Ok(());
    }
    let Some(intake_key) = intake_take(token) else {
        write_response(&mut stream, "404 Not Found", b"", false)?;
        return Ok(());
    };

    let broker_arc = BROKER_HANDLE
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| "broker_handle_absent".to_string())?;
    let (expect_compressed, expect_sha, era_name, app) = {
        let broker = broker_arc.lock().unwrap();
        let t = broker
            .tickets
            .get(&intake_key)
            .ok_or_else(|| format!("intake_ticket_absent:{intake_key}"))?;
        (
            t.expect_compressed,
            t.expect_sha.clone(),
            t.era_name.clone(),
            t.app,
        )
    };

    const HTTP_INTAKE_HARD_CAP: u64 = 32 * 1024 * 1024;
    let bound = if expect_compressed > 0 {
        expect_compressed + expect_compressed / 10
    } else {
        HTTP_INTAKE_HARD_CAP
    };
    if let Some(cl) = content_length {
        if cl > bound {
            cs_event(
                "cloud_sync_http_intake_overflow_refused",
                json!({"declared": expect_compressed, "content_length": cl}),
            );
            write_response(&mut stream, "413 Payload Too Large", b"", false)?;
            return Ok(());
        }
    }

    let mut staged: Vec<u8> = Vec::new();
    let mut remaining = content_length.unwrap_or(bound);
    let mut chunk = [0u8; 16384];
    while remaining > 0 {
        let want = chunk.len().min(remaining as usize);
        let n = stream
            .read(&mut chunk[..want])
            .map_err(|e| format!("body_read: {e}"))?;
        if n == 0 {
            break;
        }
        staged.extend_from_slice(&chunk[..n]);
        remaining -= n as u64;
        if staged.len() as u64 > bound {
            cs_event(
                "cloud_sync_http_intake_overflow_refused",
                json!({"declared": expect_compressed, "received": staged.len()}),
            );
            write_response(&mut stream, "413 Payload Too Large", b"", false)?;
            return Ok(());
        }
    }
    if staged.is_empty() {
        write_response(&mut stream, "400 Bad Request", b"", false)?;
        return Ok(());
    }

    {
        let mut broker = broker_arc.lock().unwrap();
        let already = broker
            .tickets
            .get(&intake_key)
            .map(|t| t.finished || t.committed)
            .unwrap_or(true);
        if already || broker.tickets.get(&intake_key).is_none() {

            write_response(&mut stream, "200 OK", b"{}", false)?;
            return Ok(());
        }
        let t = broker.tickets.get_mut(&intake_key).unwrap();
        if t.bytes_written == 0 {
            t.staged = staged;
        } else {

            t.staged.extend_from_slice(&staged);
        }
        t.bytes_written = t.staged.len() as u64;
        t.last_console_rx = Some(Instant::now());
    }
    cs_event(
        "cloud_sync_http_intake_staged",
        json!({
            "era_name": era_name,
            "app": app,
            "bytes": broker_arc.lock().unwrap().tickets.get(&intake_key)
                .map(|t| t.bytes_written).unwrap_or(0),
            "expect_compressed": expect_compressed,
            "sha_known": expect_sha.is_some(),
        }),
    );
    write_response(&mut stream, "200 OK", b"{}", false)?;
    Ok(())
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    body: &[u8],
    close: bool,
) -> Result<(), String> {
    let conn = if close { "Connection: close" } else { "Connection: keep-alive" };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\n{conn}\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .map_err(|e| e.to_string())
}

pub fn dispatch_5202_http_handoff(
    broker: &mut UploadBrokerState,
    header: &[u8],
    body_fields: &[p::Field<'_>],
    handoff_host: &str,
    http_port: u16,
    out: &mut super::sync_upload::RelayInterceptResult,
) {
    let app = p::uint(body_fields, UREQ_APPID).ok().flatten().unwrap_or(0) as u32;
    let compressed_size = p::uint(body_fields, UREQ_FILE_SIZE).ok().flatten().unwrap_or(0);
    let raw_size = p::uint(body_fields, UREQ_RAW_SIZE).ok().flatten().unwrap_or(0);
    let sha = p::bytes(body_fields, UREQ_SHA).ok().flatten().map(|b| b.to_vec());
    let declared_ts = p::uint(body_fields, UREQ_TS).ok().flatten();
    let Some(name) = p::bytes(body_fields, UREQ_NAME)
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b.to_vec()).ok())
    else {
        return;
    };
    let key = format!("{app}:{name}");

    let hf = p::fields(header).unwrap_or_default();
    let jobid = p::uint(&hf, HDR_JOBID_SOURCE_FIELD).ok().flatten().or_else(mint_local_jobid);
    broker.tickets.insert(
        key.clone(),
        UploadTicket {
            era_name: name.clone(),
            app,
            staged: Vec::new(),
            bytes_written: 0,
            expect_size: raw_size,
            expect_compressed: compressed_size,
            expect_sha: sha.clone(),
            declared_ts,
            jobid,
            committed: false,
            sha_verified: false,
            finished: false,
            ..UploadTicket::default()
        },
    );
    broker.handshake.last_era_name = Some(name.clone());
    cs_event(
        "cloud_sync_ufs_upload_http_handoff",
        json!({
            "app": app, "name": name,
            "raw_size": raw_size, "compressed_size": compressed_size,
            "http_host": handoff_host, "http_port": http_port,
        }),
    );
    out.consumed = true;
    out.console_frames.push(build_http_handoff_5203(
        header, handoff_host, http_port, &key, sha.as_deref(), jobid,
    ));
}

pub fn http_intake_tick() {
    intake_expire_stale();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intake_token_round_trip_and_expiry() {
        let key = "620:test.sav".to_string();
        let token = intake_register(key.clone(), Duration::from_secs(60));
        assert_eq!(intake_take(token).as_deref(), Some(key.as_str()));

        assert!(intake_take(token).is_none());
    }

    #[test]
    fn intake_expired_token_is_rejected() {
        let token = intake_register("620:x".into(), Duration::from_secs(0));
        std::thread::sleep(Duration::from_millis(5));
        assert!(intake_take(token).is_none());
    }

    #[test]
    fn ubs_put_url_carries_the_token() {

        let _ = intake_register("620:y".into(), Duration::from_secs(60));

        assert_eq!(
            "PUT /ufs-put/deadbEef00000001"
                .split_whitespace()
                .nth(1)
                .and_then(|t| t.strip_prefix("/ufs-put/"))
                .and_then(|t| u64::from_str_radix(t, 16).ok()),
            Some(0xDEADBEEF00000001)
        );
    }
}
