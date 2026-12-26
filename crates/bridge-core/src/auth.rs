use crate::{
    bad,
    gateway::{event, Authorization},
    protocol as p,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::blocking::Client;
use serde_json::json;
use std::{
    io::{self, Read},
    net::SocketAddr,
    path::Path,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

fn http() -> io::Result<Client> {
    Client::builder()
    .https_only(true)
    .redirect(reqwest::redirect::Policy::none())
    .no_proxy()
    .timeout(Duration::from_secs(15))
    .user_agent("Portal2LocalGateway/0.1")
    .build()
    .map_err(|_| bad("https_client"))
}
fn bounded(
    mut response: reqwest::blocking::Response,
    limit: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if !response.status().is_success() {
        return Err(bad("steam_http_status"));
    }
    if let Some(result) = response.headers().get("x-eresult") {
        let result = result.to_str().map_err(|_| bad("auth_result_header"))?;
        if result != "1" {
            event(
                "auth_api_rejected",
                json!({"eresult":result.parse::<u32>().ok()}),
            );
            return Err(bad("auth_api_rejected"));
        }
    }
    let mut body = Zeroizing::new(Vec::new());
    (&mut response)
    .take((limit + 1) as u64)
    .read_to_end(&mut body)
    .map_err(|_| bad("http_body_read"))?;
    if body.len() > limit {
        return Err(bad("http_body_limit"));
    }
    Ok(body)
}

const SEEDED_CMS: &[&str] = &[
    "162.254.197.57:27017",
"162.254.197.38:27017",
"162.254.197.39:27017",
"162.254.197.54:27017",
"155.133.226.74:27017",
"155.133.226.76:27017",
];

pub fn override_cms() -> Vec<SocketAddr> {
    let raw = std::env::var("P2M_CM_OVERRIDE").unwrap_or_default();
    let raw = raw.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    parse_endpoint_list(raw.split(',').map(str::trim), "P2M_CM_OVERRIDE")
}

fn parse_endpoint_list<'a, I: Iterator<Item = &'a str>>(
    items: I,
    source: &str,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for item in items {
        if item.is_empty() {
            continue;
        }
        let Some(addr) = item.parse::<SocketAddr>().ok() else {
            eprintln!("[auth] {source}: skipping malformed endpoint {item:?}");
            continue;
        };
        if let std::net::IpAddr::V4(ip) = addr.ip() {
            if addr.port() != 0
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                {
                    out.push(addr);
                    continue;
                }
        }
        eprintln!("[auth] {source}: rejecting unusable endpoint {item:?}");
    }
    out
}

fn directory_once(ua: &str) -> io::Result<Vec<SocketAddr>> {
    let url = "https://api.steampowered.com/ISteamDirectory/GetCMListForConnect/v1/?cellid=0&cmtype=netfilter&realm=steamglobal";
    let body = bounded(
        http()?.get(url).header("User-Agent", ua).send().map_err(|e| {
            eprintln!("[auth] rung 1: transport error ({e:?})");
            bad("cm_directory_https")
        })?,
        1024 * 1024,
    )
    .map_err(|e| {
        eprintln!("[auth] rung 1: response rejected ({e:?})");
        e
    })?;
    let value: serde_json::Value =
    serde_json::from_slice(&body).map_err(|_| bad("directory_json"))?;
    let list = value["response"]["serverlist"]
    .as_array()
    .ok_or_else(|| bad("directory_schema"))?;
    let mut out = Vec::new();
    for item in list.iter().take(256) {
        if item["type"].as_str() != Some("netfilter") {
            continue;
        }
        if let Some(endpoint) = item["endpoint"]
            .as_str()
            .and_then(|v| v.parse::<SocketAddr>().ok())
            {
                if let std::net::IpAddr::V4(ip) = endpoint.ip() {
                    if endpoint.port() != 0
                        && !ip.is_private()
                        && !ip.is_loopback()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        {
                            out.push(endpoint);
                        }
                }
            }
    }
    if out.is_empty() {
        return Err(bad("directory_no_tcp_cm"));
    }
    Ok(out)
}

fn cache_dir() -> Option<std::path::PathBuf> {
    let base = if let Some(p) = std::env::var_os("P2_MIDDLEWARE_SETTINGS") {
        std::path::PathBuf::from(p)
        .parent()
        .map(std::path::Path::to_path_buf)?
    } else if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        std::path::PathBuf::from(local).join("P2Middleware")
    } else if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        std::path::PathBuf::from(xdg).join("p2-middleware")
    } else {
        std::env::var_os("HOME").map(|h| {
            std::path::PathBuf::from(h).join(".config/p2-middleware")
        })?
    };
    if std::fs::create_dir_all(&base).is_err() {
        return None;
    }
    Some(base)
}

fn cache_load() -> Vec<SocketAddr> {
    let Some(dir) = cache_dir() else { return Vec::new() };
    let Ok(text) = std::fs::read_to_string(dir.join("last_good_cms")) else {
        return Vec::new();
    };
    let out = parse_endpoint_list(text.lines().map(str::trim), "last_good_cms");
    if !out.is_empty() {
        eprintln!("[auth] cache: loaded {} last-known-good CM(s).", out.len());
    }
    out
}

fn cache_store(endpoints: &[SocketAddr]) {
    let Some(dir) = cache_dir() else { return };
    let mut text = String::new();
    for addr in endpoints.iter().take(64) {
        text.push_str(&addr.to_string());
        text.push('\n');
    }
    let _ = std::fs::write(dir.join("last_good_cms"), text);
}

pub fn directory() -> io::Result<Vec<SocketAddr>> {
    let overridden = override_cms();
    if !overridden.is_empty() {
        event(
            "auth_directory_rung_used",
            json!({"rung": "override", "endpoints": overridden.len()}),
        );
        eprintln!(
            "[auth] rung 2 (override): using {} operator-supplied CM(s).",
                  overridden.len()
        );
        return Ok(overridden);
    }
    
    for (attempt, ua) in [
        "Portal2LocalGateway/0.1",
        "curl/8.0.1",
    ]
    .iter()
    .enumerate()
    {
        match directory_once(ua) {
            Ok(list) => {
                event(
                    "auth_directory_rung_used",
                    json!({"rung": "live", "ua_attempt": attempt + 1, "endpoints": list.len()}),
                );
                if attempt > 0 {
                    eprintln!(
                        "[auth] rung 1: live directory OK on UA variant {} ({}) — primary UA was filtered.",
                              attempt + 1,
                              ua
                    );
                }
                cache_store(&list);
                return Ok(list);
            }
            Err(e) => {
                eprintln!(
                    "[auth] rung 1: live directory FAILED with UA variant {} ({}): {e:?}",
                          attempt + 1,
                          ua
                );
            }
        }
    }

    let cached = cache_load();
    if !cached.is_empty() {
        event(
            "auth_directory_rung_used",
            json!({"rung": "last_good_cache", "endpoints": cached.len()}),
        );
        eprintln!(
            "[auth] rung 2.5: falling back to {} cached last-known-good CM(s).",
                  cached.len()
        );
        return Ok(cached);
    }

    let seeded = parse_endpoint_list(SEEDED_CMS.iter().copied(), "seed_cms");
    if !seeded.is_empty() {
        event(
            "auth_directory_rung_used",
            json!({"rung": "seed", "endpoints": seeded.len()}),
        );
        eprintln!(
            "[auth] rung 3: falling back to {} hardcoded CM(s) (live directory unreachable).",
                  seeded.len()
        );
        return Ok(seeded);
    }

    event("auth_directory_all_rungs_failed", json!({}));
    eprintln!(
        "[auth] ALL discovery rungs failed: override empty, live directory unreachable \
(2 UA variants), no usable cache, seed list unusable. Set P2M_CM_OVERRIDE to \
known-good \"ip:port[,ip:port...]\" (e.g. from a working machine's stage-2 log) \
to bypass discovery."
    );
    Err(bad("directory_all_rungs_failed"))
}

use std::sync::{Mutex as StdMutex, OnceLock};

const WS_DIR_TTL: Duration = Duration::from_secs(600);
const WS_DIR_SHORT_TIMEOUT: Duration = Duration::from_secs(4);

struct WsCache {
    hosts: Vec<String>,
    fetched_at: Option<Instant>,
}

fn ws_cache() -> &'static StdMutex<WsCache> {
    static C: OnceLock<StdMutex<WsCache>> = OnceLock::new();
    C.get_or_init(|| {
        StdMutex::new(WsCache {
            hosts: Vec::new(),
            fetched_at: None,
        })
    })
}

fn http_short(timeout: Duration) -> io::Result<Client> {
    Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .user_agent("Portal2LocalGateway/0.1")
        .build()
        .map_err(|_| bad("https_client"))
}

fn fetch_ws_directory(timeout: Duration) -> io::Result<Vec<String>> {
    let url = "https://api.steampowered.com/ISteamDirectory/GetCMListForConnect/v1/?cellid=0&cmtype=websockets&realm=steamglobal";
    let body = bounded(
        http_short(timeout)?
            .get(url)
            .header("User-Agent", "Portal2LocalGateway/0.1")
            .send()
            .map_err(|_| bad("cm_directory_https"))?,
        1024 * 1024,
    )?;
    let value: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| bad("directory_json"))?;
    let list = value["response"]["serverlist"]
        .as_array()
        .ok_or_else(|| bad("directory_schema"))?;
    let mut out = Vec::new();
    for item in list.iter().take(256) {
        if item["type"].as_str() != Some("websockets") {
            continue;
        }
        if let Some(host) = item["endpoint"].as_str().and_then(|e| e.split(':').next()) {
            if !host.is_empty() && !out.iter().any(|x: &String| x == host) {
                out.push(host.to_string());
            }
        }
    }
    if out.is_empty() {
        return Err(bad("directory_no_ws_cm"));
    }
    Ok(out)
}

pub fn directory_ws_fast() -> Vec<String> {
    if let Ok(c) = ws_cache().lock() {
        if let Some(at) = c.fetched_at {
            if at.elapsed() < WS_DIR_TTL && !c.hosts.is_empty() {
                return c.hosts.clone();
            }
        }
    }
    match fetch_ws_directory(WS_DIR_SHORT_TIMEOUT) {
        Ok(hosts) => {
            event(
                "auth_ws_directory_refreshed",
                json!({"hosts": hosts.len(), "timeout_ms": WS_DIR_SHORT_TIMEOUT.as_millis()}),
            );
            if let Ok(mut c) = ws_cache().lock() {
                c.hosts = hosts.clone();
                c.fetched_at = Some(Instant::now());
            }
            hosts
        }
        Err(e) => {
            event("auth_ws_directory_short_failed", json!({"error": e.to_string()}));
            ws_cache()
                .lock()
                .map(|c| c.hosts.clone())
                .unwrap_or_default()
        }
    }
}

pub fn warm_ws_directory() {
    let _ = directory_ws_fast();
}

pub fn directory_ws_result() -> io::Result<Vec<String>> {
    if let Ok(c) = ws_cache().lock() {
        if let Some(at) = c.fetched_at {
            if at.elapsed() < WS_DIR_TTL && !c.hosts.is_empty() {
                return Ok(c.hosts.clone());
            }
        }
    }
    match fetch_ws_directory(WS_DIR_SHORT_TIMEOUT) {
        Ok(hosts) => {
            event(
                "auth_ws_directory_refreshed",
                json!({"hosts": hosts.len(), "timeout_ms": WS_DIR_SHORT_TIMEOUT.as_millis()}),
            );
            if let Ok(mut c) = ws_cache().lock() {
                c.hosts = hosts.clone();
                c.fetched_at = Some(Instant::now());
            }
            Ok(hosts)
        }
        Err(e) => {
            let cached = ws_cache()
                .lock()
                .map(|c| c.hosts.clone())
                .unwrap_or_default();
            if cached.is_empty() {
                Err(e)
            } else {
                Ok(cached)
            }
        }
    }
}

pub fn directory_ws() -> io::Result<Vec<String>> {
    let hosts = fetch_ws_directory(Duration::from_secs(15))?;
    if let Ok(mut c) = ws_cache().lock() {
        c.hosts = hosts.clone();
        c.fetched_at = Some(Instant::now());
    }
    Ok(hosts)
}

fn rpc(client: &Client, method: &str, body: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let encoded = Zeroizing::new(STANDARD.encode(body));
    bounded(
        client
        .post(format!(
            "https://api.steampowered.com/IAuthenticationService/{method}/v1/"
        ))
        .form(&[("input_protobuf_encoded", encoded.as_str())])
        .send()
        .map_err(|_| bad("auth_https_request"))?,
            65536,
    )
}
fn show_qr(url: &[u8], path: &Path) -> io::Result<()> {
    let url = std::str::from_utf8(url).map_err(|_| bad("qr_utf8"))?;
    let parsed = reqwest::Url::parse(url).map_err(|_| bad("qr_url"))?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("s.team")
        || !parsed.path().starts_with("/q/")
        {
            return Err(bad("unexpected_qr_origin"));
        }
        let code = qrcode::QrCode::new(url.as_bytes()).map_err(|_| bad("qr_encode"))?;
    let svg = code
    .render::<qrcode::render::svg::Color>()
    .min_dimensions(384, 384)
    .build();
    std::fs::write(path, svg)?;
    event(
        "steam_approval_ready",
        json!({"qr_file":path.to_string_lossy(),"device_name":"Portal 2 local gateway","password_required_in_gateway":false}),
    );
    Ok(())
}
pub fn authorize(qr: &Path, cm: SocketAddr) -> io::Result<Authorization> {
    let result = authorize_interactive(cm, &|| false, |url| show_qr(url.as_bytes(), qr));
    let _ = std::fs::remove_file(qr);
    result
}

pub fn authorize_interactive(
    cm: SocketAddr,
    cancelled: &dyn Fn() -> bool,
                             mut challenge: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<Authorization> {
    check_cancelled(cancelled)?;
    let client = http()?;
    let name = b"Portal 2 local gateway";
    let mut details = Vec::new();
    p::bin(1, name, &mut details);
    p::vi(2, 1, &mut details);
    p::vi(3, 20, &mut details);
    let mut begin = Vec::new();
    p::bin(1, name, &mut begin);
    p::vi(2, 1, &mut begin);
    p::bin(3, &details, &mut begin);
    p::bin(4, b"Client", &mut begin);
    let response = rpc(&client, "BeginAuthSessionViaQR", &begin)?;
    let f = p::fields(&response)?;
    let mut client_id = p::uint(&f, 1)?.ok_or_else(|| bad("auth_missing_clientid"))?;
    let request_id = Zeroizing::new(
        p::bytes(&f, 3)?
        .ok_or_else(|| bad("auth_missing_requestid"))?
        .to_vec(),
    );
    if request_id.is_empty() || request_id.len() > 1024 {
        return Err(bad("auth_requestid_size"));
    }
    let seconds = f
    .iter()
    .find(|x| x.number == 4 && x.wire == 5)
    .map(|x| f32::from_le_bytes(x.value.try_into().unwrap()))
    .unwrap_or(5.0);
    let seconds = if seconds.is_finite() {
        seconds.clamp(2.0, 30.0)
    } else {
        5.0
    };
    emit_challenge(
        p::bytes(&f, 2)?.ok_or_else(|| bad("auth_missing_qr"))?,
                   &mut challenge,
                   cancelled,
    )?;
    let result = (|| {
        let deadline = Instant::now() + Duration::from_secs(180);
        while Instant::now() < deadline {
            wait_cancelled(Duration::from_secs_f32(seconds), cancelled)?;
            let mut poll = Zeroizing::new(Vec::new());
            p::vi(1, client_id, &mut poll);
            p::bin(2, &request_id, &mut poll);
            let response = rpc(&client, "PollAuthSessionStatus", &poll)?;
            let fields = p::fields(&response)?;
            if let Some(id) = p::uint(&fields, 1)? {
                if id != 0 {
                    client_id = id;
                }
            }
            if let Some(url) = p::bytes(&fields, 2)? {
                if !url.is_empty() {
                    emit_challenge(url, &mut challenge, cancelled)?;
                }
            }
            let token = p::bytes(&fields, 3)?.unwrap_or_default();
            let account = p::bytes(&fields, 6)?.unwrap_or_default();
            let access = p::bytes(&fields, 4)?.unwrap_or_default();
            if !token.is_empty() && !account.is_empty() {
                let auth = Authorization {
                    account_name: std::str::from_utf8(account)
                    .map_err(|_| bad("account_utf8"))?
                    .into(),
                  refresh_token: std::str::from_utf8(token)
                  .map_err(|_| bad("token_utf8"))?
                  .into(),
                  access_token: std::str::from_utf8(access)
                  .map_err(|_| bad("access_token_utf8"))?
                  .into(),
                  tunnel_key: None,
                  cm,
                };
                auth.validate()?;
                check_cancelled(cancelled)?;
                event(
                    "steam_approval_received",
                    json!({"credentials_stored_on_disk":false}),
                );
                return Ok(auth);
            }
        }
        Err(bad("steam_approval_timeout"))
    })();
    result
}

fn check_cancelled(cancelled: &dyn Fn() -> bool) -> io::Result<()> {
    if cancelled() {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "approval_cancelled",
        ))
    } else {
        Ok(())
    }
}
fn wait_cancelled(duration: Duration, cancelled: &dyn Fn() -> bool) -> io::Result<()> {
    let until = Instant::now() + duration;
    loop {
        check_cancelled(cancelled)?;
        let Some(left) = until.checked_duration_since(Instant::now()) else {
            return Ok(());
        };
        thread::sleep(left.min(Duration::from_millis(100)));
    }
}
fn emit_challenge(
    bytes: &[u8],
    callback: &mut impl FnMut(&str) -> io::Result<()>,
                  cancelled: &dyn Fn() -> bool,
) -> io::Result<()> {
    check_cancelled(cancelled)?;
    let text = std::str::from_utf8(bytes).map_err(|_| bad("qr_utf8"))?;
    let url = reqwest::Url::parse(text).map_err(|_| bad("qr_url"))?;
    if url.scheme() != "https"
        || url.host_str() != Some("s.team")
        || !url.path().starts_with("/q/")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        {
            return Err(bad("unexpected_qr_origin"));
        }
        callback(text)
}

#[cfg(test)]
mod ladder_tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn set_override(value: Option<&str>) {
        unsafe {
            match value {
                Some(v) => std::env::set_var("P2M_CM_OVERRIDE", v),
                None => std::env::remove_var("P2M_CM_OVERRIDE"),
            }
        }
    }

    #[test]
    fn override_parses_valid_list() {
        let _guard = ENV_LOCK.lock().unwrap();
        set_override(Some(
            "162.254.197.57:27017, 155.133.226.74:27017 ,162.254.197.38:27017",
        ));
        let out = override_cms();
        assert_eq!(out.len(), 3);
        assert!(out.contains(&"162.254.197.57:27017".parse::<SocketAddr>().unwrap()));
        set_override(None);
    }

    #[test]
    fn override_rejects_private_loopback_and_garbage() {
        let _guard = ENV_LOCK.lock().unwrap();
        set_override(Some(
            "192.168.0.1:27017,127.0.0.1:27017,0.0.0.0:27017,224.0.0.1:27017,\
10.0.0.5:27017,[::1]:27017,162.254.197.57:0,not-an-addr,,162.254.197.57:27017",
        ));
        let out = override_cms();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], "162.254.197.57:27017".parse::<SocketAddr>().unwrap());
        set_override(None);
    }

    #[test]
    fn override_empty_means_unset() {
        let _guard = ENV_LOCK.lock().unwrap();
        set_override(Some("   "));
        assert!(override_cms().is_empty());
        set_override(None);
        assert!(override_cms().is_empty());
    }

    #[test]
    fn seed_list_is_all_public_ipv4_with_ports() {
        let seeded = parse_endpoint_list(SEEDED_CMS.iter().copied(), "seed_cms");
        assert_eq!(seeded.len(), SEEDED_CMS.len(), "every seed must parse cleanly");
        for addr in &seeded {
            assert!(addr.is_ipv4());
            assert_ne!(addr.port(), 0);
            if let std::net::IpAddr::V4(ip) = addr.ip() {
                assert!(
                    !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
                );
            }
        }
        let unique: std::collections::HashSet<_> = seeded.iter().collect();
        assert_eq!(unique.len(), seeded.len(), "seeds must be unique");
    }

    #[test]
    fn seed_addresses_are_valve_cm_space() {
        for addr in parse_endpoint_list(SEEDED_CMS.iter().copied(), "seed_cms") {
            let ip = match addr.ip() {
                std::net::IpAddr::V4(v) => v,
                _ => panic!("non-IPv4 seed"),
            };
            let o = ip.octets();
            let in_range = (o[0] == 162 && o[1] == 254 && (192..=224).contains(&o[2]))
            || (o[0] == 155 && o[1] == 133 && (224..=255).contains(&o[2]));
            assert!(in_range, "seed {addr} outside known Valve CM blocks");
        }
    }
}
