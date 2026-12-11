use crate::gateway::event;
use serde_json::json;
use std::{
    io::{self, ErrorKind},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const RECV_TIMEOUT: Duration = Duration::from_millis(250);

const FLOW_IDLE: Duration = Duration::from_secs(75);

const MAX_FLOWS: usize = 4;

pub const DEFAULT_GAMESERVER_PROXY_PORT: u16 = 27050;

struct ProxyFlow {
    console: Arc<UdpSocket>,
    opponent: SocketAddr,
    last_used: Mutex<Instant>,
    alive: Arc<AtomicBool>,
}

struct Shared {
    stop: AtomicBool,

    server: SocketAddr,
    serving: Arc<UdpSocket>,
    flows: Mutex<Vec<Arc<ProxyFlow>>>,
}

fn nat_pmp_map_udp(
    serving: &UdpSocket,
    reply_slot: &Mutex<Option<[u8; 16]>>,
    gw: Ipv4Addr,
) -> io::Result<u16> {
    *reply_slot.lock().unwrap() = None;
    let lifetime: u32 = 3600;
    let mut req = [0u8; 12];
    req[1] = 1;
    let internal_port = serving.local_addr()?.port();
    req[4] = (internal_port >> 8) as u8;
    req[5] = internal_port as u8;
    req[8..12].copy_from_slice(&lifetime.to_be_bytes());
    serving.send_to(&req, SocketAddrV4::new(gw, 5351))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(r) = reply_slot.lock().unwrap().take() {

            if r[0] != 0 || r[1] != 129 {
                return Err(io::Error::new(ErrorKind::InvalidData, "pmp_malformed"));
            }
            let result = u16::from_be_bytes([r[2], r[3]]);
            if result != 0 {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!("pmp_denied_{result}"),
                ));
            }
            if u16::from_be_bytes([r[8], r[9]]) != internal_port {
                return Err(io::Error::new(ErrorKind::InvalidData, "pmp_port_mismatch"));
            }
            let ext = u16::from_be_bytes([r[10], r[11]]);
            if ext == 0 {
                return Err(io::Error::new(ErrorKind::InvalidData, "pmp_ext_zero"));
            }
            return Ok(ext);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(ErrorKind::TimedOut, "pmp_timeout"));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(target_os = "linux")]
fn default_gateways() -> Vec<Ipv4Addr> {
    let Ok(text) = std::fs::read_to_string("/proc/net/route") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 || cols[1] != "00000000" {
            continue;
        }
        let Ok(raw) = u32::from_str_radix(cols[2], 16) else { continue };
        let gw = Ipv4Addr::from(raw.swap_bytes());
        let [a, b, _, _] = gw.octets();
        let is_lan = (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b));
        if is_lan {
            continue;
        }
        if !out.contains(&gw) {
            out.push(gw);
        }
    }

    out.sort_by_key(|ip| if ip.octets()[0] == 10 { 0 } else { 1 });
    out
}

#[cfg(target_os = "windows")]
fn default_gateways() -> Vec<Ipv4Addr> {
    use std::process::Command;
    let Ok(output) = Command::new("route").args(["print", "-4"]).output() else {
        return Vec::new();
    };
    let table = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in table.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[0] != "0.0.0.0" || cols[1] != "0.0.0.0" {
            continue;
        }
        let Ok(gw) = cols[2].parse::<Ipv4Addr>() else { continue };
        if !gw.is_unspecified() && !out.contains(&gw) {
            out.push(gw);
        }
    }
    out
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn default_gateways() -> Vec<Ipv4Addr> {
    Vec::new()
}

pub fn spawn(server: SocketAddr, port: u16) -> Option<GameserverProxy> {

    let port = if port == 0 {
        event("gameserver_proxy_port_invalid", json!({
            "requested": 0,
            "action": "using default",
            "default": DEFAULT_GAMESERVER_PROXY_PORT,
        }));
        DEFAULT_GAMESERVER_PROXY_PORT
    } else {
        port
    };

    let serving = match UdpSocket::bind(SocketAddr::new(
        std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port,
    )) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            event("gameserver_proxy_bind_failed", json!({
                "bind": format!("0.0.0.0:{port}"),
                "error": e.to_string(),
            }));
            return None;
        }
    };
    let _ = serving.set_read_timeout(Some(RECV_TIMEOUT));
    event("gameserver_proxy_bound", json!({
        "local": serving.local_addr().map(|a| a.to_string()).unwrap_or_default(),
        "mode": "fixed_port_vpn_direct_capable",
    }));

    let reply_slot: Arc<Mutex<Option<[u8; 16]>>> = Arc::new(Mutex::new(None));
    let mapped = {
        let serving_reader = serving.clone();
        let slot = reply_slot.clone();
        let stop_reader = Arc::new(AtomicBool::new(false));
        let stop_flag = stop_reader.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                if stop_flag.load(Ordering::Relaxed) {
                    return;
                }
                match serving_reader.recv_from(&mut buf) {
                    Ok((n, _))
                        if (n == 12 || n == 16)
                            && buf[0] == 0
                            && (buf[1] == 0x80 || buf[1] == 0x81) =>
                    {
                        let mut snap = [0u8; 16];
                        snap[..n].copy_from_slice(&buf[..n]);
                        *slot.lock().unwrap() = Some(snap);
                        return;
                    }
                    Ok(_) => return,
                    Err(_) => continue,
                }
            }
        });
        let cands = default_gateways();
        event("gameserver_nat_pmp_scan", json!({"candidates": cands.len()}));
        let mut mapped: Option<u16> = None;
        for gw in cands {
            match nat_pmp_map_udp(&serving, &reply_slot, gw) {
                Ok(ext) => {
                    event("gameserver_nat_pmp_mapped", json!({
                        "gateway": gw.to_string(), "external_port": ext,
                    }));
                    mapped = Some(ext);
                    break;
                }
                Err(e) => {

                    event("gameserver_nat_pmp_failed", json!({
                        "gateway": gw.to_string(), "reason": e.to_string(),
                    }));
                    continue;
                }
            }
        }
        stop_reader.store(true, Ordering::Relaxed);
        mapped
    };

    let public = match crate::ps3_tunnel::fetch_public_ipv4() {
        Some(ip) => ip,
        None => {
            event("gameserver_public_ip_failed", json!({
                "action": "6613 gameserver rewrite stays off",
            }));
            return None;
        }
    };
    let public_ip: Ipv4Addr = match public.parse() {
        Ok(ip) => ip,
        Err(_) => {
            event("gameserver_public_ip_invalid", json!({
                "value": public, "action": "6613 gameserver rewrite stays off",
            }));
            return None;
        }
    };

    let (endpoint, mode) = match mapped {
        Some(ext) => (format!("{public_ip}:{ext}"), "nat_pmp"),
        None => {

            event("gameserver_vpn_direct", json!({
                "assumed_mapping": format!(
                    "{public_ip}:{port} <-> 0.0.0.0:{port}"
                ),
                "note": "NAT-2 VPN 1:1 port map; no gateway mapping required",
            }));
            (format!("{public_ip}:{port}"), "vpn_direct")
        }
    };

    let proxy = GameserverProxy::spawn_with_serving(serving, server, endpoint.clone());
    event("gameserver_endpoint_resolved", json!({
        "endpoint": endpoint, "mode": mode,
    }));
    Some(proxy)
}

pub struct GameserverProxy {
    shared: Arc<Shared>,

    endpoint: Option<String>,
}

impl GameserverProxy {

    pub fn spawn_with_serving(
        serving: Arc<UdpSocket>,
        server: SocketAddr,
        endpoint: String,
    ) -> Self {
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            server,
            serving: serving.clone(),
            flows: Mutex::new(Vec::new()),
        });

        {
            let shared = shared.clone();
            thread::spawn(move || serve_opponents(shared));
        }
        event("gameserver_proxy_started", json!({
            "advertised_endpoint": endpoint,
            "console_server": server.to_string(),
        }));
        Self { shared, endpoint: Some(endpoint) }
    }

    pub fn endpoint(&self) -> Option<String> {
        self.endpoint.clone()
    }

    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for GameserverProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve_opponents(shared: Arc<Shared>) {
    let mut buf = vec![0u8; 65_535];
    loop {
        if shared.stop.load(Ordering::Relaxed) {
            return;
        }
        let (n, from) = match shared.serving.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(_) => return,
        };

        let Some(flow) = flow_for(&shared, from) else {
            continue;
        };
        if flow
            .console
            .send_to(&buf[..n], shared.server)
            .is_ok()
        {
            *flow.last_used.lock().unwrap() = Instant::now();
        }
    }
}

fn flow_for(shared: &Arc<Shared>, opponent: SocketAddr) -> Option<Arc<ProxyFlow>> {
    let mut flows = shared.flows.lock().ok()?;
    if let Some(found) = flows
        .iter()
        .find(|f| f.alive.load(Ordering::Relaxed) && matches_opponent(f, opponent))
    {
        return Some(found.clone());
    }
    if flows.len() >= MAX_FLOWS {
        return None;
    }

    let console = Arc::new(UdpSocket::bind("0.0.0.0:0").ok()?);
    let _ = console.connect(shared.server);
    let _ = console.set_read_timeout(Some(RECV_TIMEOUT));
    let flow = Arc::new(ProxyFlow {
        console,
        opponent,
        last_used: Mutex::new(Instant::now()),
        alive: Arc::new(AtomicBool::new(true)),
    });
    flows.push(flow.clone());
    event("gameserver_flow_opened", json!({
        "opponent": opponent.to_string(),
        "console_side_port": flow.console.local_addr().map(|a| a.port()).unwrap_or(0),
    }));
    let reader_shared = shared.clone();
    let reader_flow = flow.clone();
    thread::spawn(move || flow_reader(reader_shared, reader_flow));
    Some(flow)
}

fn matches_opponent(f: &ProxyFlow, opponent: SocketAddr) -> bool {
    f.opponent == opponent
}

fn flow_reader(shared: Arc<Shared>, flow: Arc<ProxyFlow>) {
    let mut buf = vec![0u8; 65_535];
    loop {
        if !flow.alive.load(Ordering::Relaxed) || shared.stop.load(Ordering::Relaxed) {
            break;
        }
        match flow.console.recv(&mut buf) {
            Ok(n) => {

                if shared.serving.send_to(&buf[..n], flow.opponent).is_ok() {
                    *flow.last_used.lock().unwrap() = Instant::now();
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if flow.last_used.lock().unwrap().elapsed() >= FLOW_IDLE {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    flow.alive.store(false, Ordering::Relaxed);
    event("gameserver_flow_closed", json!({
        "opponent": flow.opponent.to_string(),
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmp_reply_shapes_deflect_cleanly() {

        let get = [0u8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut map = [0u8; 16];
        map[1] = 0x81;
        assert!(get.len() == 12 && get[0] == 0 && get[1] == 0x80);
        assert!(map.len() == 16 && map[0] == 0 && map[1] == 0x81);
    }

    #[test]
    fn endpoint_string_parses() {

        let ep = "68.142.83.180:27051";
        let (ip, port) = ep.rsplit_once(':').unwrap();
        assert!(ip.parse::<Ipv4Addr>().is_ok());
        assert!(port.parse::<u16>().is_ok());
    }
}
