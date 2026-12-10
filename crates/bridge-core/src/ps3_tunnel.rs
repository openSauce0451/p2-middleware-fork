use crate::{bad, channel::Envelope, gateway::event};
use crate::stun::{
    build_allocate_success, hex, send_stun_response_advertised, stun_attr, stun_classify, StunKind,
};
use crate::udp_relay::bind_udp_reuse;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use crate::catch_all;
use std::{
    net::SocketAddrV4,
};

const MAX_PAYLOAD: usize = 1400;
const KEEPALIVE: Duration = Duration::from_secs(8);
const POLL: Duration = Duration::from_millis(200);

const ANNOUNCE_EVERY: u32 = 4;

const PUBLIC_RECHECK: Duration = Duration::from_secs(256);

const MAX_BAND_SOCKETS: usize = 512;
pub(crate) const MAX_DYNAMIC_SOCKETS: usize = 256;

static STUN_REJECTS: AtomicUsize = AtomicUsize::new(0);

static STUN_DROP_REJECTS: AtomicBool = AtomicBool::new(false);
const MAX_PENDING_PER_PORT: usize = 64;
const PENDING_TTL: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
const TPROXY_MARK: &str = "0x1";
#[cfg(target_os = "linux")]
const TPROXY_TABLE: &str = "100";

#[derive(Debug, Clone)]
pub struct WirePeerState {

    pub addr: SocketAddr,

    pub configured: SocketAddr,
}

pub struct PendingFrame {
    payload: Vec<u8>,
    received: Instant,
}

pub type WirePeer = Arc<Mutex<WirePeerState>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelMode {
    ConsoleInternet,
    ConsoleLan,
    PcInternet,
}

impl TunnelConfig {

    pub fn resolve_mode(mode: Option<TunnelMode>, wire_peer: SocketAddr) -> TunnelMode {
        match mode {
            Some(m) => m,
            None => {
                let private = match wire_peer.ip() {
                    std::net::IpAddr::V4(v4) => v4.is_private(),
                    _ => false,
                };
                if private {
                    TunnelMode::ConsoleLan
                } else {
                    TunnelMode::ConsoleInternet
                }
            }
        }
    }

    pub fn wildcard_aliases(&self) -> bool {
        self.mode == Some(TunnelMode::PcInternet)
    }

    pub fn internet_facing(&self) -> bool {
        !matches!(self.mode, Some(TunnelMode::ConsoleLan))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthStage {
    #[default]
    Preshared,
    Spake2Pending,
}

pub type RekeyHook =
    Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

fn parse_announcement(text: &str) -> Option<(Ipv4Addr, Option<u16>)> {
    if let Some((ip_part, port_part)) = text.rsplit_once(':') {
        let ip = ip_part.parse::<Ipv4Addr>().ok()?;
        let port = port_part.parse::<u16>().ok()?;
        return Some((ip, Some(port)));
    }
    let ip = text.parse::<Ipv4Addr>().ok()?;
    Some((ip, None))
}

pub(crate) fn fetch_public_ipv4() -> Option<String> {
    for host in ["api.ipify.org", "checkip.amazonaws.com"] {
        let addr = match (host, 80).to_socket_addrs() {
            Ok(mut iter) => iter.next(),
            Err(_) => None,
        };
        let addr = match addr {
            Some(a) => a,
            None => continue,
        };
        let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(4)) else {
            continue;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(4)));
        if s.write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: p2-bridge\r\n\r\n")
                .as_bytes(),
        )
            .is_err()
            {
                continue;
            }
            let mut buf: Vec<u8> = Vec::with_capacity(1024);
            let mut chunk = [0u8; 512];
            loop {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > 8192 {
                            break;
                        }
                    }
                }
            }
            let text = String::from_utf8_lossy(&buf);

            let body = match text.find("\r\n\r\n") {
                Some(pos) => &text[pos + 4..],
                None => text.as_ref(),
            };

            for token in body.split_whitespace().rev() {
                if token.parse::<Ipv4Addr>().is_ok() {
                    return Some(token.to_string());
                }
            }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn divert_ready(alias: Ipv4Addr, catch_all: u16) -> bool {
    use std::process::Command;

    let assigned = Command::new("ip")
    .args(["addr", "show"])
    .output()
    .map(|o| {
        String::from_utf8_lossy(&o.stdout)
        .lines()
        .any(|l| l.contains(&format!("{alias}/32")))
    })
    .unwrap_or(false);
    if !assigned {
        return false;
    }

    let ruled = Command::new("ip")
    .args(["rule", "show"])
    .output()
    .map(|o| {
        String::from_utf8_lossy(&o.stdout)
        .lines()
        .any(|l| {
            let l = l.to_lowercase();
            l.contains("fwmark") && l.contains(TPROXY_MARK) && l.contains("lookup")
        })
    })
    .unwrap_or(false);
    if !ruled {
        return false;
    }

    let routed = Command::new("ip")
    .args(["route", "show", "table", TPROXY_TABLE])
    .output()
    .map(|o| {
        String::from_utf8_lossy(&o.stdout)
        .lines()
        .any(|l| {
            let l = l.to_lowercase();
            l.contains("local")
            && (l.contains("0.0.0.0/0") || l.contains("default"))
        })
    })
    .unwrap_or(false);
    if !routed {
        return false;
    }

    Command::new("iptables")
    .args(["-t", "mangle", "-S", "PREROUTING"])
    .output()
    .map(|o| {
        String::from_utf8_lossy(&o.stdout)
        .lines()
        .any(|l| {
            l.contains("TPROXY")
            && l.contains(&alias.to_string())
            && l.contains(&format!("--on-port {catch_all}"))
        })
    })
    .unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub fn await_divert(alias: Ipv4Addr, catch_all: u16, secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs.max(1));
    loop {
        if divert_ready(alias, catch_all) {
            event(
                "tunnel_divert_gate_passed",
                json!({"alias": alias.to_string(), "catch_all_port": catch_all}),
            );
            return true;
        }
        if Instant::now() >= deadline {
            event(
                "tunnel_divert_gate_failed",
                json!({"alias": alias.to_string(), "catch_all_port": catch_all,
                    "waited_secs": secs}),
            );
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn nat_pmp_request_via_wire(
    wire: &UdpSocket,
    reply_slot: &Mutex<Option<[u8; 16]>>,
    gw: Ipv4Addr,
    internal_port: u16,
) -> Option<u16> {

    *reply_slot.lock().unwrap() = None;

    let lifetime: u32 = 3600;
    let mut req = [0u8; 12];
    req[1] = 1;
    req[4] = (internal_port >> 8) as u8;
    req[5] = internal_port as u8;
    req[8..12].copy_from_slice(&lifetime.to_be_bytes());

    if let Err(e) = wire.send_to(&req, SocketAddrV4::new(gw, 5351)) {
        event("tunnel_nat_pmp_send_failed", json!({
            "error": e.to_string(),
        }));
        return None;
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    let resp = loop {
        if let Some(r) = reply_slot.lock().unwrap().take() {
            break r;
        }
        if Instant::now() >= deadline {
            event("tunnel_nat_pmp_timeout", json!({
                "gateway": gw.to_string(),
            }));
            return None;
        }
        thread::sleep(Duration::from_millis(25));
    };

    if resp[0] != 0 || resp[1] == 129 {
        event("tunnel_nat_pmp_malformed", json!({
            "resp_head": format!("{:02x}{:02x}", resp[0], resp[1]),
        }));
        return None;
    }
    let result = u16::from_be_bytes([resp[2], resp[3]]);
    if result != 0 {
        event("tunnel_nat_pmp_denied", json!({
            "gateway": gw.to_string(),
                                             "result": result,
        }));
        return None;
    }
    if u16::from_be_bytes([resp[8], resp[9]]) != internal_port {
        event("tunnel_nat_pmp_port_mismatch", json!({
            "requested": internal_port,
            "echoed": u16::from_be_bytes([resp[8], resp[9]]),
        }));
        return None;
    }
    let ext = u16::from_be_bytes([resp[10], resp[11]]);
    if ext == 0 {
        event("tunnel_nat_pmp_ext_zero", json!({}));
        return None;
    }
    Some(ext)
}

#[cfg(target_os = "linux")]
fn default_gateways() -> Vec<(String, Ipv4Addr)> {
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
        out.push((cols[0].to_string(), Ipv4Addr::from(raw.swap_bytes())));
    }
    out
}

#[cfg(target_os = "windows")]
fn default_gateways() -> Vec<(String, Ipv4Addr)> {
    use std::process::Command;

    let Ok(output) = Command::new("route").args(["print", "-4"]).output() else {
        return Vec::new();
    };

    let table = String::from_utf8_lossy(&output.stdout);

    let mut out = Vec::new();
    for line in table.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }

        if cols[0] != "0.0.0.0" || cols[1] != "0.0.0.0" {
            continue;
        }

        let Ok(gw) = cols[2].parse::<Ipv4Addr>() else { continue };
        if gw.is_unspecified() {
            continue;
        }

        out.push((cols[3].to_string(), gw));
    }
    out
}

#[cfg(target_os = "linux")]
fn nat_pmp_candidates() -> Vec<Ipv4Addr> {
    let mut cands: Vec<Ipv4Addr> = Vec::new();
    let push = |ip: Ipv4Addr, cands: &mut Vec<Ipv4Addr>| {
        if !cands.contains(&ip) {
            cands.push(ip);
        }
    };
    for (_iface, gw) in default_gateways() {
        let [a, b, _, _] = gw.octets();
        let is_lan = (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b));
        if is_lan {
            continue;
        }
        push(gw, &mut cands);

        push(Ipv4Addr::new(a, b, 255, 254), &mut cands);
        push(Ipv4Addr::new(a, b, 255, 255), &mut cands);
        push(Ipv4Addr::new(a, b, 0, 1), &mut cands);
    }

    cands.sort_by_key(|ip| if ip.octets()[0] == 10 { 0 } else { 1 });

    push(Ipv4Addr::new(10, 2, 255, 254), &mut cands);
    push(Ipv4Addr::new(10, 2, 255, 255), &mut cands);
    cands
}

#[cfg(target_os = "windows")]
fn nat_pmp_candidates() -> Vec<Ipv4Addr> {

    let mut cands: Vec<Ipv4Addr> = Vec::new();
    for (_iface, gw) in default_gateways() {
        if !cands.contains(&gw) {
            cands.push(gw);
        }
    }
    cands
}

fn nat_pmp_discover(
    wire: &UdpSocket,
    pmp_reply: &Arc<Mutex<Option<[u8; 16]>>>,
) -> Option<(Ipv4Addr, u16)> {

    let internal_port: u16 = wire
    .local_addr()
    .map(|a| a.port())
    .unwrap_or(0);
    let cands = nat_pmp_candidates();
    event("tunnel_nat_pmp_scan_done", json!({
        "candidates": cands.len(), "found": null,
    }));
    for gw in cands {
        if !nat_pmp_alive(wire, pmp_reply, gw) {
            continue;
        }
        event("tunnel_nat_pmp_gateway", json!({ "gateway": gw.to_string() }));
        if let Some(ext) = nat_pmp_request_via_wire(wire, pmp_reply, gw, internal_port) {
            event("tunnel_nat_pmp_mapped", json!({
                "internal": internal_port, "external": ext,
            }));
            return Some((gw, ext as u16));
        }
    }
    None
}

fn nat_pmp_alive(
    wire: &UdpSocket,
    pmp_reply: &Arc<Mutex<Option<[u8; 16]>>>,
    gw: Ipv4Addr,
) -> bool {

    *pmp_reply.lock().unwrap() = None;
    if wire
        .send_to(&[0u8, 0], SocketAddrV4::new(gw, 5351))
        .is_err()
        {
            return false;
        }

        for _ in 0..12 {
            thread::sleep(Duration::from_millis(50));
            if let Some(resp) = *pmp_reply.lock().unwrap() {

                return resp[0] == 0 && resp[1] == 128 && resp[2] == 0 && resp[3] == 0;
            }
        }
        false
}

fn adopt_ext(slot: &Arc<Mutex<u16>>, ext: u16, pinned: Option<u16>) {
    let mut ap = slot.lock().unwrap();
    if *ap != ext {
        let was = *ap;
        *ap = ext;
        drop(ap);
        event("tunnel_nat_pmp_adopted", json!({
            "was": was, "active": ext, "pinned_seed": pinned,
        }));

    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StunCfg {
    pub enabled: bool,
    pub probe_ports: Vec<u16>,

    #[serde(default = "default_true")]
    pub relay_allocations: bool,
}

impl Default for StunCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            probe_ports: vec![3478, 4379, 4380],
            relay_allocations: true,
        }
    }
}

fn default_true() -> bool { true }

#[derive(Clone)]
pub struct TunnelConfig {

    pub local_ps3: Ipv4Addr,
    pub remote_pc: Ipv4Addr,

    pub remote_ps3: Ipv4Addr,

    pub remote_port: u16,

    pub wire_bind: SocketAddr,

    pub wire_peer: SocketAddr,

    pub key: [u8; 32],

    pub seconds: u64,

    pub stun: StunCfg,

    pub port_band: Option<(u16, u16)>,
    pub catch_all_port: Option<u16>,

    pub advertised_port: Option<u16>,

    pub stun_advertise: Option<SocketAddr>,

    pub mode: Option<TunnelMode>,

    pub auth_stage: AuthStage,

    pub rekey_hook: Option<RekeyHook>,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            local_ps3: Ipv4Addr::UNSPECIFIED,
            remote_pc: Ipv4Addr::UNSPECIFIED,
            remote_ps3: Ipv4Addr::UNSPECIFIED,
            remote_port: 0,
            wire_bind: SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 27050),
            wire_peer: SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 27050),
            key: [0u8; 32],
            seconds: 30,
            stun: StunCfg::default(),
            port_band: None,
            catch_all_port: None,
            advertised_port: None,
            stun_advertise: None,
            mode: None,
            auth_stage: AuthStage::Preshared,
            rekey_hook: None,
        }
    }
}

impl TunnelConfig {

    fn listen_set(&self) -> Vec<u16> {
        let mut ports = vec![self.remote_port];
        if let Some((a, b)) = self.port_band {
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            for p in lo..=hi {
                if ports.len() >= MAX_BAND_SOCKETS {
                    break;
                }
                if p != self.remote_port {
                    ports.push(p);
                }
            }
        }
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}

#[derive(Default)]
pub(crate) struct AliasTable {
    sockets: Mutex<HashMap<u16, Arc<UdpSocket>>>,
    routes: Mutex<HashMap<u16, u16>>,
}

impl AliasTable {
    pub(crate) fn insert(&self, port: u16, socket: Arc<UdpSocket>) {
        self.sockets.lock().unwrap().insert(port, socket);
    }

    pub(crate) fn get(&self, port: u16) -> Option<Arc<UdpSocket>> {
        self.sockets.lock().unwrap().get(&port).cloned()
    }

    fn learn(&self, console_src: u16, alias_port: u16) {
        let mut routes = self.routes.lock().unwrap();
        if routes.get(&console_src) != Some(&alias_port) {
            routes.insert(console_src, alias_port);
        }
    }

    fn route_socket(&self, console_src: u16, primary: u16) -> Option<Arc<UdpSocket>> {
        let port = {
            let routes = self.routes.lock().unwrap();
            *routes.get(&console_src).unwrap_or(&primary)
        };
        self.get(port).or_else(|| self.get(primary))
    }

    pub(crate) fn bind_on_demand(
        &self,
        port: u16,
        alias_ip: Ipv4Addr,
        dyn_opened: &AtomicUsize,
        max_dynamic: usize,
    ) -> io::Result<Option<Arc<UdpSocket>>> {
        if let Some(s) = self.get(port) {
            return Ok(Some(s));
        }
        if dyn_opened.load(Ordering::Relaxed) >= max_dynamic {
            return Ok(None);
        }
        match bind_udp_reuse(SocketAddrV4::new(alias_ip, port)) {
            Ok(s) => {
                let s = Arc::new(s);
                self.insert(port, s.clone());
                dyn_opened.fetch_add(1, Ordering::Relaxed);
                event("tunnel_dynamic_bound", json!({ "port": port, "path": "inbound" }));
                Ok(Some(s))
            }
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                event("tunnel_port_busy", json!({ "port": port, "path": "inbound" }));
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

pub(crate) fn alias_addr(ip: Ipv4Addr, port: u16) -> SocketAddr {
    SocketAddr::new(std::net::IpAddr::V4(ip), port)
}

pub struct Ps3Tunnel {
    stop: Arc<AtomicBool>,
    shared: Option<Arc<TunnelShared>>,
    mode: TunnelMode,
}

pub(crate) struct TunnelShared {
    pub stop: Arc<AtomicBool>,
    pub table: Arc<AliasTable>,
    pub wire: Arc<UdpSocket>,
    pub wire_peer: WirePeer,
    pub announced_endpoint: Arc<Mutex<Option<SocketAddr>>>,
    pub dyn_opened: Arc<AtomicUsize>,
    pub local_ps3: Ipv4Addr,
    pub remote_ps3: Ipv4Addr,
    pub key: [u8; 32],
    pub relay_allocations: bool,

    pub pending: Mutex<HashMap<u16, VecDeque<PendingFrame>>>,

    pub txid_routes: Mutex<HashMap<[u8; 16], (SocketAddr, u16)>>,

    pub mode: TunnelMode,

    pub auth_stage: AuthStage,
    pub rekey_hook: Option<RekeyHook>,
}

impl TunnelShared {

    pub fn admits_console_source(&self, src: SocketAddr) -> bool {
        match self.mode {
            TunnelMode::ConsoleInternet | TunnelMode::ConsoleLan => {
                src.ip() == std::net::IpAddr::V4(self.local_ps3)
            }
            TunnelMode::PcInternet => match src.ip() {
                std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
                _ => false,
            },
        }
    }
}

fn park_frame(shared: &Arc<TunnelShared>, port: u16, payload: &[u8]) {
    let mut pending = shared.pending.lock().unwrap();
    let q = pending.entry(port).or_default();
    if q.len() >= MAX_PENDING_PER_PORT {
        q.pop_front();
    }
    q.push_back(PendingFrame { payload: payload.to_vec(), received: Instant::now() });
}

fn flush_pending(shared: &Arc<TunnelShared>, local_ps3: Ipv4Addr, port: u16) {
    let mut parked: Vec<Vec<u8>> = Vec::new();
    {
        let mut pending = shared.pending.lock().unwrap();
        if let Some(q) = pending.get_mut(&port) {
            let now = Instant::now();

            q.retain(|f| now.duration_since(f.received) < PENDING_TTL);
            parked = q.drain(..).map(|f| f.payload).collect();
        }
    }
    if parked.is_empty() {
        return;
    }
    match shared.table.get(port) { Some(sock) => {
        let dst = alias_addr(local_ps3, port);
        for payload in &parked {
            if let Err(e) = sock.send_to(payload, dst) {
                if !transient(&e) {
                    event("tunnel_wire_error", json!({
                        "kind": format!("{:?}", e.kind()), "flush": true,
                    }));
                    break;
                }
            }
        }
        event("tunnel_pending_flushed", json!({ "port": port, "count": parked.len() }));
    } _ => {

        let mut pending = shared.pending.lock().unwrap();
        let q = pending.entry(port).or_default();
        for payload in parked.into_iter().rev() {
            q.push_front(PendingFrame { payload, received: Instant::now() });
        }
    }}
}

impl TunnelShared {

    pub fn allocate_relay_fn(self: &Arc<Self>)
    -> Arc<dyn Fn(SocketAddrV4) -> Option<SocketAddrV4> + Send + Sync> {
        let s = Arc::clone(self);
        Arc::new(move |_requester| {
            let env = Envelope::modern(s.key);
            acquire_relay_port(&s, &env)
            .map(|p| SocketAddrV4::new(s.remote_ps3, p))
        })
    }

    pub fn advertise_fn(self: &Arc<Self>)
    -> Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync> {
        let slot = Arc::clone(&self.announced_endpoint);
        Arc::new(move || *slot.lock().unwrap())
    }
}

impl Ps3Tunnel {

    pub fn relay_hooks(&self) -> crate::udp_relay::UdpRelayHooks {
        match &self.shared {
            Some(s) => crate::udp_relay::UdpRelayHooks {
                relay_allocations: s.relay_allocations,
                allocate_relay: Some(s.allocate_relay_fn()),
                stun_advertise: Some(s.advertise_fn()),
            },
            None => Default::default(),
        }
    }

    pub fn spawn(config: TunnelConfig) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(config.seconds.max(1));

        let mode = TunnelConfig::resolve_mode(config.mode, config.wire_peer);
        let lan_mode = mode == TunnelMode::ConsoleLan;
        let pc_mode = mode == TunnelMode::PcInternet;
        event("tunnel_mode_selected", json!({
            "mode": match mode {
                TunnelMode::ConsoleInternet => "console_internet",
                TunnelMode::ConsoleLan => "console_lan",
                TunnelMode::PcInternet => "pc_internet",
            },
            "explicit": config.mode.is_some(),
            "auth_stage": match config.auth_stage {
                AuthStage::Preshared => "preshared",
                AuthStage::Spake2Pending => "spake2_pending",
            },
        }));

        let alias_ip: Ipv4Addr = if pc_mode {
            Ipv4Addr::UNSPECIFIED
        } else {
            config.remote_ps3
        };

        let wire = Arc::new(UdpSocket::bind(config.wire_bind)?);

        let wire_peer: WirePeer = Arc::new(Mutex::new(WirePeerState {
            addr: config.wire_peer,
            configured: config.wire_peer,
        }));

        let table = Arc::new(AliasTable::default());
        let ports = config.listen_set();

        let announced_port = Arc::new(Mutex::new(config.advertised_port.unwrap_or(0)));

        let pmp_reply: Arc<Mutex<Option<[u8; 16]>>> = Arc::new(Mutex::new(None));

        let announced_endpoint: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let pinned_stun = config.stun_advertise;
        if let Some(sa) = pinned_stun {
            *announced_endpoint.lock().unwrap() = Some(sa);
        }
        event("tunnel_stun_advertise_mode", json!({
            "mode": if pinned_stun.is_some() { "pinned" } else { "auto" },
                                                  "value": pinned_stun.map(|s| s.to_string()),
        }));

        let shared = Arc::new(TunnelShared {
            stop: stop.clone(),
                              table: table.clone(),
                              wire: wire.clone(),
                              wire_peer: wire_peer.clone(),
                              announced_endpoint: announced_endpoint.clone(),
                              dyn_opened: Arc::new(AtomicUsize::new(0)),
                              local_ps3: config.local_ps3,
                              remote_ps3: config.remote_ps3,
                              key: config.key,
                              relay_allocations: config.stun.relay_allocations,
                              pending: Mutex::new(HashMap::new()),
                              txid_routes: Mutex::new(HashMap::new()),
                              mode,
                              auth_stage: config.auth_stage,
                              rekey_hook: config.rekey_hook.clone(),
        });

        event("tunnel_wire_listening", json!({
            "wire": config.wire_bind.to_string(),
                                             "peer": config.wire_peer.to_string(),
                                             "remote_ps3": config.remote_ps3.to_string(),
                                             "remote_port": config.remote_port,
                                             "alias_ports": ports.len(),
                                             "announced_port": *announced_port.lock().unwrap(),
                                             "mode": if lan_mode { "console_lan" } else if pc_mode { "pc_internet" } else { "console_internet" },
        }));

        #[cfg(target_os = "linux")]
        if let Some(catch_port) = config.catch_all_port.filter(|_| !pc_mode) {
            let stop = stop.clone();
            let table = table.clone();
            let wire = wire.clone();
            let wire_peer = wire_peer.clone();
            let envelope = Envelope::modern(config.key);
            let local_ps3 = config.local_ps3;
            let remote_ps3 = config.remote_ps3;
            let stun_enabled = config.stun.enabled;
            let shared_h = shared.clone();
            thread::spawn(move || {
                let result = catch_all::serve_until(
                    catch_port,
                    stop.clone(),
                                                    |orig, src, data| {
                                                        handle_dynamic(
                                                            &stop, &table, &wire, &wire_peer, &envelope,
                                                            local_ps3, remote_ps3, stun_enabled,
                                                            &shared_h, orig, src, data,
                                                        );
                                                    },
                );
                if let Err(e) = result {

                    event("tunnel_catchall_failed", json!({
                        "error": e.to_string(),
                                                          "fallback": "port_band",
                    }));
                }
            });
            event("tunnel_catchall_listening", json!({
                "port": catch_port,
                "alias": config.remote_ps3.to_string(),
                                                     "budget": MAX_DYNAMIC_SOCKETS,
            }));
        }

        #[cfg(target_os = "windows")]
        {
            let remote_ps3 = config.remote_ps3;

            if !pc_mode {
            let on_new_flow = crate::win_catch_all::make_on_new_flow(
                shared.clone(),
                                                                     Envelope::modern(config.key),
                                                                     config.local_ps3,
                                                                     config.stun.enabled,
            );
            let shield_ok = match crate::win_catch_all::install_icmp_shield() {
                Ok(()) => true,
                Err(e) => {
                    event("icmp_shield_failed", json!({ "error": e.to_string() }));
                    thread::sleep(Duration::from_secs(3));
                    match crate::win_catch_all::install_icmp_shield() {
                        Ok(()) => {
                            event("icmp_shield_retry_ok", json!({}));
                            true
                        }
                        Err(e2) => {
                            event("icmp_shield_failed_final", json!({
                                "error": e2.to_string(),
                                                                    "consequence": "catch-all sniffer disabled; falling back to port_band only",
                            }));
                            false
                        }
                    }
                }
            };
            if shield_ok {
                let cfg = crate::win_catch_all::SnifferConfig {
                    adapter_ip: adapter_toward(config.local_ps3)?,
                    alias: remote_ps3,
                    protected_ports: config.stun.probe_ports.clone(),
                        band: config.port_band,
                };
                let handle = crate::win_catch_all::spawn_sniffer(cfg, on_new_flow);
                match handle {
                    Ok(_) => {
                        event("tunnel_catchall_listening", json!({
                            "mode": "sniffer",
                            "alias": remote_ps3.to_string(),
                        }));
                    }
                    Err(e) => {
                        event("tunnel_catchall_failed", json!({
                            "error": e.to_string(),
                                                            "fallback": "port_band",
                        }));
                    }
                }
            } else {
                event("tunnel_catchall_failed", json!({
                    "error": "icmp_shield_unavailable",
                    "fallback": "port_band",
                }));
            }
            }
        }

        {
            let stop = stop.clone();
            let table = table.clone();

            let remote_ps3 = config.remote_ps3;
            let alias_ip = alias_ip;
            let lan_mode = lan_mode;
            let local_ps3 = config.local_ps3;
            let key = config.key;
            let stun_enabled = config.stun.enabled;
            let primary = config.remote_port;
            let ports = ports.clone();
            let deadline = if lan_mode {

                Instant::now()
            } else {
                deadline
            };
            let shared_b = shared.clone();
            thread::spawn(move || {
                let mut skipped: HashSet<u16> = HashSet::new();
                let mut announced_start = false;
                loop {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let mut pending = 0usize;
                    for &p in &ports {
                        if skipped.contains(&p) || table.get(p).is_some() {
                            continue;
                        }
                        match bind_udp_reuse(SocketAddrV4::new(alias_ip, p)) {
                            Ok(s) => {
                                let s = Arc::new(s);
                                table.insert(p, s.clone());
                                if p == primary && !announced_start {
                                    announced_start = true;
                                    event("tunnel_started", json!({
                                        "alias": alias_addr(remote_ps3, primary).to_string(),
                                    }));
                                }
                                spawn_console_worker(
                                    shared_b.clone(), Envelope::modern(key),
                                                     local_ps3, stun_enabled, p, s,
                                );
                            }

                            Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => {
                                pending += 1;
                            }

                            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                                event("tunnel_port_busy", json!({"port": p}));
                                skipped.insert(p);
                            }

                            Err(_) => pending += 1,
                        }
                    }

                    if pending == 0 {
                        event("tunnel_band_ready", json!({
                            "ports": ports.len() - skipped.len(),
                        }));
                        return;
                    }
                    if Instant::now() >= deadline {
                        if table.get(primary).is_some() {
                            event("tunnel_band_partial", json!({
                                "bound": ports.len() - skipped.len() - pending,
                                                                "total": ports.len(),
                            }));
                        } else {
                            event("tunnel_alias_absent", json!({
                                "alias": alias_addr(remote_ps3, primary).to_string(),
                            }));
                        }
                        return;
                    }
                    thread::sleep(POLL);
                }
            });
        }

        {
            let wire = wire.clone();
            let wire_peer = wire_peer.clone();
            let envelope = Envelope::modern(config.key);
            let table = table.clone();
            let local_ps3 = config.local_ps3;
            let primary = config.remote_port;
            let shared_h = shared.clone();

            let alias_ip = alias_ip;
            let stun_enabled = config.stun.enabled;
            let shared_worker = shared.clone();

            let pmp_reply: Arc<Mutex<Option<[u8; 16]>>> = Arc::new(Mutex::new(None));

            thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let mut seen_lens: std::collections::HashSet<usize> = std::collections::HashSet::new();
                loop {
                    let (n, from) = match wire.recv_from(&mut buf) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };

                    if (n == 12 || n == 16) && buf[0] == 0 && (buf[1] == 0x80 || buf[1] == 0x81) {
                        let mut snap = [0u8; 16];
                        snap[..n].copy_from_slice(&buf[..n]);
                        *pmp_reply.lock().unwrap() = Some(snap);
                        event("tunnel_nat_pmp_reply_seen", json!({
                            "from": from.to_string(),
                                                                 "opcode": buf[1],
                                                                 "len": n,
                        }));
                        continue;
                    }

                    let plain = match envelope.decode(&buf[..n]) {
                        Ok(p) => p,
                        Err(_) => {
                            let relevant = {
                                let ps = wire_peer.lock().unwrap();
                                from == ps.addr || from == ps.configured
                            };
                            if relevant {
                                event("tunnel_decrypt_rejected", json!({
                                    "from": from.to_string()
                                }));
                            }
                            continue;
                        }
                    };

                    {
                        let mut ps = wire_peer.lock().unwrap();
                        if from != ps.addr {
                            let was = ps.addr;
                            ps.addr = from;
                            event("tunnel_peer_learned", json!({
                                "was": was.to_string(),
                                                            "now": from.to_string()
                            }));
                        }
                    }

                    if plain.is_empty() {
                        event("tunnel_wire_short", json!({ "len": 0 }));
                        continue;
                    }
                    let flag = plain[0];

                    if flag == 1 {

                        event("tunnel_keepalive_in", json!({ "from": from.to_string() }));
                        continue;
                    }

                    if flag == 2 {

                        let reported =
                        String::from_utf8_lossy(&plain[1..]).trim().to_string();
                        let Some((rip, rport)) = parse_announcement(&reported) else {
                            event("tunnel_announce_invalid", json!({
                                "from": from.to_string(),
                                                                "len": reported.len(),
                            }));
                            continue;
                        };
                        let configured = {
                            let ps = wire_peer.lock().unwrap();
                            ps.configured
                        };

                        let matches = configured.ip() == std::net::IpAddr::V4(rip)
                        && rport.is_none_or(|p| p == configured.port());
                        event("tunnel_peer_public", json!({
                            "reported": reported,
                            "observed_from": from.to_string(),
                                                        "configured_matches": matches,
                        }));
                        if !matches {

                            let port = rport.unwrap_or_else(|| configured.port());
                            let corrected =
                            format!("{}:{}", rip, port);
                            event("tunnel_peer_config_stale", json!({
                                "configured": configured.to_string(),
                                                                    "reported": reported,
                                                                    "hint": format!(
                                                                        "Update wire_peer to {corrected} in settings.toml"
                                                                    ),
                            }));
                        }
                        continue;
                    }

                    if flag == 4 {

                        let payload = &plain[1..];
                        let hook_installed = shared_h.rekey_hook.is_some();
                        let accepted = if hook_installed {
                            (shared_h.rekey_hook.as_ref().unwrap())(payload)
                        } else {
                            false
                        };
                        event("tunnel_rekey_reserved", json!({
                            "from": from.to_string(),
                            "len": payload.len(),
                            "hook": hook_installed,
                            "accepted": accepted,
                            "auth_stage": match shared_h.auth_stage {
                                AuthStage::Preshared => "preshared",
                                AuthStage::Spake2Pending => "spake2_pending",
                            },
                        }));
                        continue;
                    }

                    if flag == 3 {

                        if plain.len() < 5 {
                            event("tunnel_wire_short", json!({ "len": plain.len() }));
                            continue;
                        }
                        let dst_port = u16::from_be_bytes([plain[1], plain[2]]);
                        let src_port = u16::from_be_bytes([plain[3], plain[4]]);
                        let payload = &plain[5..];

                        let src_sock: Option<Arc<UdpSocket>> = match table.get(src_port) {
                            Some(s) => Some(s),
                          None => {
                              match table.bind_on_demand(
                                  src_port,
                                  alias_ip,
                                  &shared_h.dyn_opened,
                                  MAX_DYNAMIC_SOCKETS,
                              ) {
                                  Ok(Some(s)) => {

                                      event("tunnel_source_alias_bound", json!({
                                          "src_port": src_port,
                                          "dst_port": dst_port,
                                      }));
                                      spawn_console_worker(
                                          shared_worker.clone(),
                                                           envelope.clone(),
                                                           local_ps3,
                                                           stun_enabled,
                                                           src_port,
                                                           s.clone(),
                                      );
                                      Some(s)
                                  }

                                  Ok(None) | Err(_) => None,
                              }
                          }
                        };

                        let Some(s) = src_sock else {
                            park_frame(&shared_h, src_port, payload);
                            event("tunnel_in_parked", json!({
                                "port": src_port,
                                "dst_port": dst_port,
                                "len": payload.len(),
                                                            "reason": "src_alias_unavailable",
                            }));
                            continue;
                        };

                        if tunnel_stun_is_response(payload) {
                            if let Some(tx) = tunnel_stun_txid(payload) {
                                if let Some((console_src, probed)) =
                                    shared_h.txid_routes.lock().unwrap().get(&tx).copied()
                                    {
                                        let sock =
                                        table.get(probed).unwrap_or_else(|| s.clone());
                                        let _ = sock.send_to(payload, console_src);
                                    }
                            }
                        }

                        if let Err(e) = s.send_to(payload, alias_addr(local_ps3, dst_port)) {
                            if !transient(&e) {
                                event("tunnel_wire_error", json!({
                                    "kind": format!("{:?}", e.kind())
                                }));
                            }
                        }
                        event("tunnel_in", json!({
                            "port": dst_port,
                            "len": payload.len(),
                                                 "src_port": src_port,
                                                 "dst_port": dst_port,
                                                 "txid_routed": false,
                        }));

                        flush_pending(&shared_h, local_ps3, src_port);

                        if seen_lens.insert(plain.len()) {
                            event("tunnel_in_first", json!({
                                "port": dst_port,
                                "src_port": src_port,
                                "len": payload.len(),
                                                           "payload_hex": crate::stun::hex(payload),
                            }));
                        }
                        continue;
                    }

                    if flag != 0 {
                        event("tunnel_wire_flag_unknown", json!({ "flag": flag }));
                        continue;
                    }

                    if plain.len() < 3 {
                        event("tunnel_wire_short", json!({ "len": plain.len() }));
                        continue;
                    }
                    let port = u16::from_be_bytes([plain[1], plain[2]]);
                    let payload = &plain[3..];

                    let routed = table.get(port).or_else(|| table.route_socket(port, primary));

                    let target_sock: Option<Arc<UdpSocket>> = match routed {
                        Some(s) => Some(s),
                          None => match table.bind_on_demand(
                              port,
                              alias_ip,
                              &shared_h.dyn_opened,
                              MAX_DYNAMIC_SOCKETS,
                          ) {
                              Ok(Some(s)) => {

                                  spawn_console_worker(
                                      shared_worker.clone(),
                                                       envelope.clone(),
                                                       local_ps3,
                                                       stun_enabled,
                                                       port,
                                                       s.clone(),
                                  );
                                  Some(s)
                              }
                              Ok(None) => {
                                  park_frame(&shared_h, port, payload);
                                  event("tunnel_in_parked", json!({
                                      "port": port, "len": payload.len(),
                                                                  "reason": "unavailable",
                                  }));
                                  None
                              }
                              Err(e) => {
                                  park_frame(&shared_h, port, payload);
                                  event("tunnel_in_parked", json!({
                                      "port": port, "len": payload.len(),
                                                                  "reason": format!("{:?}", e.kind()),
                                  }));
                                  None
                              }
                          },
                    };

                    if let Some(s) = target_sock {

                        let dst_port = port;
                        let txid_routed = false;
                        if tunnel_stun_is_response(payload) {
                            if let Some(tx) = tunnel_stun_txid(payload) {
                                if let Some((console_src, probed)) = shared_h.txid_routes.lock().unwrap().get(&tx).copied() {

                                    let s = table.get(probed).unwrap_or_else(|| s.clone());
                                    let _ = s.send_to(payload, console_src);
                                }
                            }
                        }
                        if let Err(e) = s.send_to(payload, alias_addr(local_ps3, dst_port)) {
                            if !transient(&e) {
                                event("tunnel_wire_error", json!({
                                    "kind": format!("{:?}", e.kind())
                                }));
                            }
                        }
                        event("tunnel_in", json!({
                            "port": port,
                            "len": payload.len(),
                                                 "dst_port": dst_port,
                                                 "txid_routed": txid_routed,
                        }));
                    }

                    flush_pending(&shared_h, local_ps3, port);

                    if seen_lens.insert(plain.len()) {
                        event("tunnel_in_first", json!({
                            "port": port,
                            "len": payload.len(),
                                                       "payload_hex": crate::stun::hex(payload),
                        }));
                    }
                }
            });
            {

                let shared_j = shared.clone();
                let local_ps3_j = local_ps3;
                thread::spawn(move || {
                    loop {
                        if shared_j.stop.load(Ordering::Relaxed) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(200));
                        let ports: Vec<u16> = {
                            let pending = shared_j.pending.lock().unwrap();
                            pending.keys().copied().collect()
                        };
                        for port in ports {
                            flush_pending(&shared_j, local_ps3_j, port);
                        }
                    }
                });
            }
        }

        {
            let stop = stop.clone();
            let wire = wire.clone();
            let wire_peer = wire_peer.clone();
            let envelope = Envelope::modern(config.key);
            let public_ip: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
            let published = Arc::new(Mutex::new(String::new()));
            let announced_endpoint_ke = announced_endpoint.clone();

            let pinned_stun = config.stun_advertise;

            if !lan_mode {
            {
                let stop = stop.clone();
                let public_ip = public_ip.clone();
                let announced_port = announced_port.clone();
                let wire = wire.clone();
                let pmp_reply = pmp_reply.clone();
                let pinned = config.advertised_port;
                let mut pmp_gw: Option<Ipv4Addr> = None;
                let wire_port: u16 = wire
                .local_addr()
                .map(|a| a.port())
                .unwrap_or(0);
                thread::spawn(move || {
                    let mut first = true;
                    let mut had_any = false;
                    let mut pin_complained = false;
                    loop {
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }

                        let mapped: Option<u16> = match pmp_gw {
                            Some(gw) => {

                                match nat_pmp_request_via_wire(&wire, &pmp_reply, gw, wire_port) {
                                    Some(ext) => Some(ext as u16),
                              None => {
                                  event("tunnel_nat_pmp_renew_lost", json!({
                                      "gateway": gw.to_string(),
                                  }));
                                  pmp_gw = None;
                                  None
                              }
                                }
                            }
                            None => {

                                match nat_pmp_discover(&wire, &pmp_reply) {
                                    Some((gw, ext)) => {
                                        pmp_gw = Some(gw);
                                        Some(ext)
                                    }
                                    None => {
                                        if pinned.is_some() && !pin_complained {
                                            pin_complained = true;
                                            event("tunnel_nat_pmp_pin_unverified", json!({
                                                "pin": pinned,
                                                "reason": "no candidate answered; pin is seed-only and unverified",
                                            }));
                                        }
                                        None
                                    }
                                }
                            }
                        };
                        if let Some(ext) = mapped {
                            adopt_ext(&announced_port, ext, pinned);
                        }

                        match fetch_public_ipv4() {
                            Some(ip) => {
                                let changed = {
                                    let mut slot = public_ip.lock().unwrap();
                                    let ch = first || slot.as_deref() != Some(ip.as_str());
                                    *slot = Some(ip.clone());
                                    ch
                                };
                                if changed {
                                    event("tunnel_public_detected", json!({
                                        "ip": ip,
                                        "changed": !first || had_any,
                                    }));
                                }
                                first = false;
                                had_any = true;
                            }
                            None => {
                                if first {
                                    event("tunnel_public_detect_failed", json!({
                                        "reason": "echo services unreachable; announcements deferred"
                                    }));
                                }
                                first = false;
                            }
                        }
                        thread::sleep(PUBLIC_RECHECK);
                    }
                });
            }
            }

            thread::spawn(move || {
                let mut tick: u32 = 0;
                loop {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let frame: Vec<u8> = if tick % ANNOUNCE_EVERY == 0 {
                        match public_ip.lock().unwrap().clone() {
                            Some(ip) => {
                                let port = *announced_port.lock().unwrap();
                                if port == 0 {

                                    vec![1u8]
                                } else {
                                    let endpoint = format!("{ip}:{port}");
                                    let already = {
                                        let p = published.lock().unwrap();
                                        *p == endpoint
                                    };
                                    if pinned_stun.is_none() {
                                        if let Ok(sa) = endpoint.parse::<SocketAddr>() {
                                            *announced_endpoint_ke.lock().unwrap() = Some(sa);
                                        }
                                    }
                                    if already {
                                        vec![1u8]
                                    } else {
                                        *published.lock().unwrap() = endpoint.clone();
                                        let mut f = vec![2u8];
                                        f.extend_from_slice(endpoint.as_bytes());
                                        f
                                    }
                                }
                            }
                            None => vec![1u8],
                        }
                    } else {
                        vec![1u8]
                    };
                    let target = wire_peer.lock().unwrap().addr;
                    let sealed = envelope.encode(&frame);
                    if let Err(e) = wire.send_to(&sealed, target) {
                        if !transient(&e) {
                            event("tunnel_wire_error", json!({
                                "kind": format!("{:?}", e.kind())
                            }));
                        }
                    }
                    event("tunnel_keepalive_out", json!({ "to": target.to_string() }));
                    tick = tick.wrapping_add(1);
                    thread::sleep(KEEPALIVE);
                }
            });
        }

        if config.stun.enabled && !pc_mode {
            let shared_base = shared.clone();
            let envelope_base = Envelope::modern(config.key);
            let announce_slot = announced_endpoint.clone();
            for &port in &config.stun.probe_ports {
                let stop = stop.clone();

                let remote_ps3 = config.remote_ps3;
                let probe_port = port;
                let deadline = deadline;
                let shared_acq = shared_base.clone();
                let envelope_acq = envelope_base.clone();
                let announced_endpoint = announce_slot.clone();
                thread::spawn(move || {
                    let socket = loop {
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                        match bind_udp_reuse(SocketAddrV4::new(remote_ps3, probe_port)) {
                            Ok(s) => break s,
                              Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => {
                                  if Instant::now() >= deadline {
                                      return;
                                  }
                                  thread::sleep(POLL);
                              }

                              Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                                  event("tunnel_probe_port_busy", json!({
                                      "probe_port": probe_port,
                                      "error": e.to_string(),
                                  }));
                                  return;
                              }
                              Err(e) => {
                                  event("tunnel_probe_bind_failed", json!({
                                      "probe_port": probe_port,
                                      "error": e.to_string(),
                                  }));
                                  return;
                              }
                        }
                    };

                    event("tunnel_stun_listening", json!({
                        "probe_port": probe_port,
                    }));

                    let mut buf = [0u8; 65536];
                    loop {
                        if stop.load(Ordering::Relaxed) {
                            return;
                        }
                        match socket.recv_from(&mut buf) {
                            Ok((n, from)) => {

                                if !shared_acq.admits_console_source(from) {
                                    event("tunnel_probe_source_rejected", json!({
                                        "probe_port": probe_port,
                                        "from": from.to_string(),
                                    }));
                                    continue;
                                }
                                if n > MAX_PAYLOAD {
                                    continue;
                                }

                                shared_acq.table.learn(from.port(), probe_port);

                                let mut forward = true;
                                match stun_classify(&buf[..n]) {
                                    StunKind::BindingRequest => {
                                        let advertised = announced_endpoint
                                        .lock().unwrap().unwrap_or(from);
                                        match send_stun_response_advertised(&socket, from, &buf[..n], advertised) {
                                            Ok(resp) => {
                                                event("tunnel_stun_answered", json!({
                                                    "probe_port": probe_port,
                                                    "from": from.to_string(),
                                                                                    "advertised": advertised.to_string(),
                                                                                    "resp_hex": hex(&resp),
                                                                                    "signed": false,
                                                }));
                                            }
                                            Err(_) => {}
                                        }
                                    }
                                    StunKind::Other(0x0003) if shared_acq.relay_allocations => {
                                        let relay_port = match acquire_relay_port(&shared_acq, &envelope_acq) {
                                            Some(p) => p,
                              None => {
                                  event("tunnel_relay_exhausted", json!({
                                      "from": from.to_string(),
                                                                        "probe_port": probe_port,
                                  }));
                                  continue;
                              }
                                        };
                                        let relayed = SocketAddrV4::new(remote_ps3, relay_port);
                                        let requester = match from { SocketAddr::V4(v4) => v4, SocketAddr::V6(_) => continue };
                                        match build_allocate_success(&buf[..n], requester, relayed) {
                                            Some(resp) => match socket.send_to(&resp, from) {
                                                Ok(_) => event("tunnel_relay_allocated", json!({
                                                    "from": from.to_string(),
                                                                                               "probe_port": probe_port,
                                                                                               "relayed": relayed.to_string(),
                                                                                               "dynamic": true,
                                                })),
                                                Err(e) if !transient(&e) => event("tunnel_relay_error", json!({
                                                    "kind": format!("{:?}", e.kind()),
                                                                                                              "probe_port": probe_port,
                                                                                                              "dynamic": true,
                                                })),
                                                Err(_) => {}
                                            },
                                            None => event("tunnel_relay_error", json!({
                                                "kind": "request_shorter_than_header",
                                                "probe_port": probe_port,
                                                "dynamic": true,
                                            })),
                                        }
                                        forward = false;
                                    }
                                    StunKind::Other(msg_type) => {
                                        if msg_type == 0x0101 {

                                            event("tunnel_stun_success", json!({
                                                "probe_port": probe_port,
                                                "from": from.to_string(),
                                                                               "len": n,
                                                                               "signed": stun_attr(&buf[..n], 0x0008).is_some(),
                                                                               "hex": hex(&buf[..n]),
                                            }));
                                        } else if msg_type == 0x0111 && note_stun_error(&buf[..n], probe_port) {

                                            continue;
                                        }
                                        event("tunnel_stun_other", json!({
                                            "type": format!("{msg_type:#06x}"),
                                                                         "len": n,
                                                                         "probe_port": probe_port,
                                        }));
                                    }
                                    StunKind::NotStun => {}
                                }

                                if forward {

                                    let frame = wire_data_frame(probe_port, from.port(), &buf[..n]);
                                    let sealed = envelope_acq.encode(&frame);
                                    let target = shared_acq.wire_peer.lock().unwrap().addr;
                                    if let Err(e) = shared_acq.wire.send_to(&sealed, target) {
                                        if !transient(&e) {
                                            event("tunnel_wire_error", json!({
                                                "kind": format!("{:?}", e.kind()),
                                                                             "probe_port": probe_port,
                                            }));
                                            return;
                                        }
                                    }
                                    event("tunnel_out", json!({
                                        "bytes": n,
                                        "src_port": from.port(),
                                                              "probe_port": probe_port,
                                    }));
                                }
                            }
                            Err(e) if transient(&e) => {}
                            Err(_) => return,
                        }
                    }
                });
            }
        }
        Ok(Self { stop, shared: Some(shared), mode })
    }

    pub fn mode(&self) -> TunnelMode {
        self.mode
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(target_os = "windows")]
        let _ = crate::win_catch_all::remove_icmp_shield();
    }
}

impl Drop for Ps3Tunnel {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn adapter_toward(target: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let probe = UdpSocket::bind("0.0.0.0:0")?;
    probe.connect(alias_addr(target, 9))?;
    match probe.local_addr()? {
        SocketAddr::V4(v4) => Ok(*v4.ip()),
        _ => Err(bad("tunnel_adapter_ip")),
    }
}

fn tunnel_stun_txid(buf: &[u8]) -> Option<[u8; 16]> {
    if buf.len() < 20 { return None; }
    let mut tx = [0u8; 16];
    tx.copy_from_slice(&buf[4..20]);
    Some(tx)
}

fn tunnel_stun_is_response(buf: &[u8]) -> bool {
    buf.len() >= 2 && (u16::from_be_bytes([buf[0], buf[1]]) & 0x0100) != 0
}

fn tunnel_remember_request(shared: &TunnelShared, payload: &[u8], console_src: SocketAddr, probed_port: u16) {
    if !tunnel_stun_is_response(payload) {
        if let Some(tx) = tunnel_stun_txid(payload) {
            let mut routes = shared.txid_routes.lock().unwrap();
            routes.insert(tx, (console_src, probed_port));
            if routes.len() > 4096 { routes.clear(); }
        }
    }
}

fn dual_port_frames() -> bool {
    use std::sync::OnceLock;
    static MODE: OnceLock<bool> = OnceLock::new();
    *MODE.get_or_init(|| std::env::var_os("P2_LEGACY_FRAMES").is_none())
}

fn wire_data_frame(dst_port: u16, src_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(5 + payload.len());
    if dual_port_frames() {
        f.push(3u8);
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&src_port.to_be_bytes());
    } else {
        f.push(0u8);
        f.extend_from_slice(&dst_port.to_be_bytes());
    }
    f.extend_from_slice(payload);
    f
}

pub(crate) fn spawn_console_worker(
    shared: Arc<TunnelShared>,
    envelope: Envelope,
    _local_ps3: Ipv4Addr,

    stun_enabled: bool,
    port: u16,
    socket: Arc<UdpSocket>,
) {
    thread::spawn(move || {
        let mut buf = [0u8; 65536];
        loop {
            if shared.stop.load(Ordering::Relaxed) {
                return;
            }
            match socket.recv_from(&mut buf) {
                Ok((n, from)) => {

                    if !shared.admits_console_source(from) {
                        event("tunnel_flow_rejected", json!({
                            "from": from.to_string(),
                                                            "alias_port": port,
                        }));
                        continue;
                    }
                    if n > MAX_PAYLOAD {
                        continue;
                    }

                    shared.table.learn(from.port(), port);

                    if stun_enabled {
                        match stun_classify(&buf[..n]) {
                            StunKind::BindingRequest => {
                                event("tunnel_check_forwarded_only", json!({
                                    "from": from.to_string(),
                                                                           "alias_port": port,
                                }));
                            }
                            StunKind::Other(msg_type) => {
                                event("tunnel_stun_other", json!({
                                    "type": format!("{:#06x}", msg_type),
                                                                 "len": n,
                                                                 "alias_port": port,
                                }));
                            }
                            StunKind::NotStun => {}
                        }
                    }

                    tunnel_remember_request(&shared, &buf[..n], from, port);

                    let frame = wire_data_frame(port, from.port(), &buf[..n]);
                    let sealed = envelope.encode(&frame);
                    let target = shared.wire_peer.lock().unwrap().addr;
                    if let Err(e) = shared.wire.send_to(&sealed, target) {
                        if !transient(&e) {
                            event("tunnel_wire_error", json!({
                                "kind": format!("{:?}", e.kind())
                            }));
                            return;
                        }
                    }
                    event("tunnel_out", json!({
                        "bytes": n,
                        "src_port": from.port(),
                                              "alias_port": port,
                    }));
                }
                Err(e) if transient(&e) => {}
                Err(_) => return,
            }
        }
    });
}

fn acquire_relay_port(
    shared: &Arc<TunnelShared>,
    envelope: &Envelope,
) -> Option<u16> {
    use std::sync::atomic::Ordering;
    if shared.stop.load(Ordering::Relaxed) { return None; }

    let mut port: u16 = 63000;
    for _ in 0..2000 {
        if shared.table.get(port).is_some() { port = port.wrapping_add(1); continue; }
        shared.dyn_opened.fetch_add(1, Ordering::Relaxed);
        match bind_udp_reuse(SocketAddrV4::new(shared.remote_ps3, port)) {
            Ok(s) => {
                let s = Arc::new(s);
                shared.table.insert(port, s.clone());
                shared.dyn_opened.fetch_add(1, Ordering::Relaxed);
                event("tunnel_dynamic_bound", json!({ "port": port, "purpose": "relay" }));
                spawn_console_worker(
                    Arc::clone(shared), envelope.clone(),
                                     shared.local_ps3, true, port, s,
                );
                return Some(port);
            }
            Err(_) => { port = port.wrapping_add(1); }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn handle_dynamic(
    stop: &Arc<AtomicBool>,
    table: &Arc<AliasTable>,
    wire: &Arc<UdpSocket>,
    wire_peer: &WirePeer,
    envelope: &Envelope,
    local_ps3: Ipv4Addr,

    remote_ps3: Ipv4Addr,
    stun_enabled: bool,
    shared: &Arc<TunnelShared>,
    orig: SocketAddrV4,
    src: SocketAddrV4,
    data: &[u8],
) {
    use std::sync::atomic::Ordering;

    if stop.load(Ordering::Relaxed) {
        return;
    }

    if !shared.admits_console_source(SocketAddr::V4(src)) {
        event("tunnel_flow_rejected", json!({
            "from": src.to_string(),
                                            "alias_port": orig.port(),
                                            "path": "catchall",
        }));
        return;
    }
    if data.len() > MAX_PAYLOAD {
        event("tunnel_dynamic_dropped", json!({
            "port": orig.port(), "reason": "oversize", "len": data.len(),
        }));
        return;
    }

    let port = orig.port();

    let sock = match table.get(port) {
        Some(s) => s,
        None => {
            if shared.dyn_opened.load(Ordering::Relaxed) >= MAX_DYNAMIC_SOCKETS {
                event("tunnel_dynamic_exhausted", json!({
                    "port": port, "budget": MAX_DYNAMIC_SOCKETS,
                }));
                return;
            }
            match bind_udp_reuse(SocketAddrV4::new(
                if shared.mode == TunnelMode::PcInternet { Ipv4Addr::UNSPECIFIED } else { remote_ps3 },
                port,
            )) {                Ok(s) => {
                    let s = Arc::new(s);
                    table.insert(port, s.clone());
                    shared.dyn_opened.fetch_add(1, Ordering::Relaxed);
                    event("tunnel_dynamic_bound", json!({ "port": port }));
                    spawn_console_worker(
                        shared.clone(), envelope.clone(),
                                         local_ps3, stun_enabled, port, s.clone(),
                    );
                    s
                }
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    event("tunnel_port_busy", json!({ "port": port }));
                    return;
                }
                Err(e) => {
                    event("tunnel_dynamic_dropped", json!({
                        "port": port,
                        "reason": format!("{:?}", e.kind()),
                    }));
                    return;
                }
            }
        }
    };

    table.learn(src.port(), port);

    let local = sock.local_addr().map(|a| a.to_string()).unwrap_or_default();

    if stun_enabled {
        match stun_classify(data) {
            StunKind::BindingRequest => {
                event("tunnel_check_forwarded_only", json!({
                    "from": SocketAddr::V4(src).to_string(),
                                                           "alias_port": port,
                                                           "dynamic": true,
                                                           "local": local,
                }));
            }
            StunKind::Other(msg_type) => {
                event("tunnel_stun_other", json!({
                    "type": format!("{:#06x}", msg_type),
                                                 "len": data.len(),
                                                 "alias_port": port,
                }));
            }
            StunKind::NotStun => {}
        }
    }

    tunnel_remember_request(shared, data, SocketAddr::V4(src), port);

    let frame = wire_data_frame(port, src.port(), data);
    let target = wire_peer.lock().unwrap().addr;
    let sealed = envelope.encode(&frame);
    if let Err(e) = wire.send_to(&sealed, target) {
        if !transient(&e) {
            event("tunnel_wire_error", json!({
                "kind": format!("{:?}", e.kind())
            }));
            return;
        }
    }
    event("tunnel_out", json!({
        "bytes": data.len(),
                              "src_port": src.port(),
                              "alias_port": port,
                              "dynamic": true,
    }));
}

fn stun_error_code(data: &[u8]) -> Option<u16> {
    if data.len() < 20 {
        return None;
    }
    let mut off = 20;
    while off + 4 <= data.len() {
        let at = u16::from_be_bytes([data[off], data[off + 1]]);
        let alen = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        if at == 0x0009 && off + 8 <= data.len() {

            return Some(u16::from_be_bytes([data[off + 6], data[off + 7]]));
        }
        off += 4 + ((alen + 3) & !3);
    }
    None
}

pub(crate) fn note_stun_error(data: &[u8], alias_port: u16) -> bool {
    let Some(code) = stun_error_code(data) else {
        return false;
    };
    let n = STUN_REJECTS.fetch_add(1, Ordering::Relaxed) + 1;
    if n == 1 || n % 20 == 0 {
        event("tunnel_stun_rejected", json!({
            "code": code,
            "count": n,
            "alias_port": alias_port,
            "hint": if code == 430 {
                "peer session credential expired — restart the GAME on both consoles before retrying"
            } else { "" },
        }));
    }
    if code == 430 && STUN_DROP_REJECTS.load(Ordering::Relaxed) {
        event("tunnel_stun_reject_dropped", json!({ "code": code, "count": n }));
        return true;
    }
    false
}

fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
             io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::WouldBlock
    )
}

#[allow(dead_code)]
fn unused_marker() -> io::Error {
    bad("tunnel_internal")
}

#[cfg(test)]
mod rev10_tests {
    use super::*;

    fn cfg() -> TunnelConfig {
        TunnelConfig::default()
    }

    #[test]
    fn auto_mode_resolves_lan_when_peer_private() {
        let peer = "192.168.0.24:27050".parse::<SocketAddr>().unwrap();
        assert_eq!(
            TunnelConfig::resolve_mode(None, peer),
            TunnelMode::ConsoleLan
        );
    }

    #[test]
    fn auto_mode_resolves_internet_when_peer_public() {
        let peer = "203.0.113.77:27050".parse::<SocketAddr>().unwrap();
        assert_eq!(
            TunnelConfig::resolve_mode(None, peer),
            TunnelMode::ConsoleInternet
        );
    }

    #[test]
    fn explicit_mode_always_wins() {

        let peer = "192.168.0.24:27050".parse::<SocketAddr>().unwrap();
        assert_eq!(
            TunnelConfig::resolve_mode(Some(TunnelMode::PcInternet), peer),
            TunnelMode::PcInternet
        );
    }

    #[test]
    fn wildcard_aliases_only_for_pc_mode() {
        let mut c = cfg();
        c.mode = Some(TunnelMode::ConsoleInternet);
        assert!(!c.wildcard_aliases());
        assert!(c.internet_facing());

        c.mode = Some(TunnelMode::ConsoleLan);
        assert!(!c.wildcard_aliases());
        assert!(!c.internet_facing());

        c.mode = Some(TunnelMode::PcInternet);
        assert!(c.wildcard_aliases());
        assert!(c.internet_facing());
    }

    #[test]
    fn console_source_rule_strict_in_console_modes() {
        let mut s = tunnel_shared_for_test(TunnelMode::ConsoleInternet);
        let console: SocketAddr = "192.168.0.242:59900".parse().unwrap();
        assert!(s.admits_console_source(console));
        let stranger: SocketAddr = "10.9.9.9:59900".parse().unwrap();
        assert!(!s.admits_console_source(stranger));

        s.mode = TunnelMode::ConsoleLan;
        assert!(s.admits_console_source(console));
        assert!(!s.admits_console_source(stranger));
    }

    #[test]
    fn console_source_rule_widened_for_pc_mode() {
        let s = tunnel_shared_for_test(TunnelMode::PcInternet);
        let local_app: SocketAddr = "10.0.0.24:40000".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        assert!(s.admits_console_source(local_app));
        assert!(s.admits_console_source(loopback));
        let internet: SocketAddr = "203.0.113.77:40000".parse().unwrap();
        assert!(!s.admits_console_source(internet));
    }

    fn tunnel_shared_for_test(mode: TunnelMode) -> TunnelShared {
        TunnelShared {
            stop: Arc::new(AtomicBool::new(false)),
            table: Arc::new(AliasTable::default()),
            wire: Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap()),
            wire_peer: Arc::new(Mutex::new(WirePeerState {
                addr: "127.0.0.1:27050".parse().unwrap(),
                configured: "127.0.0.1:27050".parse().unwrap(),
            })),
            announced_endpoint: Arc::new(Mutex::new(None)),
            dyn_opened: Arc::new(AtomicUsize::new(0)),
            local_ps3: "192.168.0.242".parse().unwrap(),
            remote_ps3: "10.0.0.182".parse().unwrap(),
            key: [0u8; 32],
            relay_allocations: false,
            pending: Mutex::new(HashMap::new()),
            txid_routes: Mutex::new(HashMap::new()),
            mode,
            auth_stage: AuthStage::Preshared,
            rekey_hook: None,
        }
    }

    #[test]
    fn announcement_parser_still_accepts_both_shapes() {
        let (ip, port) = parse_announcement("203.0.113.77:27050").unwrap();
        assert_eq!(ip.to_string(), "203.0.113.77");
        assert_eq!(port, Some(27050));
        let (ip2, port2) = parse_announcement("203.0.113.77").unwrap();
        assert_eq!(ip2.to_string(), "203.0.113.77");
        assert_eq!(port2, None);
    }

    #[test]
    fn defaults_preserve_legacy_shape() {
        let c = cfg();
        assert_eq!(c.auth_stage, AuthStage::Preshared);
        assert!(c.rekey_hook.is_none());
        assert!(c.mode.is_none());
        assert_eq!(c.seconds, 30);
    }
}
