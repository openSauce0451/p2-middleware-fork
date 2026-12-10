use crate::bad;
use crate::gateway::event;
use crate::legacy_cm::LEGACY_CM;
use crate::stun::{
    hex, send_stun_response_advertised, stun_classify, StunKind,
};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use std::os::unix::io::FromRawFd;

const MAX_DATAGRAM: usize = 65_535;
const RECV_TIMEOUT: Duration = Duration::from_millis(250);
const BIND_RETRY: Duration = Duration::from_secs(1);
const FLOW_IDLE: Duration = Duration::from_secs(75);

const PUBLIC_IP_TTL: Duration = Duration::from_secs(120);

const TRANSLATE_CACHE_TTL: Duration = Duration::from_secs(30);

#[cfg(target_os = "linux")]
pub(crate) fn bind_udp_reuse(addr: SocketAddrV4) -> io::Result<UdpSocket> {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let one: libc::c_int = 1;
        let ptr = &one as *const libc::c_int as *const libc::c_void;
        let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, ptr, len) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = addr.port().to_be();

        sa.sin_addr.s_addr = u32::from_ne_bytes(addr.ip().octets());
        let sa_ptr = &sa as *const libc::sockaddr_in as *const libc::sockaddr;
        if libc::bind(
            fd,
            sa_ptr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) < 0
        {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(UdpSocket::from_raw_fd(fd))
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn bind_udp_reuse(addr: SocketAddrV4) -> io::Result<UdpSocket> {
    win_bind_udp(addr, 0x0004  )
}

#[cfg(target_os = "windows")]
fn win_bind_udp(addr: SocketAddrV4, sockopt: i32) -> io::Result<UdpSocket> {
    use std::os::windows::io::FromRawSocket;

    type SOCKET = usize;
    const AF_INET: i32 = 2;
    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_UDP: i32 = 17;
    const SOL_SOCKET: i32 = 0xFFFF;
    const INVALID_SOCKET: SOCKET = usize::MAX;
    const SOCKET_ERROR: i32 = -1;

    #[repr(C)]
    struct SockaddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn socket(af: i32, kind: i32, protocol: i32) -> SOCKET;
        fn setsockopt(s: SOCKET, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn bind(s: SOCKET, addr: *const SockaddrIn, len: i32) -> i32;
        fn closesocket(s: SOCKET) -> i32;
    }

    crate::win_catch_all::ensure_wsa()?;

    unsafe {
        let s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if s == INVALID_SOCKET {
            return Err(io::Error::last_os_error());
        }

        let one: i32 = 1;
        if setsockopt(
            s,
            SOL_SOCKET,
            sockopt,
            &one as *const i32 as *const u8,
            std::mem::size_of::<i32>() as i32,
        ) == SOCKET_ERROR
        {
            let e = io::Error::last_os_error();
            closesocket(s);
            return Err(e);
        }

        let mut sa: SockaddrIn = std::mem::zeroed();
        sa.sin_family = AF_INET as u16;
        sa.sin_port = addr.port().to_be();
        sa.sin_addr = u32::from(*addr.ip()).to_be();

        if bind(s, &sa, std::mem::size_of::<SockaddrIn>() as i32) == SOCKET_ERROR {
            let e = io::Error::last_os_error();
            closesocket(s);
            return Err(e);
        }

        Ok(UdpSocket::from_raw_socket(s as u64))
    }
}

fn stun_txid(buf: &[u8]) -> Option<[u8; 16]> {
    if buf.len() < 20 { return None; }
    let mut tx = [0u8; 16];
    tx.copy_from_slice(&buf[4..20]);
    Some(tx)
}

fn remember_txid(shared: &Arc<Shared>, buf: &[u8], console: SocketAddr) {
    if let Some(tx) = stun_txid(buf) {
        let mut routes = shared.txid_routes.lock().unwrap();
        routes.insert(tx, console);

        if routes.len() > 4096 {
            routes.clear();
        }
    }
}

fn tag_stun_error(payload: &[u8]) {
    if payload.len() < 2 {
        return;
    }
    let t = u16::from_be_bytes([payload[0], payload[1]]);
    let kind = match t {
        0x0003 => Some("allocate_error"),
        0x0111 => Some("binding_error"),
        _ => None,
    };
    if let Some(kind) = kind {
        event("stun_upstream_error_seen", json!({
            "kind": kind,
            "msg_type": format!("0x{t:04x}"),
            "len": payload.len(),
            "head_hex": hex(&payload[..payload.len().min(8)]),
        }));
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub(crate) fn bind_udp_reuse(addr: SocketAddrV4) -> io::Result<UdpSocket> {
    UdpSocket::bind(SocketAddr::V4(addr))
}

#[derive(Default)]
pub struct UdpRelayHooks {
    pub relay_allocations: bool,
    pub allocate_relay: Option<Arc<dyn Fn(SocketAddrV4) -> Option<SocketAddrV4> + Send + Sync>>,
    pub stun_advertise: Option<Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync>>,
}

pub struct UdpRelayConfig {
    pub peer: Ipv4Addr,
    pub upstream: SocketAddr,
    pub ports: Vec<u16>,
    pub seconds: u64,
    pub max_flows: usize,
    pub stun_ports: Vec<u16>,
    pub stun_wildcard: bool,
    pub hooks: UdpRelayHooks,
}

struct Flow {
    local: SocketAddrV4,
    ps3: SocketAddr,
    dst: SocketAddr,
    upstream: UdpSocket,
    reply: Arc<UdpSocket>,
    alive: Arc<AtomicBool>,
    last_used: Mutex<Instant>,
    packets_up: AtomicUsize,
    packets_down: AtomicUsize,
}

struct Shared {
    config: UdpRelayConfig,
    deadline: Instant,
    stop: AtomicBool,
    flows: Mutex<Vec<Arc<Flow>>>,

    pub txid_routes: Mutex<HashMap<[u8; 16], SocketAddr>>,

    translate_cache: Mutex<Option<(SocketAddr, Instant)>>,

    local_allocate_attempts: Mutex<HashMap<[u8; 16], u32>>,

    local_allocate_demoted: AtomicBool,

    pub public_ip: Mutex<Option<(Ipv4Addr, Instant)>>,

    stun_binds_ok: AtomicUsize,
    stun_binds_failed: AtomicUsize,

    relay_binds_ok: AtomicUsize,
    opened_total: AtomicUsize,
    rejected: AtomicUsize,
    relayed_up: AtomicUsize,
    relayed_down: AtomicUsize,
    hooks: Mutex<UdpRelayHooks>,
}

impl Shared {
    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed) || Instant::now() >= self.deadline
    }
}

pub struct UdpRelay {
    shared: Arc<Shared>,
}

impl UdpRelay {
    pub fn set_hooks(&self, hooks: UdpRelayHooks) {
        let _ = self.shared.hooks.lock().map(|mut h| *h = hooks);
    }

    pub fn spawn(mut config: UdpRelayConfig) -> io::Result<Self> {

        if config.ports.is_empty() {
            return Err(bad("udp_ports_or_catchall_required"));
        }
        if config.stun_ports.is_empty() {
            return Err(bad("udp_stun_ports_empty"));
        }
        if config.max_flows == 0 {
            return Err(bad("udp_flow_budget"));
        }
        if config.seconds == 0 {
            return Err(bad("udp_session_seconds"));
        }

        let deadline = Instant::now() + Duration::from_secs(config.seconds);

        let hooks = std::mem::take(&mut config.hooks);

        let shared = Arc::new(Shared {
            relay_binds_ok: AtomicUsize::new(0),
            relayed_up: AtomicUsize::new(0),
                              relayed_down: AtomicUsize::new(0),
                              rejected: AtomicUsize::new(0),
                              opened_total: AtomicUsize::new(0),
                              stun_binds_ok: AtomicUsize::new(0),
                              stun_binds_failed: AtomicUsize::new(0),
                              flows: Mutex::new(Vec::new()),
                              txid_routes: Mutex::new(HashMap::new()),
                              translate_cache: Mutex::new(None),
                              local_allocate_attempts: Mutex::new(HashMap::new()),
                              local_allocate_demoted: AtomicBool::new(false),
                              public_ip: Mutex::new(None),
                              stop: AtomicBool::new(false),
                              config,
                              deadline,
                              hooks: Mutex::new(hooks),
        });

        event(
            "udp_relay_started",
            json!({
                "addresses": LEGACY_CM.len(),
                  "ports": shared.config.ports,
                  "stun_ports": shared.config.stun_ports,
                  "upstream": shared.config.upstream.to_string(),
                  "peer": shared.config.peer.to_string(),
                  "seconds": shared.config.seconds,
                  "max_flows": shared.config.max_flows,
            }),
        );

        {
            let shared = shared.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(2));
                let ok = shared.stun_binds_ok.load(Ordering::Relaxed);
                let failed = shared.stun_binds_failed.load(Ordering::Relaxed);
                let relay_ok = shared.relay_binds_ok.load(Ordering::Relaxed);
                event("udp_stun_listeners_ready", json!({
                    "binds_ok": ok,
                    "binds_failed": failed,
                    "stun_ports": shared.config.stun_ports,
                    "addresses": LEGACY_CM.len(),
                    "wildcard": shared.config.stun_wildcard,

                    "relay_binds_ok": relay_ok,
                }));
            });
        }
        let mut claimed: HashSet<(Ipv4Addr, u16)> = HashSet::new();

        for addr in LEGACY_CM {
            for port in shared.config.ports.clone() {
                let shared = shared.clone();
                thread::spawn(move || listener_thread(shared, addr, port));
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            if shared.config.stun_wildcard {
                for port in shared.config.stun_ports.clone() {

                    claimed.insert((Ipv4Addr::UNSPECIFIED, port));
                    let shared = shared.clone();
                    thread::spawn(move || {
                        stun_listener_thread(shared, Ipv4Addr::UNSPECIFIED, port)
                    });
                }
            }
        }

        #[cfg(target_os = "windows")]
        {

            for port in shared.config.stun_ports.clone() {
                for addr in LEGACY_CM {
                    let bind_addr = SocketAddrV4::new(addr, port);
                    let first = match bind_udp_reuse(bind_addr) {
                        Ok(s) => {
                            let _ = s.set_read_timeout(Some(RECV_TIMEOUT));

                            shared.stun_binds_ok.fetch_add(1, Ordering::Relaxed);
                            if std::env::var_os("P2_VERBOSE_BINDS").is_some() {
                                event("udp_stun_listening", json!({"local": bind_addr.to_string()}));
                            }
                            Some(s)
                        }
                        Err(e) => {

                            shared.stun_binds_failed.fetch_add(1, Ordering::Relaxed);
                            event("udp_stun_alias_bind_failed", json!({
                                "local": bind_addr.to_string(),
                                                                      "errno": e.raw_os_error(),
                            }));
                            None
                        }
                    };
                    let shared = shared.clone();
                    thread::spawn(move || stun_alias_thread_windows(shared, bind_addr, first));
                }
            }

            let mut wildcard_socks = Vec::new();
            if shared.config.stun_wildcard {
                for port in shared.config.stun_ports.clone() {
                    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
                    match bind_udp_reuse(bind_addr) {
                        Ok(s) => wildcard_socks.push((Arc::new(s), port)),
                        Err(e) => event("udp_stun_wildcard_bind_failed",
                                        json!({"local": bind_addr.to_string(), "error": e.to_string()})),
                    }
                }
            }
            for (sock, port) in wildcard_socks {
                let _ = sock.set_read_timeout(Some(RECV_TIMEOUT));

                shared.stun_binds_ok.fetch_add(1, Ordering::Relaxed);
                if std::env::var_os("P2_VERBOSE_BINDS").is_some() {
                    event("udp_stun_listening", json!({ "local": format!("0.0.0.0:{port}") }));
                }
                let shared = shared.clone();
                let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
                thread::spawn(move || serve_stun(&shared, &sock, bind_addr));
            }
        }

        for addr in LEGACY_CM {
            for port in shared.config.stun_ports.clone() {
                if !claimed.insert((addr, port)) {
                    event("udp_stun_duplicate_alias_skipped", json!({
                        "local": format!("{}:{}", addr, port),
                    }));
                    continue;
                }
                let shared = shared.clone();
                thread::spawn(move || stun_listener_thread(shared, addr, port));
            }
        }

        Ok(Self { shared })
    }

    pub fn stop(&mut self) {
        if !self.shared.stop.swap(true, Ordering::AcqRel) {
            let flows = self.shared.flows.lock().map(|f| f.len()).unwrap_or(0);
            event(
                "udp_relay_stopped",
                json!({
                    "flows_open": flows,
                    "flows_opened_total": self.shared.opened_total.load(Ordering::Relaxed),
                      "flows_rejected": self.shared.rejected.load(Ordering::Relaxed),
                      "relayed_up": self.shared.relayed_up.load(Ordering::Relaxed),
                      "relayed_down": self.shared.relayed_down.load(Ordering::Relaxed),
                }),
            );
        }
    }

    pub fn flow_count(&self) -> usize {
        self.shared.flows.lock().map(|f| f.len()).unwrap_or(0)
    }
}

impl Drop for UdpRelay {
    fn drop(&mut self) {
        self.stop();
    }
}

fn same_private_subnet(a: std::net::IpAddr, b: Ipv4Addr) -> bool {
    let std::net::IpAddr::V4(a) = a else { return false };
    if !a.is_private() || !b.is_private() {
        return false;
    }
    let (a, b) = (a.octets(), b.octets());
    (a[0] == 192 && a[1] == 168 && b[0] == 192 && b[1] == 168
        || a[0] == 172 && (16..=31).contains(&a[1]) && b[0] == 172 && b[1] == a[1]
        || a[0] == 10 && b[0] == 10)
        && a[2] == b[2]
}

fn listener_thread(shared: Arc<Shared>, addr: Ipv4Addr, port: u16) {
    let bind_addr = SocketAddrV4::new(addr, port);
    loop {
        if shared.stopping() { return; }
        let sock = match UdpSocket::bind(SocketAddr::V4(bind_addr)) {
            Ok(s) => Arc::new(s),
            Err(_) => {
                thread::sleep(BIND_RETRY);
                continue;
            }
        };
        let _ = sock.set_read_timeout(Some(RECV_TIMEOUT));

        shared.relay_binds_ok.fetch_add(1, Ordering::Relaxed);
        if std::env::var_os("P2_VERBOSE_BINDS").is_some() {
            event("udp_listener_bound", json!({"local": bind_addr.to_string()}));
        }
        if serve_listener(&shared, &sock, bind_addr) { return; }
        thread::sleep(BIND_RETRY);
    }
}

fn serve_listener(shared: &Arc<Shared>, sock: &Arc<UdpSocket>, local: SocketAddrV4) -> bool {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        if shared.stopping() { return true; }
        let (n, source) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => continue,
            Err(_) => return false,
        };
        if source.ip() != std::net::IpAddr::V4(shared.config.peer) {

            if rescue_upstream_reply(shared, source, &buf[..n]) {
                continue;
            }

            if !same_private_subnet(source.ip(), shared.config.peer) {
                event("udp_listener_peer_filter_drop", json!({
                    "source": source.to_string(),
                    "peer": shared.config.peer.to_string(),
                }));
                continue;
            }

            event("udp_listener_lan_peer_accepted", json!({
                "source": source.to_string(),
                "peer": shared.config.peer.to_string(),
            }));
        }
        let Some(flow) = flow_for(shared, sock, local, source, shared.config.upstream) else { continue; };
        if flow.upstream.send_to(&buf[..n], flow.dst).is_ok() {
            *flow.last_used.lock().unwrap() = Instant::now();
            flow.packets_up.fetch_add(1, Ordering::Relaxed);
            shared.relayed_up.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn stun_listener_thread(shared: Arc<Shared>, addr: Ipv4Addr, port: u16) {
    let bind_addr = SocketAddrV4::new(addr, port);
    loop {
        if shared.stopping() { return; }

        let sock = match bind_udp_reuse(bind_addr) {
            Ok(s) => Arc::new(s),
            Err(e) if e.kind() == ErrorKind::AddrInUse => {
                event("udp_stun_port_busy", json!({"local": bind_addr.to_string()}));
                return;
            }
            Err(_) => { thread::sleep(BIND_RETRY); continue; }
        };
        let _ = sock.set_read_timeout(Some(RECV_TIMEOUT));

        {
            shared.stun_binds_ok.fetch_add(1, Ordering::Relaxed);
            if std::env::var_os("P2_VERBOSE_BINDS").is_some() {
                event("udp_stun_listening", json!({"local": bind_addr.to_string()}));
            }
        }
        if serve_stun(&shared, &sock, bind_addr) { return; }
        thread::sleep(BIND_RETRY);
    }
}

#[cfg(target_os = "windows")]
fn stun_alias_thread_windows(
    shared: Arc<Shared>,
    bind_addr: SocketAddrV4,
    first: Option<UdpSocket>,
) {
    let mut pre = first;
    let mut attempt: u32 = 0;
    loop {
        if shared.stopping() { return; }
        let sock = match pre.take() {
            Some(s) => Arc::new(s),
            None => match bind_udp_reuse(bind_addr) {
                Ok(s) => {
                    attempt = 0;
                    let _ = s.set_read_timeout(Some(RECV_TIMEOUT));

                    shared.stun_binds_ok.fetch_add(1, Ordering::Relaxed);
                    if std::env::var_os("P2_VERBOSE_BINDS").is_some() {
                        event("udp_stun_listening", json!({"local": bind_addr.to_string()}));
                    }
                    Arc::new(s)
                }

                Err(e) => {
                    attempt += 1;
                    if attempt == 1 || attempt % 10 == 0 {
                        event("udp_stun_alias_retry_failed", json!({
                            "local": bind_addr.to_string(),
                                                                   "errno": e.raw_os_error(),
                                                                   "attempt": attempt,
                        }));
                    }
                    thread::sleep(BIND_RETRY);
                    continue;
                }
            },
        };
        if serve_stun(&shared, &sock, bind_addr) { return; }
        thread::sleep(BIND_RETRY);
    }
}

fn serve_stun(shared: &Arc<Shared>, sock: &Arc<UdpSocket>, local: SocketAddrV4) -> bool {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        if shared.stopping() { return true; }
        let (n, source) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => continue,
            Err(_) => return false,
        };
        if source.ip() != std::net::IpAddr::V4(shared.config.peer)
            && std::env::var("P2_ALLOW_ANY_SENDER").is_err()
            && !same_private_subnet(source.ip(), shared.config.peer)
        {
            if rescue_upstream_reply(shared, source, &buf[..n]) {
                continue;
            }
            event("tunnel_peer_filter_drop", json!({
                "source": source.to_string(),
                "peer": shared.config.peer.to_string(),
            }));
            continue;
        }

        if source.ip() != std::net::IpAddr::V4(shared.config.peer)
            && same_private_subnet(source.ip(), shared.config.peer)
        {
            event("tunnel_peer_filter_lan_accepted", json!({
                "source": source.to_string(),
                "peer": shared.config.peer.to_string(),
            }));
        }

            let stun_advertise = {
                let h = shared.hooks.lock().unwrap();
                h.stun_advertise.clone()
            };

            match stun_classify(&buf[..n]) {
                StunKind::BindingRequest => {

                    match stun_advertise.as_ref().and_then(|f| f()) {
                        Some(advertised) => {
                            match send_stun_response_advertised(sock, source, &buf[..n], advertised) {
                                Ok(resp) => event("udp_stun_answered", json!({
                                    "local": sock.local_addr().map(|a| a.to_string()).unwrap_or_default(),
                                                                             "console": source.to_string(),
                                                                             "advertised": advertised.to_string(),
                                                                             "resp_hex": hex(&resp),
                                })),
                                Err(_) => event("udp_stun_error", json!({
                                    "console": source.to_string(),
                                })),
                            }
                        }
                        None => {

                            if *local.ip() == Ipv4Addr::UNSPECIFIED {
                                event("udp_stun_probe_blackholed", json!({
                                    "console": source.to_string(),
                                                                         "reason": "no verified advertised endpoint; silence is safe",
                                }));
                            } else {

                                let dialed = upstream_for(shared, local);
                                let addr4 = match dialed {
                                    SocketAddr::V4(v4) => v4,
                                    SocketAddr::V6(_) => {
                                        event("udp_stun_translate_skip", json!({
                                            "console": source.to_string(),
                                            "reason": "upstream_not_ipv4",
                                        }));
                                        continue;
                                    }
                                };
                                if is_private_alias(*addr4.ip()) {
                                    event("udp_stun_translate_skip", json!({
                                        "console": source.to_string(),
                                        "reason": "upstream_not_genuine_infra",
                                    }));
                                    continue;
                                }

                                if let Some((mapping, learned)) =
                                    shared.translate_cache.lock().unwrap().clone()
                                {
                                    if learned.elapsed() < TRANSLATE_CACHE_TTL {
                                        match send_stun_response_advertised(
                                            sock, source, &buf[..n], mapping,
                                        ) {
                                            Ok(resp) => event(
                                                "udp_stun_translated",
                                                json!({
                                                    "console": source.to_string(),
                                                    "local": local.to_string(),
                                                    "mapped": mapping.to_string(),
                                                    "source": "cache",
                                                    "dialect": "console_classic_rfc3489",
                                                    "resp_hex": hex(&resp),
                                                }),
                                            ),
                                            Err(_) => event(
                                                "udp_stun_translate_send_failed",
                                                json!({"console": source.to_string()}),
                                            ),
                                        }
                                        continue;
                                    }
                                }

                                match public_ipv4_cached(shared) {
                                    Some(public) => {
                                        let mapping = SocketAddr::V4(SocketAddrV4::new(
                                            public,
                                            source.port(),
                                        ));
                                        *shared.translate_cache.lock().unwrap() =
                                            Some((mapping, Instant::now()));
                                        match send_stun_response_advertised(
                                            sock, source, &buf[..n], mapping,
                                        ) {
                                            Ok(resp) => event(
                                                "udp_stun_translated",
                                                json!({
                                                    "console": source.to_string(),
                                                    "local": local.to_string(),
                                                    "upstream": dialed.to_string(),
                                                    "mapped": mapping.to_string(),
                                                    "source": "vpn_direct",
                                                    "dialect": "console_classic_rfc3489",
                                                    "resp_hex": hex(&resp),
                                                }),
                                            ),
                                            Err(_) => event(
                                                "udp_stun_translate_send_failed",
                                                json!({"console": source.to_string()}),
                                            ),
                                        }
                                    }
                                    None => {
                                        event("udp_stun_translate_failed", json!({
                                            "console": source.to_string(),
                                            "dialed": dialed.to_string(),
                                            "error": "public_ip_unknown",
                                        }));
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }
                StunKind::Other(0x0003) => {

                    let (hook_relay, hook_allocate) = {
                        let h = shared.hooks.lock().unwrap();
                        (h.relay_allocations, h.allocate_relay.clone())
                    };
                    if hook_relay {
                        if let Some(allocate) = hook_allocate {

                            let dialed = upstream_for(shared, local);
                            let era_dead = matches!(dialed,
                                SocketAddr::V4(v4) if is_era_dead_turn_cluster(*v4.ip()));
                            if !era_dead {
                                event("udp_stun_allocate_local_deferred", json!({
                                    "console": source.to_string(),
                                    "upstream": dialed.to_string(),
                                    "reason": "genuine_upstream_reachable",
                                }));
                            } else {

                            let reject_signature =
                                stun_txid(&buf[..n]).map(|tx| {
                                    let mut seen = shared
                                        .local_allocate_attempts
                                        .lock()
                                        .unwrap();
                                    let count = {
                                        let e = seen.entry(tx).or_insert(0u32);
                                        *e += 1;
                                        *e
                                    };

                                    if seen.len() > 1024 {
                                        seen.clear();
                                    }
                                    match count {
                                        1 => false,
                                        2 => {

                                            shared
                                                .local_allocate_demoted
                                                .store(true, Ordering::Relaxed);
                                            event(
                                                "udp_stun_allocate_demoted",
                                                json!({
                                                    "console": source.to_string(),
                                                    "reason":
                                             "txid_retransmit_after_local_answer",
                                                }),
                                            );
                                            true
                                        }
                                        _ => true,
                                    }
                                });
                            let demoted = shared
                                .local_allocate_demoted
                                .load(Ordering::Relaxed)
                                || reject_signature.unwrap_or(false);
                            if demoted {
                                event("udp_stun_allocate_local_demoted_active", json!({
                                    "console": source.to_string(),
                                    "reason": "session_latched_to_passthrough",
                                }));
                            } else {

                            let requester = match source {
                                SocketAddr::V4(v4) => Some(v4),
                                SocketAddr::V6(_) => {
                                    event("udp_stun_allocate_local_skip", json!({
                                        "console": source.to_string(),
                                        "reason": "requester_not_ipv4",
                                    }));
                                    None
                                }
                            };

                            match requester.and_then(|req| {
                                allocate(req).and_then(|relayed| {
                                    crate::stun::build_allocate_success(
                                        &buf[..n], req, relayed,
                                    )
                                    .map(|resp| (req, resp))
                                })
                            }) {
                                Some((_req, resp)) => {
                                    match sock.send_to(&resp, source) {
                                        Ok(_) => {
                                            event("udp_stun_allocate_answered_local", json!({
                                                "console": source.to_string(),
                                                "local": local.to_string(),
                                                "len": resp.len(),
                                                "resp_hex": hex(&resp),
                                            }));
                                        }
                                        Err(e) => {
                                            event("udp_stun_allocate_local_send_failed", json!({
                                                "console": source.to_string(),
                                                "error": e.to_string(),
                                            }));
                                        }
                                    }

                                    continue;
                                }
                                None => {
                                    event("udp_stun_allocate_local_unavailable", json!({
                                        "console": source.to_string(),
                                        "reason": "no_relay_endpoint_or_short_request",
                                    }));

                                }
                            }
                            }
                            }
                        }
                    }

                    event("udp_stun_allocate_passthrough", json!({
                        "console": source.to_string(),
                                                                 "local": local.to_string(),
                                                                 "len": n,
                    }));
                    remember_txid(shared, &buf[..n], source);

                    let (alloc_dst, redirected) = allocate_upstream(shared, local);
                    if redirected {
                        event("udp_stun_allocate_redirected", json!({
                            "console": source.to_string(),
                            "era_dead_cluster": upstream_for(shared, local).to_string(),
                            "era_alive_cluster": alloc_dst.to_string(),
                        }));
                    }
                    let Some(flow) = flow_for(shared, sock, local, source, alloc_dst) else {
                        event("udp_stun_allocate_passthrough_failed", json!({
                            "console": source.to_string(),
                                                                            "reason": "flow_budget_or_bind",
                        }));
                        continue;
                    };
                    if flow.upstream.send_to(&buf[..n], flow.dst).is_ok() {
                        *flow.last_used.lock().unwrap() = Instant::now();
                        flow.packets_up.fetch_add(1, Ordering::Relaxed);
                        shared.relayed_up.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }
                StunKind::Other(msg_type) => {
                    if msg_type == 0x0102 {

                        event("udp_stun_success", json!({
                            "console": source.to_string(),
                                                        "len": n,
                                                        "hex": hex(&buf[..n]),
                        }));
                        remember_txid(shared, &buf[..n], source);
                    } else {
                        event("udp_stun_other", json!({
                            "type": format!("{msg_type:#06x}"),
                                                      "len": n,
                                                      "console": source.to_string(),
                        }));
                    }

                    if let Some(flow) = flow_for(shared, sock, local, source, upstream_for(shared, local)) {
                        if flow.upstream.send_to(&buf[..n], flow.dst).is_ok() {
                            *flow.last_used.lock().unwrap() = Instant::now();
                            flow.packets_up.fetch_add(1, Ordering::Relaxed);
                            shared.relayed_up.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                StunKind::NotStun => {

                    remember_txid(shared, &buf[..n], source);
                    if let Some(flow) = flow_for(shared, sock, local, source, upstream_for(shared, local)) {
                        if flow.upstream.send(&buf[..n]).is_ok() {
                            *flow.last_used.lock().unwrap() = Instant::now();
                            flow.packets_up.fetch_add(1, Ordering::Relaxed);
                            shared.relayed_up.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
    }
}

fn is_private_alias(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || o[0] == 127
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 172 && (o[1] & 0xf0) == 0x10)
}

const ERA_ALIVE_TURN: Ipv4Addr = Ipv4Addr::new(69, 28, 145, 170);

fn is_era_dead_turn_cluster(ip: Ipv4Addr) -> bool {

    ip.octets()[0] == 162 && ip.octets()[1] == 254
}

fn allocate_upstream(shared: &Shared, orig_dst: SocketAddrV4) -> (SocketAddr, bool) {
    let dialed = upstream_for(shared, orig_dst);
    if let SocketAddr::V4(v4) = dialed {
        if is_era_dead_turn_cluster(*v4.ip()) {
            return (
                SocketAddr::V4(SocketAddrV4::new(ERA_ALIVE_TURN, v4.port())),
                true,
            );
        }
    }
    (dialed, false)
}

fn public_ipv4_cached(shared: &Arc<Shared>) -> Option<Ipv4Addr> {
    let mut slot = shared.public_ip.lock().ok()?;
    if let Some((ip, learned)) = *slot {
        if learned.elapsed() < PUBLIC_IP_TTL {
            return Some(ip);
        }
    }
    let Some(text) = crate::ps3_tunnel::fetch_public_ipv4() else {

        return slot.map(|(ip, _)| ip);
    };
    let Ok(ip) = text.parse::<Ipv4Addr>() else {
        return None;
    };
    *slot = Some((ip, Instant::now()));
    Some(ip)
}

fn upstream_for(shared: &Shared, orig_dst: SocketAddrV4) -> SocketAddr {
    if is_private_alias(*orig_dst.ip()) {
        shared.config.upstream
    } else {
        SocketAddr::V4(orig_dst)
    }
}

fn rescue_upstream_reply(shared: &Arc<Shared>, source: SocketAddr, payload: &[u8]) -> bool {

    let console = stun_txid(payload).and_then(|tx| {
        shared.txid_routes.lock().ok().and_then(|m| m.get(&tx).copied())
    });

    let guard = shared.flows.lock().ok();
    let Some(flows) = guard else { return false; };

    let mut matching = flows.iter().filter(|f| {
        f.alive.load(Ordering::Relaxed)
        && f.dst.ip() == source.ip()
    });
    let flow = match console {
        Some(c) => matching.find(|f| f.ps3 == c).cloned(),
        None => {

            let mut best: Option<(std::time::Instant, Arc<Flow>)> = None;
            for f in matching {
                let Ok(used) = f.last_used.lock() else { continue; };
                if best.as_ref().is_some_and(|(t, _)| *used <= *t) { continue; }
                best = Some((*used, f.clone()));
            }
            best.map(|(_, f)| f)
        }
    };
    let Some(flow) = flow else { return false; };
    if flow.reply.send_to(payload, flow.ps3).is_ok() {
        flow.packets_down.fetch_add(1, Ordering::Relaxed);
        shared.relayed_down.fetch_add(1, Ordering::Relaxed);
        *flow.last_used.lock().unwrap() = Instant::now();
        event("udp_flow_reply_delivered", json!({
            "source": source.to_string(),
            "console": flow.ps3.to_string(),
            "txid_routed": console.is_some(),
            "len": payload.len(),
            "resp_hex": hex(&payload),
        }));
    } else {
        event("udp_flow_reply_send_failed", json!({
            "source": source.to_string(),
            "console": flow.ps3.to_string(),
        }));
    }
    true
}

fn flow_for(
    shared: &Arc<Shared>,
    reply: &Arc<UdpSocket>,
    local: SocketAddrV4,
    ps3: SocketAddr,
    dst: SocketAddr,
) -> Option<Arc<Flow>> {
    let mut flows = shared.flows.lock().ok()?;
    if let Some(found) = flows
        .iter()
        .find(|f| f.local == local && f.ps3 == ps3 && f.alive.load(Ordering::Relaxed))
        {
            return Some(found.clone());
        }
        if flows.len() >= shared.config.max_flows {
            shared.rejected.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let upstream = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => {
                event("udp_flow_bind_failed", json!({"error": e.to_string()}));
                return None;
            }
        };

        if let Err(e) = upstream.send_to(&[], dst) {
            event("udp_flow_connect_failed", json!({
                "error": e.to_string(),
                                                   "dst": dst.to_string(),
            }));
            return None;
        }
        let _ = upstream.set_read_timeout(Some(RECV_TIMEOUT));
        let flow = Arc::new(Flow {
            local,
            ps3,
            dst,
            upstream,
            reply: reply.clone(),
                            alive: Arc::new(AtomicBool::new(true)),
                            last_used: Mutex::new(Instant::now()),
                            packets_up: AtomicUsize::new(0),
                            packets_down: AtomicUsize::new(0),
        });
        flows.push(flow.clone());
        shared.opened_total.fetch_add(1, Ordering::Relaxed);
        event("udp_flow_opened",
              json!({
                  "local": local.to_string(),
                    "console_port": ps3.port(),
                    "upstream": dst.to_string(),
              }));
        let reader_shared = shared.clone();
        let reader_flow = flow.clone();
        thread::spawn(move || flow_reader(reader_shared, reader_flow));
        Some(flow)
}

fn flow_reader(shared: Arc<Shared>, flow: Arc<Flow>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        if !flow.alive.load(Ordering::Relaxed) || shared.stopping() { break; }
        match flow.upstream.recv_from(&mut buf) {
        Ok((n, _from)) => {

            tag_stun_error(&buf[..n]);

                if flow.reply.send_to(&buf[..n], flow.ps3).is_ok() {
                    flow.packets_down.fetch_add(1, Ordering::Relaxed);
                    shared.relayed_down.fetch_add(1, Ordering::Relaxed);
                }
                *flow.last_used.lock().unwrap() = Instant::now();
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                if flow.last_used.lock().unwrap().elapsed() >= FLOW_IDLE { break; }
            }
            Err(_) => break,
        }
    }
    flow.alive.store(false, Ordering::Relaxed);
    event("udp_flow_closed",
          json!({
              "local": flow.local.to_string(),
                "console_port": flow.ps3.port(),
                "packets_up": flow.packets_up.load(Ordering::Relaxed),
                "packets_down": flow.packets_down.load(Ordering::Relaxed),
          }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn era_dead_cluster_classification() {

        assert!(is_era_dead_turn_cluster(Ipv4Addr::new(162, 254, 197, 54)));
        assert!(is_era_dead_turn_cluster(Ipv4Addr::new(162, 254, 0, 1)));
        assert!(!is_era_dead_turn_cluster(Ipv4Addr::new(69, 28, 145, 170)));
        assert!(!is_era_dead_turn_cluster(Ipv4Addr::new(68, 142, 83, 180)));
        assert!(!is_era_dead_turn_cluster(Ipv4Addr::new(192, 168, 0, 242)));

        assert!(!is_era_dead_turn_cluster(Ipv4Addr::new(10, 0, 0, 182)));
    }

    #[test]
    fn allocate_redirect_targets_proven_cluster_same_port() {

        let dead = SocketAddrV4::new(Ipv4Addr::new(162, 254, 197, 54), 4380);
        let (dst, redirected) = allocate_upstream_test(dead);
        assert!(redirected);
        assert_eq!(dst, SocketAddr::V4(SocketAddrV4::new(ERA_ALIVE_TURN, 4380)));

        let alive = SocketAddrV4::new(Ipv4Addr::new(69, 28, 145, 170), 4380);
        let (dst, redirected) = allocate_upstream_test(alive);
        assert!(!redirected);
        assert_eq!(dst, SocketAddr::V4(SocketAddrV4::new(ERA_ALIVE_TURN, 4380)));
    }

    fn allocate_upstream_test(orig_dst: SocketAddrV4) -> (SocketAddr, bool) {
        if is_era_dead_turn_cluster(*orig_dst.ip()) {
            return (
                SocketAddr::V4(SocketAddrV4::new(ERA_ALIVE_TURN, orig_dst.port())),
                true,
            );
        }
        (SocketAddr::V4(orig_dst), false)
    }
}
