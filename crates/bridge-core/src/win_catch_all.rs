#![cfg(target_os = "windows")]

use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use crate::ps3_tunnel::alias_addr;
use crate::gateway::event;

type SOCKET = usize;
pub type OnNewFlow = Box<dyn Fn(u16) + Send + Sync>;

const AF_INET: i32 = 2;
const SOCK_RAW: i32 = 3;
const IPPROTO_IP: i32 = 0;
const IPPROTO_UDP: i32 = 17;
const INVALID_SOCKET: SOCKET = usize::MAX;
const SOCKET_ERROR: i32 = -1;

const SIO_RCVALL: u32 = 0x9800_0001;

const RCVALL_IPLEVEL: u32 = 3;

#[repr(C)]
struct SockaddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
#[allow(dead_code)]
struct WsaData {
    w_version: u16,
    w_high_version: u16,
    sz_description: [u8; 257],
    sz_system_status: [u8; 129],
    i_max_sockets: u16,
    i_max_udp_dg: u16,
    lp_vendor_info: usize,
    padding: [u8; 64],
}

unsafe extern "system" {
    fn WSAStartup(w_version_requested: u16, wsa_data: *mut WsaData) -> i32;
    fn WSAGetLastError() -> i32;
    fn socket(af: i32, kind: i32, protocol: i32) -> SOCKET;
    fn bind(s: SOCKET, addr: *const SockaddrIn, len: i32) -> i32;
    fn ioctlsocket(s: SOCKET, cmd: u32, argp: *mut u32) -> i32;
    fn recv(s: SOCKET, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn closesocket(s: SOCKET) -> i32;
}

#[inline]
fn wsa_last_error() -> i32 {
    unsafe { WSAGetLastError() }
}

fn wsa_err(err: i32) -> io::Error {
    io::Error::from_raw_os_error(err)
}

pub(crate) fn ensure_wsa() -> io::Result<()> {
    unsafe {
        let mut data: WsaData = std::mem::zeroed();
        let rc = WSAStartup(0x0202, &mut data);
        if rc != 0 {
            return Err(wsa_err(rc));
        }
    }
    Ok(())
}

const SHIELD_RULE_NAME: &str = "P2_Suppress_ICMPv4_3_3";

fn shield_name_arg() -> String {

    format!("name={SHIELD_RULE_NAME}")
}

fn run_netsh(args: &[&str]) -> io::Result<String> {
    let out = std::process::Command::new("netsh")
    .args(args)
    .output()
    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("spawn netsh: {e}")))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("netsh {} failed: {}", args.join(" "), msg.trim()),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn icmp_shield_installed() -> bool {
    run_netsh(&[
        "advfirewall",
        "firewall",
        "show",
        "rule",
        &shield_name_arg(),
    ])
    .map(|o| !o.contains("No rules match"))
    .unwrap_or(false)
}

pub fn install_icmp_shield() -> io::Result<()> {
    if icmp_shield_installed() {
        emit("icmp_shield_present", "");
        return Ok(());
    }
    run_netsh(&[
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &shield_name_arg(),
              "dir=out",
              "action=block",
              "protocol=icmpv4:3,3",
    ])?;
    emit("icmp_shield_installed", SHIELD_RULE_NAME);
    Ok(())
}

pub fn remove_icmp_shield() -> io::Result<()> {
    if !icmp_shield_installed() {
        return Ok(());
    }
    run_netsh(&[
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        &shield_name_arg(),
    ])?;
    emit("icmp_shield_removed", SHIELD_RULE_NAME);
    Ok(())
}

pub struct SnifferConfig {

    pub adapter_ip: Ipv4Addr,

    pub alias: Ipv4Addr,

    pub protected_ports: Vec<u16>,

    pub band: Option<(u16, u16)>,
}

impl SnifferConfig {

    fn is_protected(&self, port: u16) -> bool {
        self.protected_ports.iter().any(|&p| p == port)
    }
}

pub(crate) fn make_on_new_flow(
    shared: Arc<crate::ps3_tunnel::TunnelShared>,
    envelope: crate::channel::Envelope,
    local_ps3: Ipv4Addr,
    stun_enabled: bool,
) -> OnNewFlow {
    Box::new(move |port: u16| {
        use std::sync::atomic::Ordering;

        if shared.table.get(port).is_some() {
            return;
        }
        if shared.dyn_opened.load(Ordering::Relaxed)
            >= crate::ps3_tunnel::MAX_DYNAMIC_SOCKETS
            {
                event("tunnel_dynamic_exhausted", serde_json::json!({ "port": port }));
                return;
            }
            let sock = match UdpSocket::bind(alias_addr(shared.remote_ps3, port)) {
                Ok(s) => Arc::new(s),
             Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                 event("tunnel_port_busy", serde_json::json!({ "port": port }));
                 return;
             }
             Err(e) => {
                 event("tunnel_dynamic_dropped", serde_json::json!({
                     "port": port,
                     "reason": format!("{:?}", e.kind()),
                 }));
                 return;
             }
            };
            shared.table.insert(port, sock.clone());
            shared.dyn_opened.fetch_add(1, Ordering::Relaxed);
            event("tunnel_dynamic_bound", serde_json::json!({ "port": port }));
            crate::ps3_tunnel::spawn_console_worker(
                shared.clone(), envelope.clone(), local_ps3, stun_enabled, port, sock,
            );
    })
}

pub struct SnifferHandle {
    stop: Arc<AtomicBool>,
}

impl SnifferHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

pub fn spawn_sniffer(
    cfg: SnifferConfig,
    on_new_flow: OnNewFlow,
) -> io::Result<SnifferHandle> {
    ensure_wsa()?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = stop.clone();

    std::thread::Builder::new()
    .name("p2_win_sniffer".into())
    .spawn(move || run(cfg, stop_t, on_new_flow))
    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

    Ok(SnifferHandle { stop })
}

fn run(cfg: SnifferConfig, stop: Arc<AtomicBool>, on_new_flow: OnNewFlow) {

    let s = unsafe {
        let s = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
        if s == INVALID_SOCKET {
            let e = wsa_last_error();
            emit("sniffer_raw_socket_failed", &e.to_string());
            return;
        }

        let mut sa: SockaddrIn = std::mem::zeroed();
        sa.sin_family = AF_INET as u16;
        sa.sin_port = 0;
        sa.sin_addr = u32::from(cfg.adapter_ip).to_be();
        if bind(s, &sa, std::mem::size_of::<SockaddrIn>() as i32) == SOCKET_ERROR {
            let e = wsa_last_error();
            emit("sniffer_bind_failed", &e.to_string());
            closesocket(s);
            return;
        }

        let mut mode = RCVALL_IPLEVEL;
        if ioctlsocket(s, SIO_RCVALL, &mut mode) == SOCKET_ERROR {
            let e = wsa_last_error();
            emit("sniffer_rcvall_failed",
                 "SIO_RCVALL requires elevation (admin)");
            emit("sniffer_rcvall_failed", &e.to_string());
            closesocket(s);
            return;
        }
        s
    };

    emit("sniffer_started",
         &format!("adapter={} alias={}", cfg.adapter_ip, cfg.alias));

    let mut seen: HashSet<u16> = HashSet::new();
    let mut buf = vec![0u8; 65535];

    while !stop.load(Ordering::Relaxed) {
        let n = unsafe { recv(s, buf.as_mut_ptr(), buf.len() as i32, 0) };
        if n == SOCKET_ERROR {

            let e = wsa_last_error();
            if e == 10004   || e == 10054   {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            emit("sniffer_recv_error", &e.to_string());
            break;
        }
        if n < 28 {
            continue;
        }

        if buf[0] >> 4 != 4 {
            continue;
        }
        if buf[9] != IPPROTO_UDP as u8 {
            continue;
        }
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if ihl < 20 || (n as usize) < ihl + 8 {
            continue;
        }

        let dst_ip = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
        if dst_ip != cfg.alias {
            continue;
        }

        let p = ihl;
        let dst_port = u16::from_be_bytes([buf[p + 2], buf[p + 3]]);
        let src_ip = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
        let src_port = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let first_src = SocketAddrV4::new(src_ip, src_port);

        if seen.contains(&dst_port) || cfg.is_protected(dst_port) {
            continue;
        }

        seen.insert(dst_port);
        event("udp_catchall_flow", serde_json::json!({ "src": first_src.to_string(), "dst_port": dst_port }));
        on_new_flow(dst_port);
    }

    unsafe { closesocket(s) };
    emit("sniffer_stopped", &seen.len().to_string());

}

fn emit(name: &str, detail: &str) {
    crate::gateway::event(name, serde_json::json!({ "detail": detail }));
}
