use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::gateway::pairing_event as event;
use serde_json::json;

pub const MAGIC: &[u8; 4] = b"P2R1";

pub const DEFAULT_RELAY_PORT: u16 = 27050;
const ROOM_TY_REGISTER: u8 = 1;
const ROOM_TY_ACK: u8 = 2;
const ROOM_TY_QUERY: u8 = 3;
const ROOM_TY_MATCH: u8 = 4;
const ROOM_TY_RELAY: u8 = 5;
const ROOM_TY_PEERINFO: u8 = 6;
const ROOM_TY_DATA: u8 = 7;

const HOST_REGISTRATION_TTL: Duration = Duration::from_secs(60);
const HOST_REREGISTER_EVERY: Duration = Duration::from_secs(15);
const JOINER_RETRANSMIT_EVERY: Duration = Duration::from_millis(800);

const BUF_SIZE: usize = 4096;

pub fn room_from_code(code: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"p2-room-v1:");
    h.update(code.as_bytes());
    h.finalize().into()
}

fn encode_msg(ty: u8, room: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 1 + 32 + payload.len());
    out.extend_from_slice(MAGIC);
    out.push(ty);
    out.extend_from_slice(room);
    out.extend_from_slice(payload);
    out
}

fn decode_msg(buf: &[u8]) -> Option<(u8, [u8; 32], &[u8])> {
    if buf.len() < 4 + 1 + 32 || &buf[..4] != MAGIC {
        return None;
    }
    let mut room = [0u8; 32];
    room.copy_from_slice(&buf[5..37]);
    Some((buf[4], room, &buf[37..]))
}

pub struct UdpRelayChannel {
    socket: UdpSocket,
    server: SocketAddr,
    room: [u8; 32],
    is_host: bool,

    pub peer_public: Option<String>,
    deadline: Instant,
    last_register: Instant,

    cancel: Arc<AtomicBool>,

    last_sent: Option<Vec<u8>>,
    last_sent_at: Instant,
}

impl UdpRelayChannel {
    pub fn new(
        server: SocketAddr,
        room: [u8; 32],
        is_host: bool,
        deadline: Instant,
        cancel: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        Ok(Self {
            socket,
            server,
            room,
            is_host,
            peer_public: None,
            deadline,
            last_register: Instant::now() - HOST_REREGISTER_EVERY,
            cancel,
            last_sent: None,
            last_sent_at: Instant::now(),
        })
    }

    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline || self.cancel.load(Ordering::Relaxed)
    }

    fn host_keepalive(&mut self) {
        if self.is_host && self.last_register.elapsed() >= HOST_REREGISTER_EVERY {
            let msg = encode_msg(ROOM_TY_REGISTER, &self.room, &[]);
            let _ = self.socket.send_to(&msg, self.server);
            self.last_register = Instant::now();
        }
    }

    pub fn register(&mut self) -> io::Result<()> {
        let msg = encode_msg(ROOM_TY_REGISTER, &self.room, &[]);
        for _ in 0..20 {
            if self.out_of_time() {
                return Err(io::Error::other("rendezvous: window expired"));
            }
            self.socket.send_to(&msg, self.server)?;
            if let Some((ty, _, _)) = self.recv_raw()? {
                if ty == ROOM_TY_ACK {
                    self.last_register = Instant::now();
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        event("pairing_relay_register_failed", json!({
            "server": self.server.to_string(),
            "attempts": 20,
        }));
        Err(io::Error::other("rendezvous: no ACK from server"))
    }

    pub fn wait_for_peer(&mut self) -> io::Result<()> {
        loop {
            if self.out_of_time() {
                if self.cancel.load(Ordering::Relaxed) {
                    event("pairing_relay_peer_wait_cancelled", json!({}));
                } else {
                    event("pairing_relay_peer_wait_timeout", json!({
                        "server": self.server.to_string(),
                        "note": "no joiner arrived within the pairing window",
                    }));
                }
                return Err(io::Error::other("rendezvous: no joiner arrived (expired?)"));
            }
            match self.recv_raw()? {
                Some((ROOM_TY_PEERINFO, _, payload)) => {
                    self.peer_public = Some(String::from_utf8_lossy(&payload).into_owned());
                    return Ok(());
                }
                Some(_) => {}
                None => {}
            }
            self.host_keepalive();
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    pub fn peer_public_set(&mut self, addr: String) {
        self.peer_public = Some(addr);
    }

    pub fn wait_for_match(&mut self) -> io::Result<String> {
        let msg = encode_msg(ROOM_TY_QUERY, &self.room, &[]);
        loop {
            if self.out_of_time() {
                if self.cancel.load(Ordering::Relaxed) {
                    event("pairing_relay_query_cancelled", json!({}));
                } else {
                    event("pairing_relay_query_timeout", json!({
                        "server": self.server.to_string(),
                        "note": "no host registered for this code (expired or wrong code)",
                    }));
                }
                return Err(io::Error::other("rendezvous: no host for this code (expired?)"));
            }
            self.socket.send_to(&msg, self.server)?;
            if let Some((ty, _, payload)) = self.recv_raw()? {
                if ty == ROOM_TY_MATCH {
                    let addr = String::from_utf8_lossy(&payload).into_owned();
                    if !addr.is_empty() {
                        return Ok(addr);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    fn recv_raw(&mut self) -> io::Result<Option<(u8, [u8; 32], Vec<u8>)>> {
        let mut buf = vec![0u8; 2048];
        match self.socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                if src != self.server {
                    return Ok(None);
                }
                buf.truncate(n);
                Ok(decode_msg(&buf).map(|(ty, room, payload)| (ty, room, payload.to_vec())))
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    pub fn send_frame(&mut self, bytes: &[u8]) -> io::Result<()> {
        let msg = encode_msg(ROOM_TY_RELAY, &self.room, bytes);
        self.socket.send_to(&msg, self.server)?;
        self.last_sent = Some(msg);
        Ok(())
    }

    pub fn recv_frame(&mut self, cap: usize) -> io::Result<Vec<u8>> {
        loop {
            if self.out_of_time() {
                if self.cancel.load(Ordering::Relaxed) {
                    event("pairing_relay_frame_timeout", json!({
                        "phase": "recv_frame",
                        "note": "cancelled while waiting for peer",
                    }));
                } else {
                    event("pairing_relay_frame_timeout", json!({
                        "phase": "recv_frame",
                        "note": "peer did not answer in time",
                    }));
                }
                return Err(io::Error::other("rendezvous: peer did not answer (expired?)"));
            }
            match self.recv_raw()? {
                Some((ROOM_TY_DATA, _, payload)) => {
                    if payload.len() > cap {
                        return Err(io::Error::other("rendezvous: frame_too_large"));
                    }
                    return Ok(payload);
                }
                Some((ROOM_TY_PEERINFO, _, payload)) => {
                    self.peer_public = Some(String::from_utf8_lossy(&payload).into_owned());
                }
                Some(_) => {}
                None => {}
            }
            self.host_keepalive();
            if !self.is_host {
                if let Some(repeat) = self.last_sent.clone() {
                    if self.last_sent_at.elapsed() >= JOINER_RETRANSMIT_EVERY {
                        let _ = self.socket.send_to(&repeat, self.server);
                        self.last_sent_at = Instant::now();
                    }
                }
            }
        }
    }

}

struct Room {

    host: Option<(SocketAddr, Instant)>,

    joiner: Option<SocketAddr>,
}

pub fn serve_relay(port: u16) -> io::Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    serve_relay_until(port, &stop)
}

pub fn serve_relay_until(port: u16, stop: &Arc<AtomicBool>) -> io::Result<()> {
    let socket = match UdpSocket::bind(("0.0.0.0", port)) {
        Ok(s) => s,
        Err(e) => {

            event("pairing_relay_bind_failed", json!({
                "port": port,
                "error": e.to_string(),
                "hint": "an active tunnel wire may already hold this port — disconnect the tunnel before re-pairing",
            }));
            return Err(e);
        }
    };
    println!("[pairing] p2 rendezvous relay listening on 0.0.0.0:{port}");
    let mut rooms: HashMap<[u8; 32], Room> = HashMap::new();
    let mut buf = vec![0u8; 4096];

    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }

        socket.set_read_timeout(Some(Duration::from_secs(5)))?;

        buf.resize(BUF_SIZE, 0);

        let recv = match socket.recv_from(&mut buf) {
            Ok(v) => Some(v),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        if recv.is_none() {
            let now = Instant::now();
            rooms.retain(|_, r| {
                r.host.map(|(_, t)| now.duration_since(t) < HOST_REGISTRATION_TTL)
                    .unwrap_or(false)
            });
            continue;
        }
        let (n, src) = recv.unwrap();
        let Some((ty, room, payload)) = decode_msg(&buf[..n]) else {

            event("pairing_relay_bad_datagram", serde_json::json!({
                "bytes": n,
                "from": src.to_string(),
            }));
            continue;
        };
        let entry = rooms.entry(room).or_insert(Room { host: None, joiner: None });

        event("pairing_relay_datagram", serde_json::json!({
            "type": ty,
            "room_prefix": format!("{:02x}{:02x}", room[0], room[1]),
            "from": src.to_string(),
            "host_known": entry.host.is_some(),
            "joiner_known": entry.joiner.is_some(),
        }));

        match ty {
            ROOM_TY_REGISTER => {
                entry.host = Some((src, Instant::now()));
                let _ = socket.send_to(&encode_msg(ROOM_TY_ACK, &room, &[]), src);
            }
            ROOM_TY_QUERY => {
                if let Some((host_addr, reg)) = &entry.host {
                    if Instant::now().duration_since(*reg) < HOST_REGISTRATION_TTL {

                        entry.joiner = Some(src);
                        let addr = src.to_string();
                        let _ = socket.send_to(
                            &encode_msg(ROOM_TY_PEERINFO, &room, addr.as_bytes()),
                            *host_addr,
                        );
                        let addr = host_addr.to_string();
                        let _ = socket.send_to(
                            &encode_msg(ROOM_TY_MATCH, &room, addr.as_bytes()),
                            src,
                        );
                    }
                }
            }
            ROOM_TY_RELAY => {

                let is_joiner = entry
                    .host
                    .map(|(a, _)| a != src)
                    .unwrap_or(true);
                if is_joiner {
                    let first = entry.joiner != Some(src);
                    entry.joiner = Some(src);
                    if let Some((host_addr, _)) = &entry.host {
                        if first {

                            let addr = src.to_string();
                            let _ = socket.send_to(
                                &encode_msg(ROOM_TY_PEERINFO, &room, addr.as_bytes()),
                                *host_addr,
                            );
                        }
                        let _ = socket.send_to(
                            &encode_msg(ROOM_TY_DATA, &room, payload),
                            *host_addr,
                        );
                    }
                } else if let Some(joiner) = &entry.joiner {
                    let _ = socket.send_to(
                        &encode_msg(ROOM_TY_DATA, &room, payload),
                        *joiner,
                    );
                }
            }
            _ => {}
        }
    }
}

pub fn resolve_server(spec: &str) -> io::Result<SocketAddr> {
    let (host, port) = match spec.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| io::Error::other("bad relay port"))?),
        None => (spec, DEFAULT_RELAY_PORT),
    };
    (host, port)
    .to_socket_addrs()?
    .find(|a| a.is_ipv4())
    .ok_or_else(|| io::Error::other("could not resolve rendezvous server"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_is_deterministic_and_domain_separated() {
        let a = room_from_code("123456");
        let b = room_from_code("123456");
        let c = room_from_code("654321");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn codec_roundtrip() {
        let room = room_from_code("000000");
        let msg = encode_msg(ROOM_TY_RELAY, &room, b"hello");
        let (ty, got_room, payload) = decode_msg(&msg).unwrap();
        assert_eq!(ty, ROOM_TY_RELAY);
        assert_eq!(got_room, room);
        assert_eq!(payload, b"hello");
        assert!(decode_msg(b"garbage").is_none());
    }

    #[test]
    fn host_joiner_relay_pake_completes() {
        use std::sync::Arc;
        use std::time::Duration;

        unsafe { std::env::set_var("P2_PAIRING_WINDOW_SECS", "3") };

        let probe = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let relay_port = probe.local_addr().unwrap().port();
        drop(probe);
        let stop = Arc::new(AtomicBool::new(false));
        let relay_handle = {
            let stop = stop.clone();
            std::thread::spawn(move || serve_relay_until(relay_port, &stop))
        };
        std::thread::sleep(Duration::from_millis(100));

        let code = "530912";
        let relay_spec = format!("127.0.0.1:{relay_port}");
        let pc_ip: std::net::Ipv4Addr = "127.0.0.1".parse().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));

        let host_thread = {
            let relay_spec = relay_spec.clone();
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                crate::pairing::pair_host_internet(
                    &relay_spec, pc_ip, 24, code, Some(cancel), None,
                )
            })
        };

        std::thread::sleep(Duration::from_millis(300));
        let joiner_thread = {
            let relay_spec = relay_spec.clone();
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                crate::pairing::pair_join_internet(&relay_spec, pc_ip, 24, code, Some(cancel))
            })
        };

        let host_out = host_thread.join().unwrap();
        let joiner_out = joiner_thread.join().unwrap();
        stop.store(true, Ordering::Relaxed);
        let _ = relay_handle.join().unwrap();

        assert!(
            host_out.is_ok(),
            "host PAKE failed: {:?}",
            host_out.as_ref().err()
        );
        assert!(
            joiner_out.is_ok(),
            "joiner PAKE failed: {:?}",
            joiner_out.as_ref().err()
        );

        assert_eq!(
            host_out.unwrap().key_b64,
            joiner_out.unwrap().key_b64,
            "host and joiner derived different channel keys"
        );
    }
}
