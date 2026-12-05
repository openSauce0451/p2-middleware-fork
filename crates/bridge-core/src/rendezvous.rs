// =============================================================================
// /crates/bridge-core/src/rendezvous.rs
//
// REV 1 — Internet rendezvous + relay for SPAKE2 pairing.
//
// PROBLEM: pairing.rs binds a TCP listener on PAIR_PORT. Over the Internet
// the joiner cannot know the host's public ip:port from a 6-digit code —
// and the code MUST NOT carry it: 10^6 combinations would let anyone
// offline-brute-force address + secrets encoded in the code. SPAKE2's
// safety relies on the code being a low-entropy PASSWORD consumed by the
// PAKE, nothing else.
//
// SOLUTION: an unauthenticated rendezvous server (tiny UDP service, one
// VPS, zero state worth stealing) maps a NON-SECRET room id — derived as
// SHA-256("p2-room-v1:" ++ code) — to the host's NAT-mapped public UDP
// endpoint, then RELAYS the pairing frames between the two. Confidentiality
// and authentication of everything relayed come from SPAKE2 + the key-
// confirmation exchange in pairing.rs, NOT from this server: an operator
// or MITM of the relay learns neither the key nor the payloads.
//
// Wire format (one UDP datagram per message):
//   [4b magic "P2R1"][1b type][32b room][payload]
//   1 REGISTER  host -> srv    (heartbeat, empty payload; server records
//                               the host's NAT-mapped source address)
//   2 ACK       srv  -> host
//   3 QUERY     joiner -> srv  ("where is the host?")
//   4 MATCH     srv -> joiner  payload = host's "ip:port" (ASCII)
//   5 RELAY     either -> srv  payload = one pairing frame; forwarded to
//                               the other side re-wrapped as type 7
//   6 PEERINFO  srv -> host    payload = joiner's "ip:port" (sent once,
//                               on the joiner's first relayed frame)
//   7 DATA      srv -> peer    payload = the relayed pairing frame
//
// Reliability: UDP relayed frames may drop, so the JOINER side of the
// channel retransmits its last frame every 800 ms until a reply arrives
// (the handshake is strictly alternating request/response, so this is
// sufficient). The HOST keeps its registration alive (re-REGISTER every
// 15 s) and never retransmits — it only responds.
//
// Port-forwarding note: the relayed handshake needs NO port forwarding on
// either side. The resulting TUNNEL wire (UDP 27050) is a separate matter,
// exactly as before pairing existed: wire_peer is composed from the
// observed public addresses the server reports, and the pre-existing
// advertised_port/stun_advertise settings still apply.
// =============================================================================

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::gateway::event;
use serde_json::json;

pub const MAGIC: &[u8; 4] = b"P2R1";
/// Default rendezvous port. Shares the wire port (27050) by TIME-DIVISION,
/// not coexistence: the embedded relay binds during pairing, before any
/// tunnel exists, and the wire binds after pairing ends — the two never
/// hold the port simultaneously. This lets VPN users reuse the single
/// provider-forwarded port their VPN already maps (public -> local 27050)
/// for the rendezvous too, instead of needing a second unreachable port.
/// Standalone `relay` deployments may still override via argv.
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

/// Non-secret room id both sides derive from the 6-digit code.
/// Domain-separated so a room can never collide with any other use of the
/// code. NOT a secret: knowing the room without the code gets an attacker
/// nothing (SPAKE2 key confirmation gates every payload).
pub fn room_from_code(code: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"p2-room-v1:");
    h.update(code.as_bytes());
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Datagram codec
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Channel: the pairing handshake's UDP-over-relay transport.
//
// Implements the same send_frame/recv_frame shape as pairing.rs's TCP
// framing ([u32 BE length][payload]), so run_pake/exchange_payload can be
// written generically over either transport.
// ---------------------------------------------------------------------------

pub struct UdpRelayChannel {
    socket: UdpSocket,
    server: SocketAddr,
    room: [u8; 32],
    is_host: bool,
    /// Public endpoint of the peer, as reported by the server
    /// (PEERINFO for the host, MATCH for the joiner).
    pub peer_public: Option<String>,
    deadline: Instant,
    last_register: Instant,
    /// Cooperative cancellation from the GUI ("Cancel" button).
    cancel: Arc<AtomicBool>,
    // Joiner-side retransmit bookkeeping.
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
            last_register: Instant::now() - HOST_REREGISTER_EVERY, // register on first use
            cancel,
            last_sent: None,
            last_sent_at: Instant::now(),
        })
    }

    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline || self.cancel.load(Ordering::Relaxed)
    }

    /// Host housekeeping: keep the registration alive while we wait.
    fn host_keepalive(&mut self) {
        if self.is_host && self.last_register.elapsed() >= HOST_REREGISTER_EVERY {
            let msg = encode_msg(ROOM_TY_REGISTER, &self.room, &[]);
            let _ = self.socket.send_to(&msg, self.server);
            self.last_register = Instant::now();
        }
    }

    /// Initial blocking REGISTER + ACK (called once by the host).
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

    /// Blocking QUERY until the server reports a live host. Returns the
    /// host's public "ip:port".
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

    /// One server datagram, validated. Ok(None) = poll timed out.
    fn recv_raw(&mut self) -> io::Result<Option<(u8, [u8; 32], Vec<u8>)>> {
        let mut buf = vec![0u8; 2048];
        match self.socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                if src != self.server {
                    return Ok(None); // only trust the server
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

    /// Send one pairing frame through the relay.
    pub fn send_frame(&mut self, bytes: &[u8]) -> io::Result<()> {
        let msg = encode_msg(ROOM_TY_RELAY, &self.room, bytes);
        self.socket.send_to(&msg, self.server)?;
        self.last_sent = Some(msg);
        Ok(())
    }

    /// Receive one pairing frame through the relay. The joiner retransmits
    /// its last frame every 800 ms while waiting (relayed UDP drops);
    /// the host only responds and interleaves its registration keepalive.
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
                Some(_) => {} // ACK/MATCH/foreign room noise — skip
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

// ---------------------------------------------------------------------------
// Server ("relay" subcommand). Single-threaded UDP loop; one HashMap entry
// per room. Nothing here is confidential — it only maps rooms to public
// endpoints and shuttles opaque frames.
// ---------------------------------------------------------------------------

struct Room {
    /// Host's NAT-mapped public endpoint and last-registration time.
    host: Option<(SocketAddr, Instant)>,
    /// Joiner's endpoint once the first relayed frame arrives.
    joiner: Option<SocketAddr>,
}

/// Blocking loop; call from the `relay` subcommand. Binds every local IPv4.
/// Stop only via process exit (the subcommand owns it forever).
pub fn serve_relay(port: u16) -> io::Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    serve_relay_until(port, &stop)
}

/// Embeddable variant for the GUI: `stop` polled between events; on true the
/// listener is dropped and Ok(()) returns, leaving no port held.
pub fn serve_relay_until(port: u16, stop: &Arc<AtomicBool>) -> io::Result<()> {
    let socket = match UdpSocket::bind(("0.0.0.0", port)) {
        Ok(s) => s,
        Err(e) => {
            // Sharing the wire port means a LIVE tunnel wire can already hold
            // it when the user re-pairs. Fail loudly (with the actionable
            // cause) instead of dying silently inside a detached thread.
            event("pairing_relay_bind_failed", json!({
                "port": port,
                "error": e.to_string(),
                "hint": "an active tunnel wire may already hold this port — disconnect the tunnel before re-pairing",
            }));
            return Err(e);
        }
    };
    println!("p2 rendezvous relay listening on 0.0.0.0:{port}");
    let mut rooms: HashMap<[u8; 32], Room> = HashMap::new();
    let mut buf = vec![0u8; 4096];

    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        // Expire stale registrations (housekeeping piggy-backed on the recv
        // timeout rather than a timer thread).
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let event = match socket.recv_from(&mut buf) {
            Ok(v) => Some(v),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        if event.is_none() {
            let now = Instant::now();
            rooms.retain(|_, r| {
                r.host.map(|(_, t)| now.duration_since(t) < HOST_REGISTRATION_TTL)
                    .unwrap_or(false)
            });
            continue;
        }
        let (n, src) = event.unwrap();
        buf.truncate(n);
        let Some((ty, room, payload)) = decode_msg(&buf) else {
            crate::gateway::event("pairing_relay_bad_datagram", serde_json::json!({
                "bytes": n,
                "from": src.to_string(),
            }));
            continue;
        };
        let entry = rooms.entry(room).or_insert(Room { host: None, joiner: None });

        // Observability tap: every accepted datagram, type-tagged. The room
        // is a non-secret hash of the code, but only its first two bytes are
        // logged so a pasted capture cannot be correlated to a specific
        // pairing session by whoever hosted the relay.
        crate::gateway::event("pairing_relay_datagram", serde_json::json!({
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
                        let addr = host_addr.to_string();
                        let _ = socket.send_to(
                            &encode_msg(ROOM_TY_MATCH, &room, addr.as_bytes()),
                            src,
                        );
                    }
                }
            }
            ROOM_TY_RELAY => {
                // Record/refresh the joiner endpoint; forward to the other side.
                let is_joiner = entry
                    .host
                    .map(|(a, _)| a != src)
                    .unwrap_or(true);
                if is_joiner {
                    let first = entry.joiner != Some(src);
                    entry.joiner = Some(src);
                    if let Some((host_addr, _)) = &entry.host {
                        if first {
                            // Tell the host where the joiner really is, once.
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

/// Resolve a "host[:port]" or "ip[:port]" rendezvous-server address.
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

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
}
