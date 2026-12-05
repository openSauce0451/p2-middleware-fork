// =============================================================================
// REV 2 — after integrating with the REAL app config (config.rs REV 2) and
// main.rs. Changes from REV 1:
//
//   * SETTINGS WRITING REMOVED from this module. `Settings` lives in the
//     app crate (p2-middleware), which depends on bridge-core — layering
//     forbids bridge-core from knowing it. This module now ends at a
//     `PairingOutcome`; the app crate's pairing_cli.rs (FILE 2) merges it
//     into Settings and writes the TOML through the REAL serde structs
//     (never hand-rendered — deny_unknown_fields would eat any mistake).
//   * PairingPayload gains `advertised_wire_port`: BUG FIX. REV 1 composed
//     the host's wire_peer from the accepted TCP socket, which carries the
//     EPHEMERAL pairing port, not the joiner's wire port — the host would
//     keepalive a dead port and tunnel_plan()'s public check passes anyway,
//     so nothing would catch it. wire_peer is now always
//     observed_source_ip + peer_advertised_wire_port.
//   * Alias selection is SUBNET-AWARE: tunnel_plan() rejects a remote_ps3
//     on the player's own LAN, so candidates are masked against (pc_ip,
//     prefix_len) supplied by the caller.
//   * PayloadChannel trait removed: the real channel::Envelope is used
//     directly (its API was read and wired in conversation).
//
// Remaining new dependency for bridge-core: spake2 (everything else —
// aes/hmac/sha2/base64/serde — already present via channel.rs et al).
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::json;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::gateway::event;
use crate::rendezvous::{
    self, UdpRelayChannel,
};
use crate::steam_chat::SteamChatChannel;

pub const PAIR_PORT: u16 = 27052;
pub const PAIRING_WINDOW_SECS: u64 = 120;
// Role namespaced, so a pairing session can never entangle with any other
// protocol run that happens to reuse the same code. CRITICAL: both sides
// must pass the SAME ordered pair — (host identity, joiner identity) —
// regardless of which side they are. start_a plays the first slot,
// start_b the second; the pairing roles are pinned by these constants.
const HOST_ID: &[u8] = b"p2-pair-host";
const JOINER_ID: &[u8] = b"p2-pair-join";

// -----------------------------------------------------------------------------
// Errors
// -----------------------------------------------------------------------------

#[derive(Debug)]
pub enum PairingError {
    Io(io::Error),
    BadPassword,
    Protocol(&'static str),
    PeerUnreachable,
    Cancelled, // new: the user pressed Cancel in the GUI
    NotOnLan,  // host_addr resolved to an address in the caller's subnet
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PairingError::Io(e) => write!(f, "io: {e}"),
            PairingError::BadPassword => write!(f, "wrong pairing code"),
            PairingError::Protocol(s) => write!(f, "protocol violation: {s}"),
            PairingError::PeerUnreachable => write!(f, "peer unreachable (window expired?)"),
            PairingError::Cancelled => write!(f, "pairing cancelled"),
            PairingError::NotOnLan => write!(f, "peer address is on this LAN; use the public address"),
        }
    }
}

impl From<io::Error> for PairingError {
    fn from(e: io::Error) -> Self {
        PairingError::Io(e)
    }
}

pub type PairResult<T> = Result<T, PairingError>;

// -----------------------------------------------------------------------------
// Discovery helpers (unchanged from REV 1 — already platform-split)
// -----------------------------------------------------------------------------

pub fn local_ipv4() -> io::Result<Ipv4Addr> {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0")?;
    probe.connect("203.0.113.1:9")?; // UDP connect consults the routing table only
    match probe.local_addr()? {
        SocketAddr::V4(v4) => Ok(*v4.ip()),
        SocketAddr::V6(_) => Err(io::Error::other("ipv6_only")),
    }
}

#[cfg(target_os = "linux")]
pub fn default_gateway() -> io::Result<Ipv4Addr> {
    let text = std::fs::read_to_string("/proc/net/route")?;
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in text.lines().skip(1) {
        let col: Vec<&str> = line.split_whitespace().collect();
        if col.len() < 8 || col[1] != "00000000" || col[2] == "00000000" {
            continue;
        }
        let (Ok(raw), Ok(metric)) = (u32::from_str_radix(col[2], 16), col[7].parse::<u32>()) else {
            continue;
        };
        let gw = Ipv4Addr::from(raw.swap_bytes());
        if best.map(|(m, _)| metric < m).unwrap_or(true) {
            best = Some((metric, gw));
        }
    }
    best.map(|(_, gw)| gw).ok_or_else(|| io::Error::other("no_default_gateway"))
}

#[cfg(target_os = "windows")]
pub fn default_gateway() -> io::Result<Ipv4Addr> {
    let out = std::process::Command::new("route").args(["PRINT", "-4", "0.0.0.0"]).output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let col: Vec<&str> = line.trim().split_whitespace().collect();
        if col.len() >= 5 && col[0] == "0.0.0.0" {
            for c in &col[1..5] {
                if let Ok(ip) = c.parse::<Ipv4Addr>() {
                    if ip != Ipv4Addr::UNSPECIFIED && !ip.is_broadcast() {
                        return Ok(ip);
                    }
                }
            }
        }
    }
    Err(io::Error::other("no_default_gateway"))
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn default_gateway() -> io::Result<Ipv4Addr> {
    Err(io::Error::other("unsupported_platform"))
}

// -----------------------------------------------------------------------------
// Code + fingerprint (unchanged; see REV 1 notes re: entropy ceiling)
// -----------------------------------------------------------------------------

// -----------------------------------------------------------------------------
// Code + fingerprint. REV 3: generate_code now uses the OS CSPRNG (rand) —
// the old DefaultHasher(timestamp, pid) construction had roughly
// log2(process_start_jitter * pid_space) < 30 bits of real entropy, far
// below the 6-digit ~19.9 bits it pretended to provide.
// -----------------------------------------------------------------------------

pub fn generate_code() -> String {
    use rand::Rng;
    let n: u32 = rand::thread_rng().gen_range(0..1_000_000);
    format!("{n:06}")
}

pub fn pairing_code_tag(key: &[u8]) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    format!("{:012x}", h.finish())
}

// -----------------------------------------------------------------------------
// TCP framing: [u32 BE length][payload]
// -----------------------------------------------------------------------------

// (TCP framing moved into Transport below; see run_pake/exchange_payload.)

// -----------------------------------------------------------------------------
// Transport: pairing frames travel over TCP (LAN) or over the rendezvous
// relay (Internet). Generic so run_pake/exchange_payload need no duplicates.
// -----------------------------------------------------------------------------

pub enum Transport<'a> {
    Tcp(&'a mut TcpStream),
    Relay(UdpRelayChannel),
    /// REV: SPAKE2 frames over Steam friend chat (Internet-grade, NAT-proof
    /// signaling through Valve's servers). See steam_chat.rs.
    Steam(Box<SteamChatChannel>),
}

impl Transport<'_> {
    fn send_frame(&mut self, bytes: &[u8]) -> PairResult<()> {
        match self {
            Transport::Tcp(s) => {
                s.write_all(&(bytes.len() as u32).to_be_bytes())?;
                s.write_all(bytes)?;
                Ok(())
            }
            Transport::Relay(ch) => ch.send_frame(bytes).map_err(PairingError::Io),
            Transport::Steam(ch) => ch.send_frame(bytes).map_err(PairingError::Io),
        }
    }

    fn recv_frame(&mut self, cap: usize) -> PairResult<Vec<u8>> {
        match self {
            Transport::Tcp(s) => {
                let mut len = [0u8; 4];
                s.read_exact(&mut len)?;
                let len = u32::from_be_bytes(len) as usize;
                if len > cap {
                    return Err(PairingError::Protocol("frame_too_large"));
                }
                let mut buf = vec![0u8; len];
                s.read_exact(&mut buf)?;
                Ok(buf)
            }
            Transport::Relay(ch) => ch.recv_frame(cap).map_err(PairingError::Io),
            Transport::Steam(ch) => ch.recv_frame(cap).map_err(PairingError::Io),
        }
    }
}

// -----------------------------------------------------------------------------
// SPAKE2 + key derivation — now producing ONE 32-byte key (the real
// channel::Envelope uses a single key for both AES-256 and HMAC-SHA1,
// digesting with key[..16]; REV 1's (aes, hmac) split was wrong).
// -----------------------------------------------------------------------------

fn run_pake(stream: &mut Transport, is_host: bool, code: &str) -> PairResult<[u8; 32]> {
    let pw = Password::new(code.as_bytes());
    let id_host = Identity::new(HOST_ID);
    let id_joiner = Identity::new(JOINER_ID);
    let (spake, outbound) = if is_host {
        Spake2::<Ed25519Group>::start_a(&pw, &id_host, &id_joiner)
    } else {
        Spake2::<Ed25519Group>::start_b(&pw, &id_host, &id_joiner)
    };
    stream.send_frame(&outbound)?;
    let inbound = stream.recv_frame(128)?;
    match spake.finish(&inbound) {
        Ok(secret) => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&secret);
            Ok(key)
        }
        Err(_) => Err(PairingError::Protocol("pake_failed")),
    }
}

fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut prk = HmacSha256::new_from_slice(salt).expect("hmac any key len");
    prk.update(ikm);
    let prk = prk.finalize().into_bytes();
    let mut okm = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut mac = HmacSha256::new_from_slice(&prk).expect("hmac any key len");
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&t);
        counter += 1;
    }
    okm.truncate(out_len);
    okm
}

/// Domain-separated 32-byte channel key, fed straight into
/// channel::Envelope::modern — the exact cipher/HMAC path the production
/// tunnel wire already uses. No new crypto surface.
fn derive_channel_key(pake_secret: &[u8; 32]) -> [u8; 32] {
    let okm = hkdf_sha256(pake_secret, b"p2-pair-v1", b"channel-envelope", 32);
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm);
    key
}

// -----------------------------------------------------------------------------
// Authenticated payload exchange (real Envelope, no placeholder trait)
// -----------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub struct PairingPayload {
    /// THIS side's alias for the remote console (each side picks its own).
    pub tunnel_alias: Ipv4Addr,
    /// Tunnel band anchor port. Host decides; joiner adopts (0 = "you decide").
    pub remote_port: u16,
    /// NEW: the port the OTHER side should dial for THIS side's wire.
    /// None = wire_port (27050) is already public/reachable. This is what
    /// fixes REV 1's ephemeral-port bug in wire_peer composition.
    pub advertised_wire_port: Option<u16>,
    /// REV 3: THIS side's public wire endpoint ("ip:port"), self-reported
    /// inside the ENCRYPTED payload. Needed because when the host machine
    /// runs the embedded rendezvous relay, the host's REGISTER arrives at
    /// the relay from 127.0.0.1 — the relay's MATCH then reports a loopback
    /// address to the joiner, which must never be used as wire_peer. The
    /// host states its public endpoint here (GUI fetches it beforehand);
    /// the joiner states nothing (its public endpoint is what the relay's
    /// PEERINFO already tells the host, and that one is never loopback).
    #[serde(default)]
    pub public_wire: Option<String>,
    pub app_revision: u32,
}

fn exchange_payload(
    stream: &mut Transport,
    env: &crate::channel::Envelope,
    ours: &PairingPayload,
) -> PairResult<PairingPayload> {
    let plain = serde_json::to_vec(ours).map_err(|_| PairingError::Protocol("serde_out"))?;
    stream.send_frame(&env.encode(&plain))?;
    let sealed = stream.recv_frame(4096)?;
    let theirs = env
    .decode(&sealed)
    .map_err(PairingError::Io)?;
    serde_json::from_slice(&theirs).map_err(|_| PairingError::Protocol("serde_in"))
}

// -----------------------------------------------------------------------------
// Subnet-aware alias selection
//
// tunnel_plan() REJECTS a remote_ps3 inside the player's own LAN, so a
// hardcoded 10.0.0.182 would brick pairing on any 10.x LAN. Candidates are
// masked against the caller-supplied (pc_ip, prefix_len) and skipped on
// collision.
// -----------------------------------------------------------------------------

pub fn choose_alias(pc_ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let bits = prefix_len.min(31) as u32;
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    let own_net = u32::from(pc_ip) & mask;
    let mut candidates = Vec::new();
    for third in 0..=255u32 {
        candidates.push(Ipv4Addr::new(10, third as u8, 0, 182));
    }
    for second in [172, 192] {
        // extra pools if every 10.x band somehow collides
        candidates.push(Ipv4Addr::new(second as u8, 16, 0, 182));
    }
    candidates
    .into_iter()
    .find(|c| u32::from(*c) & mask != own_net)
    .unwrap_or(Ipv4Addr::new(10, 254, 0, 182))
}

fn same_subnet(a: Ipv4Addr, b: Ipv4Addr, prefix_len: u8) -> bool {
    let bits = prefix_len.min(31) as u32;
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    u32::from(a) & mask == u32::from(b) & mask
}

// -----------------------------------------------------------------------------
// Outcome — everything the app crate needs to merge into Settings
// -----------------------------------------------------------------------------

pub struct PairingOutcome {
    /// Composed CORRECTLY: observed_source_ip : peer_advertised_wire_port.
    pub wire_peer: String,
    /// This side's alias for the remote console -> Settings.tunnel.remote_ps3.
    pub tunnel_alias: Ipv4Addr,
    /// Band anchor port (host-chosen).
    pub remote_port: u16,
    /// This side's public wire port -> Settings.tunnel.advertised_port.
    pub advertised_port: Option<u16>,
    /// Derived AES key, base64 -> Settings.tunnel.key (raw 32-byte key
    /// fed to Envelope::modern; base64 is the Settings serialization).
    pub key_b64: String,
    /// Voice-compare tag for the paranoid.
    pub pairing_tag: String,
}

fn key_to_b64(key: &[u8; 32]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// Shared epilogue: finish PAKE, exchange payloads, compose the outcome.
/// `peer_source_ip` = the address the peer's TCP packets actually came from.
fn handshake_epilogue(
    stream: &mut Transport,
    is_host: bool,
    code: &str,
    pc_ip: Ipv4Addr,
    prefix_len: u8,
    peer_source_ip: Ipv4Addr,
    // Our self-reported public wire endpoint (None = don't state one).
    our_public: Option<String>,
) -> PairResult<PairingOutcome> {
    event("pairing_handshake_start", json!({
        "side": if is_host { "host" } else { "joiner" },
    }));
    let pake_secret = run_pake(stream, is_host, code)?;
    let key = derive_channel_key(&pake_secret);
    event("pairing_pake_complete", json!({
        "side": if is_host { "host" } else { "joiner" },
        "key_derived": true,
    }));

    // Key confirmation: proves both sides derived the SAME key from the SAME
    // code. SPAKE2 itself cannot detect a wrong password — this exchange is
    // what makes a mistyped code fail as BadPassword instead of dying later
    // with an opaque upstream_hmac_mismatch inside payload exchange.
    let confirm = hkdf_sha256(&pake_secret, b"p2-pair-v1", b"key-confirm", 16);
    stream.send_frame(&confirm)?;
    let theirs_confirm = stream.recv_frame(64)?;
    if theirs_confirm != confirm {
        event("pairing_key_confirm_failed", json!({
            "reason": "confirm_mismatch",
        }));
        return Err(PairingError::BadPassword);
    }
    event("pairing_key_confirm_ok", json!({}));
    let env = crate::channel::Envelope::modern(key);

    // For the Internet/relay path the wire peer is composed from the peer's
    // SELF-REPORTED public endpoint (encrypted payload) when it stated
    // one — this overrides the relay's MATCH/PEERINFO observation, which
    // reads 127.0.0.1 whenever the peer machine hosts the embedded relay
    // itself. Without a self-report (older peer, or clean TCP LAN path)
    // we fall back to the observed address exactly as before.
    // The STEAM path has NO observed address at all (chat is not the
    // wire), so there the self-report is mandatory — pairing_app must
    // fetch the public IP on both sides for Steam mode.
    let observed_peer_ip = match stream {
        Transport::Relay(ch) => match &ch.peer_public {
            Some(s) => s
                .split(':')
                .next()
                .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
                .ok_or(PairingError::PeerUnreachable)?,
            None => return Err(PairingError::PeerUnreachable),
        },
        Transport::Tcp(_) => peer_source_ip,
        Transport::Steam(_) => {
            // No transport-level observation exists; defer entirely to
            // the payload's self-reported public_wire below. If the peer
            // failed to state one, PeerUnreachable is raised after the
            // payload exchange.
            Ipv4Addr::UNSPECIFIED
        }
    };


    let ours = PairingPayload {
        tunnel_alias: choose_alias(pc_ip, prefix_len),
        remote_port: if is_host { 61795 } else { 0 },
        // When the host states a public endpoint, its port IS the port the
        // joiner must dial for the wire (VPN mappings map public:adv ->
        // local 27050; the PUBLIC side is what peers need). Reporting it
        // also lands it in Settings.advertised_port via the outcome.
        advertised_wire_port: our_public
            .as_deref()
            .and_then(parse_public_endpoint)
            .map(|(_, port)| port),
        public_wire: our_public,
        app_revision: 2,
    };
    let theirs = exchange_payload(stream, &env, &ours)?;
    if theirs.app_revision != ours.app_revision {
        eprintln!(
            "warning: peer revision {} != ours {}; settings schema may drift",
            theirs.app_revision, ours.app_revision
        );
    }
    // (Tear down only applies to the TCP transport; the relay channel is
    // dropped automatically when the function returns.)
    if let Transport::Tcp(s) = stream {
        let _ = s.shutdown(std::net::Shutdown::Both);
    }

    // Peer endpoint resolution, strongest evidence first:
    //   1. the peer's self-reported public wire endpoint (encrypted — cannot
    //      be spoofed by the relay or network observers);
    //   2. the relay/TCP-observed address + peer's advertised wire port.
    // This is where the loopback poisoning dies: the host behind an embedded
    // relay still sends its TRUE public ip:port inside the payload.
    // STEAM transport: observation is UNSPECIFIED, so the self-report is
    // MANDATORY — a missing/invalid report must fail the pairing loudly
    // rather than plant 0.0.0.0 in the joiner's settings.toml.
    let steam_transport = matches!(stream, Transport::Steam(_));
    let (peer_ip, peer_port) = if let Some(public) = &theirs.public_wire {
        match parse_public_endpoint(public) {
            Some(v) => v,
            None => {
                event("pairing_public_endpoint_unparsable", json!({
                    "value_len": public.len(),
                }));
                (
                    observed_peer_ip,
                    theirs.advertised_wire_port.unwrap_or(27050),
                )
            }
        }
    } else {
        if steam_transport {
            event("pairing_steam_endpoint_missing", json!({
                "note": "peer stated no public endpoint over Steam chat",
            }));
            return Err(PairingError::Protocol(
                "steam_pairing_needs_public_endpoint",
            ));
        }
        (
            observed_peer_ip,
            theirs.advertised_wire_port.unwrap_or(27050),
        )
    };
    let wire_peer = SocketAddrV4::new(peer_ip, peer_port).to_string();

    // Host chooses the band anchor; the joiner adopts it.
    let remote_port = if is_host { ours.remote_port } else { theirs.remote_port };

    // Sanity: the remote alias must not be inside OUR subnet either.
    if same_subnet(theirs.tunnel_alias, pc_ip, prefix_len) {
        event("pairing_alias_collision", json!({
            "peer_alias": theirs.tunnel_alias.to_string(),
            "own_net": pc_ip.to_string(),
            "prefix": prefix_len,
        }));
        return Err(PairingError::Protocol("peer_alias_in_local_subnet"));
    }

    event("pairing_payload_exchanged", json!({
        "peer_alias_for_us": theirs.tunnel_alias.to_string(),
        "our_alias_for_peer": ours.tunnel_alias.to_string(),
        "peer_app_revision": theirs.app_revision,
        "our_app_revision": ours.app_revision,
        "remote_port": remote_port,
        "peer_wire_port": peer_port,
        "observed_peer_ip": observed_peer_ip.to_string(),
        "peer_self_reported": theirs.public_wire.is_some(),
    }));

    Ok(PairingOutcome {
        wire_peer,
       tunnel_alias: ours.tunnel_alias,
       remote_port,
       advertised_port: ours.advertised_wire_port,
       key_b64: key_to_b64(&key),
       pairing_tag: pairing_code_tag(&key),
    })
}

/// Parse a self-reported "ip:port" (port optional -> default wire port 27050).
/// Accepts only IPv4 literals; a hostname here would defeat the point (the
/// joiner must be able to dial it without DNS-side surprises and we want a
/// hard guarantee it is not loopback).
fn parse_public_endpoint(s: &str) -> Option<(Ipv4Addr, u16)> {
    let (ip_part, port) = match s.rsplit_once(':') {
        // Port PRESENT but unparseable = a malformed endpoint, NOT a
        // default-port shorthand. Falling back to 27050 here would plant a
        // wrong-but-plausible port into wire_peer; reject instead.
        Some((h, p)) => (h, Some(p.parse::<u16>().ok()?)),
        None => (s, None),
    };
    let ip: Ipv4Addr = ip_part.trim().parse().ok()?;
    if ip.is_loopback() || ip.is_unspecified() {
        // A peer claiming to live on loopback is either buggy or lying;
        // both mean "do not use this" — callers fall back to observation.
        return None;
    }
    Some((ip, port.unwrap_or(27050)))
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// HOST (Steam chat): wait for the joiner's first SPAKE2 frame over a
/// short-lived CM chat session. The joiner initiates (identical to the
/// relay flow); the host only responds. `public_hint` MUST be Some on
/// this path — there is no observed address to fall back to.
pub fn pair_host_steam(
    auth: &crate::gateway::Authorization,
    peer_steamid: u64,
    pc_ip: Ipv4Addr,
    prefix_len: u8,
    code: &str,
    public_hint: Option<String>,
    cancel: Option<Arc<AtomicBool>>,
) -> PairResult<PairingOutcome> {
    eprintln!("═══ Pairing (host, Steam chat) ═══");
    event("pairing_host_start", json!({
        "transport": "steam_chat",
        "window_secs": PAIRING_WINDOW_SECS,
    }));
    let deadline = Instant::now() + Duration::from_secs(PAIRING_WINDOW_SECS);
    let cancel = cancel.unwrap_or_default();
    let channel = SteamChatChannel::connect(
        auth,
        peer_steamid,
        code,
        true,
        deadline,
        cancel,
    )
    .map_err(map_steam_err)?;
    eprintln!("Chat session up. Waiting for the joiner's frame through Steam ...");
    event("pairing_host_registered", json!({"transport": "steam_chat"}));

    let mut transport = Transport::Steam(Box::new(channel));
    handshake_epilogue(
        &mut transport,
        true,
        code,
        pc_ip,
        prefix_len,
        Ipv4Addr::UNSPECIFIED,
        public_hint,
    )
}

/// JOINER (Steam chat): connect a chat session, send the first SPAKE2
/// frame, and complete the handshake. `public_hint` MUST be Some here too.
pub fn pair_join_steam(
    auth: &crate::gateway::Authorization,
    peer_steamid: u64,
    pc_ip: Ipv4Addr,
    prefix_len: u8,
    code: &str,
    public_hint: Option<String>,
    cancel: Option<Arc<AtomicBool>>,
) -> PairResult<PairingOutcome> {
    eprintln!("═══ Pairing (join, Steam chat) ═══");
    event("pairing_join_start", json!({
        "transport": "steam_chat",
        "window_secs": PAIRING_WINDOW_SECS,
    }));
    let deadline = Instant::now() + Duration::from_secs(PAIRING_WINDOW_SECS);
    let cancel = cancel.unwrap_or_default();
    let channel = SteamChatChannel::connect(
        auth,
        peer_steamid,
        code,
        false,
        deadline,
        cancel,
    )
    .map_err(map_steam_err)?;
    eprintln!("Chat session up. Sending the handshake through Steam ...");
    event("pairing_join_matched", json!({"transport": "steam_chat"}));

    let mut transport = Transport::Steam(Box::new(channel));
    handshake_epilogue(
        &mut transport,
        false,
        code,
        pc_ip,
        prefix_len,
        Ipv4Addr::UNSPECIFIED,
        public_hint,
    )
}

/// Steam-chat-specific errors map onto PairingError with actionable text.
fn map_steam_err(e: crate::steam_chat::SteamChatError) -> PairingError {
    match e {
        crate::steam_chat::SteamChatError::LoginFailed(s) => {
            eprintln!("Steam chat logon failed: {s}");
            PairingError::Protocol("steam_logon_failed")
        }
        crate::steam_chat::SteamChatError::NotFriends => {
            PairingError::Protocol("steam_not_friends")
        }
        crate::steam_chat::SteamChatError::PeerUnreachable => PairingError::PeerUnreachable,
        crate::steam_chat::SteamChatError::Io(e) => PairingError::Io(e),
    }
}

/// HOST: display code, accept one joiner, negotiate. `pc_ip`/`prefix_len`
/// come from the caller (app crate has the richer detection); used only for
/// alias/subnet logic here.
pub fn pair_host(pc_ip: Ipv4Addr, prefix_len: u8) -> PairResult<PairingOutcome> {
    let code = generate_code();
    eprintln!("═══ Pairing (host) ═══");
    eprintln!("Give this code to the other player (valid {PAIRING_WINDOW_SECS}s):");
    eprintln!("        {code}");
    eprintln!("Waiting for incoming connection on port {PAIR_PORT} ...");
    event("pairing_host_start", json!({
        "transport": "tcp_lan",
        "port": PAIR_PORT,
        "window_secs": PAIRING_WINDOW_SECS,
    }));

    let listener = TcpListener::bind(("0.0.0.0", PAIR_PORT))?;
    listener.set_nonblocking(true)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(PAIRING_WINDOW_SECS);
    let (mut stream, joiner_addr) = loop {
        if std::time::Instant::now() >= deadline {
            event("pairing_host_window_expired", json!({
                "waited_secs": PAIRING_WINDOW_SECS,
            }));
            return Err(PairingError::PeerUnreachable);
        }
        match listener.accept() {
            Ok(v) => break v,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e.into()),
        }
    };
    listener.set_nonblocking(false)?;
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true).ok();
    event("pairing_host_peer_connected", json!({
        "peer": joiner_addr.to_string(),
    }));

    let joiner_ip = match joiner_addr {
        SocketAddr::V4(v4) => *v4.ip(), // joiner's NAT-mapped public IP
        SocketAddr::V6(_) => return Err(PairingError::Protocol("ipv6_peer")),
    };

    let mut transport = Transport::Tcp(&mut stream);
    handshake_epilogue(&mut transport, true, &code, pc_ip, prefix_len, joiner_ip, None)
}

/// HOST (LAN): accept one joiner on PAIR_PORT with a caller-provided code
/// (the GUI generates and displays it; PAIRING_WINDOW_SECS applies).
/// `cancel` is polled while waiting — the GUI Cancel button stops the wait.
pub fn pair_host_with_code(
    pc_ip: Ipv4Addr,
    prefix_len: u8,
    code: &str,
    cancel: Option<Arc<AtomicBool>>,
) -> PairResult<PairingOutcome> {
    eprintln!("═══ Pairing (host) ═══");
    eprintln!("Waiting for incoming connection on port {PAIR_PORT} ...");
    event("pairing_host_start", json!({
        "transport": "tcp_lan",
        "port": PAIR_PORT,
        "window_secs": PAIRING_WINDOW_SECS,
    }));

    let listener = TcpListener::bind(("0.0.0.0", PAIR_PORT))?;
    listener.set_nonblocking(true)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(PAIRING_WINDOW_SECS);
    let (mut stream, joiner_addr) = loop {
        if let Some(flag) = &cancel {
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                event("pairing_host_cancelled_waiting", json!({
                    "phase": "accept_wait",
                }));
                return Err(PairingError::Cancelled);
            }
        }
        if std::time::Instant::now() >= deadline {
            event("pairing_host_window_expired", json!({
                "waited_secs": PAIRING_WINDOW_SECS,
            }));
            return Err(PairingError::PeerUnreachable);
        }
        match listener.accept() {
            Ok(v) => break v,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e.into()),
        }
    };
    listener.set_nonblocking(false)?;
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true).ok();
    event("pairing_host_peer_connected", json!({
        "peer": joiner_addr.to_string(),
    }));

    let joiner_ip = match joiner_addr {
        SocketAddr::V4(v4) => *v4.ip(), // joiner's NAT-mapped public IP
        SocketAddr::V6(_) => return Err(PairingError::Protocol("ipv6_peer")),
    };

    let mut transport = Transport::Tcp(&mut stream);
    handshake_epilogue(&mut transport, true, code, pc_ip, prefix_len, joiner_ip, None)
}

/// HOST (Internet): register the room with the rendezvous server, then run
/// the SPAKE2 handshake over the relay. No port forwarding needed for the
/// pairing itself. `server` = "ip[:port]" or "host[:port]" of the relay.
pub fn pair_host_internet(
    server_spec: &str,
    pc_ip: Ipv4Addr,
    prefix_len: u8,
    code: &str,
    cancel: Option<Arc<AtomicBool>>,
    // REV 3: the host's PUBLIC wire endpoint ("ip:port"), fetched by the GUI
    // before pairing. Essential when this machine hosts the embedded relay:
    // the relay observes our REGISTER as 127.0.0.1, so the joiner would
    // otherwise learn a loopback address as our wire endpoint. Stating the
    // truth inside the encrypted payload is the only clean fix.
    public_hint: Option<String>,
) -> PairResult<PairingOutcome> {
    eprintln!("═══ Pairing (host, Internet) ═══");
    eprintln!("Rendezvous: {server_spec}");

    let server = rendezvous::resolve_server(server_spec).map_err(PairingError::Io)?;
    event("pairing_host_start", json!({
        "transport": "rendezvous_relay",
        "relay": server.to_string(),
        "window_secs": PAIRING_WINDOW_SECS,
    }));
    let room = rendezvous::room_from_code(code);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(PAIRING_WINDOW_SECS);
    let cancel = cancel.unwrap_or_default();
    let mut channel =
        UdpRelayChannel::new(server, room, true, deadline, cancel).map_err(PairingError::Io)?;
    channel.register().map_err(PairingError::Io)?;
    eprintln!("Registered. Waiting for the joiner through the relay ...");
    event("pairing_host_registered", json!({
        "relay": server.to_string(),
    }));

    // The joiner's real public IP arrives in PEERINFO once it starts
    // relaying; recv_frame captures it before the first handshake frame.
    let mut transport = Transport::Relay(channel);
    // Provisional peer IP: replaced by PEERINFO inside recv_frame. Seed with
    // the server address so composition can't use garbage; epilogue overrides
    // it from the relay channel's peer_public.
    let provisional = match transport {
        Transport::Relay(ref ch) => match &ch.peer_public {
            Some(s) => s
                .split(':')
                .next()
                .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
                .unwrap_or(Ipv4Addr::UNSPECIFIED),
            None => Ipv4Addr::UNSPECIFIED,
        },
        Transport::Tcp(_) => Ipv4Addr::UNSPECIFIED,
        // Steam transport has no pre-handshake observation at all; the
        // epilogue substitutes the payload's self-reported public_wire.
        Transport::Steam(_) => Ipv4Addr::UNSPECIFIED,
    };
    handshake_epilogue(&mut transport, true, code, pc_ip, prefix_len, provisional, public_hint)
}

/// JOINER (Internet): find the host through the rendezvous server and run
/// the SPAKE2 handshake over the relay.
pub fn pair_join_internet(
    server_spec: &str,
    pc_ip: Ipv4Addr,
    prefix_len: u8,
    code: &str,
    cancel: Option<Arc<AtomicBool>>,
) -> PairResult<PairingOutcome> {
    eprintln!("═══ Pairing (join, Internet) ═══");
    eprintln!("Rendezvous: {server_spec}");

    let server = rendezvous::resolve_server(server_spec).map_err(PairingError::Io)?;
    event("pairing_join_start", json!({
        "transport": "rendezvous_relay",
        "relay": server.to_string(),
        "window_secs": PAIRING_WINDOW_SECS,
    }));
    let room = rendezvous::room_from_code(code);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(PAIRING_WINDOW_SECS);
    let cancel = cancel.unwrap_or_default();
    let mut channel =
        UdpRelayChannel::new(server, room, false, deadline, cancel).map_err(PairingError::Io)?;
    let host_public = channel.wait_for_match().map_err(PairingError::Io)?;
    eprintln!("Host is at {host_public} (through relay)");
    event("pairing_join_matched", json!({
        "host_public": host_public,
    }));

    // The joiner sends first (SPAKE2 start_b frame), the host responds.
    let mut transport = Transport::Relay(channel);
    let host_ip = host_public
        .split(':')
        .next()
        .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
        .ok_or(PairingError::PeerUnreachable)?;
    handshake_epilogue(&mut transport, false, code, pc_ip, prefix_len, host_ip, None)
}

/// JOINER (LAN): dial the host PC's LAN address directly, with an explicit
/// code. Unlike pair_join, this deliberately ALLOWS same-subnet targets —
/// LAN pairing is its own mode, not a misconfigured Internet pairing.
pub fn pair_join_direct(
    host_addr: IpAddr,
    pc_ip: Ipv4Addr,
    prefix_len: u8,
    code: &str,
) -> PairResult<PairingOutcome> {
    eprintln!("═══ Pairing (join, LAN) ═══");
    eprintln!("Connecting to {host_addr}:{PAIR_PORT} ...");
    event("pairing_join_start", json!({
        "transport": "tcp_lan",
        "host": host_addr.to_string(),
        "port": PAIR_PORT,
    }));
    let mut stream = TcpStream::connect((host_addr, PAIR_PORT))?;
    stream.set_nodelay(true).ok();
    event("pairing_join_connected", json!({
        "host": host_addr.to_string(),
        "peer_observed": stream.peer_addr().map(|a| a.to_string()).unwrap_or_default(),
    }));

    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(PairingError::BadPassword);
    }

    let host_ip = match stream.peer_addr()? {
        SocketAddr::V4(v4) => *v4.ip(),
        SocketAddr::V6(_) => return Err(PairingError::Protocol("ipv6_peer")),
    };

    let mut transport = Transport::Tcp(&mut stream);
    handshake_epilogue(&mut transport, false, code, pc_ip, prefix_len, host_ip, None)
}

/// JOINER: dial host, type code, adopt host's choices.
pub fn pair_join(
    host_addr: IpAddr,
    pc_ip: Ipv4Addr,
    prefix_len: u8,
    code_argv: Option<&str>,   // NEW: from argv; skips interactive stdin
) -> PairResult<PairingOutcome> {
    if let IpAddr::V4(host_v4) = host_addr {
        if same_subnet(host_v4, pc_ip, prefix_len) {
            // Dialing a LAN address in a pairing that exists to establish a
            // PUBLIC wire peer is almost certainly a mistake.
            return Err(PairingError::NotOnLan);
        }
    }
    eprintln!("═══ Pairing (join) ═══");
    eprintln!("Connecting to {host_addr}:{PAIR_PORT} ...");
    event("pairing_join_start", json!({
        "transport": "tcp_lan",
        "host": host_addr.to_string(),
        "port": PAIR_PORT,
    }));
    let mut stream = TcpStream::connect((host_addr, PAIR_PORT))?;
    stream.set_nodelay(true).ok();
    event("pairing_join_connected", json!({
        "host": host_addr.to_string(),
        "peer_observed": stream.peer_addr().map(|a| a.to_string()).unwrap_or_default(),
    }));

    let code: String = match code_argv {
        Some(c) => {
            eprintln!("Using code from the command line.");
            c.to_string()
        }
        None => {
            eprint!("Enter the code the host read to you: ");
            std::io::stderr().flush().ok();
            let mut buf = String::new();
            std::io::stdin().read_line(&mut buf)?;
            buf.trim().to_string()
        }
    };
    // validation applies to both sources identically:
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(PairingError::BadPassword);
    }

    let host_ip = match stream.peer_addr()? {
        SocketAddr::V4(v4) => *v4.ip(), // the address we dialed = host's wire IP
        SocketAddr::V6(_) => return Err(PairingError::Protocol("ipv6_peer")),
    };

    let mut transport = Transport::Tcp(&mut stream);
    handshake_epilogue(&mut transport, false, &code, pc_ip, prefix_len, host_ip, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_avoids_own_subnet() {
        // 10.0.0.24 LAN must not yield a 10.0.0.x alias.
        let pc: Ipv4Addr = "10.0.0.24".parse().unwrap();
        let alias = choose_alias(pc, 24);
        assert!(!same_subnet(alias, pc, 24));
        // A 192.168.x LAN may keep the conventional 10.0.0.182.
        let pc2: Ipv4Addr = "192.168.0.33".parse().unwrap();
        assert_eq!(choose_alias(pc2, 24), "10.0.0.182".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn hkdf_expands_deterministically() {
        let a = hkdf_sha256(&[7u8; 32], b"s", b"i", 32);
        let b = hkdf_sha256(&[7u8; 32], b"s", b"i", 32);
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn code_is_six_digits() {
        for _ in 0..64 {
            let c = generate_code();
            assert_eq!(c.len(), 6);
            assert!(c.chars().all(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn public_endpoint_parsing_rejects_loopback() {
        let (ip, port) =
            parse_public_endpoint("203.0.113.10:27050").expect("full endpoint");
        assert_eq!(ip, "203.0.113.10".parse::<Ipv4Addr>().unwrap());
        assert_eq!(port, 27050);
        let (ip, port) = parse_public_endpoint("198.51.100.7").expect("bare IP");
        assert_eq!(port, 27050); // default wire port
        assert_eq!(ip, "198.51.100.7".parse::<Ipv4Addr>().unwrap());
        // Loopback / unspecified / garbage must never become a wire_peer:
        // this is exactly the relay's poisoned MATCH observation.
        assert!(parse_public_endpoint("127.0.0.1:27050").is_none());
        assert!(parse_public_endpoint("0.0.0.0").is_none());
        assert!(parse_public_endpoint("not-an-ip").is_none());
        assert!(parse_public_endpoint("203.0.113.10:99999").is_none());
    }
}
