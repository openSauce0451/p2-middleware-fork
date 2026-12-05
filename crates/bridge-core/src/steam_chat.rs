//! SPAKE2 pairing over Steam friend chat (REV 1).
//!
//! TRANSPORT: a short-lived, standalone CM session (its own TCP connection
//! + RSA channel, own logon via the user's refresh token — never sharing the
//! gateway's live session, so pairing can never corrupt console traffic).
//! The SPAKE2 handshake frames ride as ordinary friend-chat messages
//! between the two users' Steam accounts, through Valve's chat servers:
//! NAT-proof, VPN-proof, port-forward-proof on BOTH ends.
//!
//! WIRE: unified service RPC "FriendMessages.SendMessage#1"
//! (EMsg 151 ServiceMethodCallFromClient, target_job_name in the protobuf
//! header) carrying CFriendMessages_SendMessage_Request
//!   { steamid(1, fixed64), chat_entry_type(2)=1, message(3) }
//! Inbound frames arrive as notification "FriendMessagesClient.IncomingMessage#1"
//! (EMsg 146 ServiceMethod) with body
//!   { steamid_friend(1), chat_entry_type(2), message(4), local_echo(7) }.
//! All field numbers verified against SteamKit's
//! steammessages_friendmessages.steamclient.proto + emsg.steamd +
//! steammessages_base.proto.
//!
//! MESSAGE FORMAT: the chat `message` string is
//!   P2PAIR:<room_hex16>:<seq> <base64 frame bytes>
//! The room is the same non-secret SHA-256(code) derivation as the
//! rendezvous relay (first 16 hex chars) — it tags our frames among a
//! user's normal chat traffic without leaking the code. SPAKE2 + key
//! confirmation remain the sole source of confidentiality/authentication;
//! Valve's servers only ever relay opaque blobs.
//!
//! WHO SENDS FIRST: the JOINER initiates (identical to the relay path),
//! because the host is the one waiting with a displayed code. The host
//! simply responds to each frame, so no extra coordination is needed.

use crate::channel::{self, Envelope};
use crate::gateway::{self, Authorization};
use crate::protocol as p;
use crate::rendezvous::room_from_code;
use serde_json::json;
use std::io;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const EMSG_SERVICE_METHOD_CALL: u32 = 151; // ServiceMethodCallFromClient
const EMSG_SERVICE_METHOD: u32 = 146; // ServiceMethod (notifications)
const EMSG_SERVICE_METHOD_RESPONSE: u32 = 152; // ServiceMethodResponse (RPC replies)
/// ClientServiceMethodLegacyResponse — the CM ANSWERS modern 151 service
/// calls on this LEGACY channel (field-verified 2026-12-04 via the
/// friends_wait_packet body-hex tap: the 106-byte GetFriendsList reply
/// arrived as 147 with jobid_target=1, target_job_name=
/// "FriendsList.GetFriendsList#1", eresult=1 in the proto header, and the
/// GetFriendsList_Response as the body — same shapes the 152 path parses).
const EMSG_SERVICE_METHOD_LEGACY_RESPONSE: u32 = 147;
const CHAT_ENTRY_TYPE_MSG: i32 = 1; // EChatEntryType.ChatMsg
const TARGET_SEND: &str = "FriendMessages.SendMessage#1";
/// Friends-list lookup RPC (dropdown): verified against the local SteamKit
/// checkout (SteamMsgFriendsList.cs) — empty request,
/// response { friendslist=1 -> CMsgClientFriendsList
///          { friends=2 -> { ulfriendid=1 (fixed64),
///                           efriendrelationship=2 } } }.
const TARGET_FRIENDSLIST: &str = "FriendsList.GetFriendsList#1";
/// Exposed for gateway's live-session friends fetch (joiner dropdown):
/// the RPC target name and the parse of its EMsg-152 reply.
pub(crate) const TARGET_FRIENDSLIST_RPC: &str = TARGET_FRIENDSLIST;
// ---------------------------------------------------------------------------
// Persona-state (dropdown names + "playing Portal 2" filter).
// Wire shapes VERIFIED against the local OpenSteamworks generated proto
// (OpenSteamworks.Protobuf/Protobuf/SteammessagesClientserverFriends.cs —
// CMsgClientPersonaState and CMsgClientRequestFriendData FieldNumber
// constants), EMsg numbers cross-checked via SteamDatabase/SteamTracking
// generated enums. NO guessed numbers in this block.
// ---------------------------------------------------------------------------
/// EMsg.ClientRequestFriendData (server-bound persona subscription request).
const EMSG_REQUEST_FRIEND_DATA: u32 = 815;
/// EMsg.ClientPersonaState (the CM's persona/game-state push).
const EMSG_CLIENT_PERSONA_STATE: u32 = 766;
/// Portal 2's Steam app id (public fact; the game this middleware pairs).
pub const PORTAL2_APPID: u64 = 620;
/// Persona-state request bitmask: player name + presence + status bits —
/// enough for the dropdown's name and in-game status, nothing more.
const PERSONA_REQUEST_FLAGS: u64 = 0x03FF;
/// Notification we listen for. Target-job-name steering lives in the
/// protobuf header field 12 of the EMsg-146 packet.
const NOTIFY_INCOMING: &str = "FriendMessagesClient.IncomingMessage#1";

const FRAME_PREFIX: &str = "P2PAIR:";
const RETRANSMIT_EVERY: Duration = Duration::from_millis(800);

/// The Unix epoch-second Valve's GlobalID StartTime field counts from
/// (SteamKit GlobalID.cs: new DateTime(2005, 1, 1)).
const GID_EPOCH: u64 = 1104537600;

/// NEXT JOBID, STEAMKIT BLUEPRINT (user-directed fix, 2026-12-04, layout
/// verified in SteamKit/Types/GlobalID.cs): jobids are GlobalIDs, NOT
/// small counters —
///   bits  0-19 SequentialCount (20 bits)
///   bits 20-49 StartTime: seconds since 2005-01-01
///   bits 50-53 ProcessID (nibble; ours: lowest pid bits)
///   bits 54-63 BoxID (10 bits; ours: 0 — single box)
/// The CM's jobid echo (jobid_target) and any server-side GID sanity
/// checks see a properly-formed Steam-network GID, like every real
/// client. Uniqueness holds per session because the seconds field and
/// the 20-bit count never collide within our short session lifetime.
fn next_gid(counter: &AtomicU64) -> u64 {
    let seq = counter.fetch_add(1, Ordering::Relaxed);
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .saturating_sub(GID_EPOCH);
    let pid = std::process::id();
    ((pid as u64 & 0xF) << 50) | (secs << 20) | (seq & 0xFFFFF)
}

/// Stable per-machine fingerprint for the 5514 logon body's machine_id
/// (field 30). REWRITE (2026-12-04, eresult-9 fix): the CM expects a
/// BINARY KEYVALUES blob, not a raw hash — verified byte-for-byte against
/// the local SteamKit checkout (HardwareUtils.cs MachineID + MessageObject.
/// WriteToStream -> KeyValue.SaveToStream(asBinary:true) + Type enum):
///
///   0x00 "MessageObject\0"            root (Type.None)
///   0x01 "BB3\0" "<sha1-hex>\0"       machine GUID  (Type.String)
///   0x01 "FF2\0" "<sha1-hex>\0"       MAC addresses (Type.String)
///   0x01 "3B3\0" "<sha1-hex>\0"       disk id       (Type.String)
///   0x08                             Type.End terminator
///
/// Sources on Linux (HardwareUtils LinuxMachineInfoProvider, same order):
///   BB3 <- /var/lib/dbus/machine-id, /etc/machine-id, /etc/hostname
///   FF2 <- first two physical MACs from /sys/class/net/*/address, each
///          padded with two zero bytes to 8 (GetCombinedMacAddress)
///   3B3 <- root=UUID=/root=PARTUUID= from /proc/cmdline, else oldest
///          /dev/disk/by-uuid entry
/// Each source's RAW BYTES are SHA-1'd and hex-encoded (lowercase).
fn standalone_machine_id() -> Vec<u8> {
    use sha1::{Digest, Sha1};

    fn sha1_hex(data: &[u8]) -> String {
        let mut h = Sha1::new();
        h.update(data);
        let digest = h.finalize();
        let mut s = String::with_capacity(40);
        for b in digest {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    // ---- BB3: machine GUID, SteamKit's exact file order ---------------
    let machine_guid = ["/var/lib/dbus/machine-id", "/etc/machine-id", "/etc/hostname"]
        .iter()
        .find_map(|p| std::fs::read(p).ok())
        .unwrap_or_else(|| b"fallback-machine-guid".to_vec());

    // ---- FF2: combined MAC addresses ----------------------------------
    let mut macs: Vec<Vec<u8>> = Vec::new();
    for entry in std::fs::read_dir("/sys/class/net")
        .ok()
        .into_iter()
        .flatten()
        // ReadDir yields Result<DirEntry>; this flatten unwraps to the
        // entries themselves, skipping unreadable ones.
        .flatten()
    {
        let Ok(text) = std::fs::read_to_string(entry.path().join("address")) else {
            continue;
        };
        let bytes = text.trim();
        // Skip loopback's 00:00:00:00:00:00 and unparsable lines.
        let Ok(b) = hex_decode(bytes.replace(':', "").as_str()) else {
            continue;
        };
        if b.len() == 6 && b.iter().any(|x| *x != 0) {
            macs.push(b);
        }
        if macs.len() == 2 {
            break; // GetCombinedMacAddress takes exactly two
        }
    }
    // Pad each MAC to 8 bytes (+2 zeros); if fewer than two, pad the
    // missing slots with 8 zero bytes (steamkit's Append fallbacks).
    let mut combined = Vec::new();
    for i in 0..2 {
        let mut m = macs.get(i).cloned().unwrap_or_else(|| vec![0u8; 6]);
        m.truncate(6);
        m.extend_from_slice(&[0u8; 2]);
        combined.extend_from_slice(&m);
    }

    // ---- 3B3: disk id --------------------------------------------------
    let disk_id = std::fs::read_to_string("/proc/cmdline")
        .ok()
        .and_then(|cmdline| {
            cmdline
                .split_whitespace()
                .find_map(|p| {
                    p.strip_prefix("root=UUID=")
                        .or_else(|| p.strip_prefix("root=PARTUUID="))
                })
                .map(|uuid| uuid.as_bytes().to_vec())
        })
        .or_else(|| {
            // Oldest /dev/disk/by-uuid symlink (LastWriteTime ordering).
            std::fs::read_dir("/dev/disk/by-uuid")
                .ok()
                .and_then(|entries| {
                    entries
                        .flatten()
                        .min_by_key(|e| {
                            e.metadata().ok().and_then(|m| m.modified().ok())
                        })
                        .map(|e| e.file_name().to_string_lossy().into_owned().into_bytes())
                })
        })
        .unwrap_or_else(|| b"fallback-disk-id".to_vec());

    // ---- Binary KeyValues serialization (Type enum + NullTermString) ---
    let mut out = Vec::with_capacity(150);
    // Type::None root with the name "MessageObject".
    out.push(0x00);
    out.extend_from_slice(b"MessageObject\0");
    // Children: Type::String, name, NUL, value, NUL — BB3/FF2/3B3 in order.
    for (name, value) in [
        ("BB3", sha1_hex(&machine_guid)),
        ("FF2", sha1_hex(&combined)),
        ("3B3", sha1_hex(&disk_id)),
    ] {
        out.push(0x01);
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(value.as_bytes());
        out.push(0);
    }
    // Type::End terminator.
    out.push(0x08);
    out
}

/// Minimal lowercase hex decoder for MAC parsing (no external crate).
fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(());
    }
    let val = |c: u8| -> Result<u8, ()> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(()),
        }
    };
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(val(s.as_bytes()[i])? << 4 | val(s.as_bytes()[i + 1])?))
        .collect()
}

fn hostname_or_fallback() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .ok()
        })
        .unwrap_or_else(|| "p2-middleware".to_string())
}

/// This machine's LAN IPv4 for the logon's obfuscated_private_ip field:
/// a non-loopback IPv4 from a UDP connect to Valve's CM (an INADDR_ANY-
/// style trick — the route vote picks the real egress interface, no
/// real packets leave the machine). Fallback 0 if lookup fails.
fn local_lan_ipv4() -> u32 {
    use std::net::UdpSocket;
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return 0 };
    // 162.254.192.1 is inside Valve's CM block — never a routed journey
    // on this box (either the bypass owns it or the LAN default does).
    if sock.connect("162.254.192.1:27017").is_err() {
        return 0;
    }
    match sock.local_addr() {
        Ok(std::net::SocketAddr::V4(a)) => u32::from(*a.ip()),
        _ => 0,
    }
}

/// Sixteen hex chars of the room hash — enough to disambiguate concurrent
/// pairings in a busy chat, useless for recovering the code.
fn room_marker(code: &str) -> String {
    let room = room_from_code(code);
    let mut out = String::with_capacity(16);
    for b in &room[..8] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Encode one outbound chat message body.
fn encode_body(marker: &str, seq: u64, frame: &[u8]) -> String {
    use base64::Engine;
    format!(
        "{FRAME_PREFIX}{marker}:{seq} {}",
        base64::engine::general_purpose::STANDARD.encode(frame)
    )
}

/// Decode an inbound chat message body; None when it is not ours
/// (ordinary human chatter, other traffic, malformed).
fn decode_body(body: &str, marker: &str) -> Option<(u64, Vec<u8>)> {
    let rest = body.strip_prefix(FRAME_PREFIX)?;
    let rest = rest.strip_prefix(marker)?;
    let rest = rest.strip_prefix(':')?;
    let (seq_part, b64_part) = rest.split_once(' ')?;
    let seq: u64 = seq_part.parse().ok()?;
    use base64::Engine;
    let frame = base64::engine::general_purpose::STANDARD
        .decode(b64_part.trim())
        .ok()?;
    Some((seq, frame))
}

// ---------------------------------------------------------------------------
// Protobuf builders (field numbers from the verified protos)
// ---------------------------------------------------------------------------

fn build_send_request(peer_steamid: u64, body: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(body.len() + 24);
    p::fixed64(1, peer_steamid, &mut b);
    p::vi(2, CHAT_ENTRY_TYPE_MSG as u64, &mut b);
    p::bin(3, body.as_bytes(), &mut b);
    b
}

fn build_call_header(jobid: u64, steamid: u64, session: i64) -> Vec<u8> {
    build_rpc_header(TARGET_SEND, jobid, steamid, session)
}

/// Header for an arbitrary service RPC (target_job_name in header field 12).
pub(crate) fn build_rpc_header(target: &str, jobid: u64, steamid: u64, session: i64) -> Vec<u8> {
    let mut h = Vec::with_capacity(48);
    p::fixed64(1, steamid, &mut h); // our own steamid
    if session != 0 {
        p::vi(2, session as i64 as u64, &mut h); // client_sessionid
    }
    p::fixed64(10, jobid, &mut h); // jobid_source
    p::bin(12, target.as_bytes(), &mut h); // target_job_name
    h
}

/// Extract header + body from a protobuf CM packet.
fn split_packet(packet: &[u8]) -> io::Result<(Vec<p::Field<'_>>, &[u8])> {
    let (_id, header, body) = p::proto(packet)?;
    Ok((p::fields(header)?, body))
}

fn header_uint(fields: &[p::Field<'_>], number: u32) -> io::Result<Option<u64>> {
    p::uint(fields, number)
}

fn header_bytes<'a>(fields: &[p::Field<'a>], number: u32) -> io::Result<Option<&'a [u8]>> {
    p::bytes(fields, number)
}

// ---------------------------------------------------------------------------
// The channel
// ---------------------------------------------------------------------------

/// Errors surfaced to pairing_app for user-friendly text.
#[derive(Debug)]
pub enum SteamChatError {
    LoginFailed(&'static str),
    NotFriends,
    PeerUnreachable,
    Io(io::Error),
}

impl std::fmt::Display for SteamChatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SteamChatError::LoginFailed(s) => write!(f, "Steam logon rejected: {s}"),
            SteamChatError::NotFriends => write!(f, "chat with this Steam account failed — you must be Steam friends"),
            SteamChatError::PeerUnreachable => write!(f, "no pairing frame arrived from the friend in time"),
            SteamChatError::Io(e) => write!(f, "network error: {e}"),
        }
    }
}

impl From<io::Error> for SteamChatError {
    fn from(e: io::Error) -> Self {
        SteamChatError::Io(e)
    }
}

pub struct SteamChatChannel {
    stream: TcpStream,
    /// The RSA session envelope negotiated by channel::connect — every
    /// subsequent CM frame rides inside IT (not the legacy envelope);
    /// same discipline as gateway's relay_connected.
    envelope: Envelope,
    /// Our own steamid, captured from the 751 header and stamped on every
    /// service call (SteamKit discipline).
    steamid: u64,
    /// Our CM session id from the 751 header — stamped as client_sessionid
    /// (header field 2) on every subsequent packet.
    session: i64,
    peer_steamid: u64,
    marker: String,
    is_host: bool,
    /// Monotonic job/source id — every RPC needs a distinct jobid.
    job_seq: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    // Joiner-side retransmit bookkeeping (chat is reliable-ish, but the
    // alternating handshake still needs a pump while waiting for replies).
    last_sent: Option<String>,
    last_sent_at: Instant,
    /// Highest inbound seq already delivered — duplicates are dropped.
    highest_seen: Option<u64>,
}

impl SteamChatChannel {
    /// Establish the standalone CM session and return a ready channel.
    /// `auth` is the user's own QR sign-in credential; `peer_steamid` is
    /// the FRIEND's SteamID (hex64 or decimal, parsed by the caller).
    pub fn connect(
        auth: &Authorization,
        peer_steamid: u64,
        code: &str,
        is_host: bool,
        deadline: Instant,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, SteamChatError> {
        let (mut stream, envelope) =
            connect_cm_fallback(auth, deadline).map_err(SteamChatError::Io)?;
        // Hello first (modern protocol), then a translated-style logon.
        let mut hello = Vec::new();
        p::vi(1, p::MODERN_PROTOCOL, &mut hello);
        channel::send_frame(
            &mut stream,
            &envelope.encode(&p::message(9805, &[], &hello)),
            deadline,
        )
        .map_err(SteamChatError::Io)?;

        // Standalone logon (SYMMETRY FIX, 2026-12-04, user-directed): the
        // friends/chat CM session builds its 5514 from THE SAME PROVEN
        // SOURCE as the gateway — gateway::translate_login re-run over the
        // console's captured logon packet (fields the CM provably accepts,
        // including the real machine_id; credentials stripped, ours stamped
        // in). The previously-synthesized body drew eresult 9. Fallback (no
        // console has connected yet this process run): the synthetic body
        // below — still better than nothing, and after the first PS3
        // session the proven path takes over. An event names which ran.
        let logon = match gateway::cached_console_logon() {
            Some(captured) => {
                match gateway::translate_login(
                    &captured,
                    &auth.account_name,
                    &auth.refresh_token,
                ) {
                    Ok(translated) => {
                        // translate_login returns the full packet (with its
                        // own proto header); send exactly what it built.
                        gateway::event("steam_chat_logon_source", json!({
                            "source": "cached_console_logon",
                        }));
                        channel::send_frame(&mut stream, &envelope.encode(&translated), deadline)
                            .map_err(SteamChatError::Io)?;
                        translated
                    }
                    Err(e) => {
                        gateway::event("steam_chat_logon_source", json!({
                            "source": "synthetic_fallback",
                            "reason": e.to_string(),
                        }));
                        let mut body = Vec::new();
                        p::vi(1, p::MODERN_PROTOCOL, &mut body);
                        p::vi(5, 1771, &mut body);
                        p::bin(6, b"english", &mut body);
                        p::vi(7, 20, &mut body);
                        p::vi(8, 1, &mut body);
                        let obf_ip = (local_lan_ipv4() ^ 0xBAAD_F00Du32).to_le_bytes();
                        let mut ip_msg = Vec::with_capacity(6);
                        p::fixed32(1, u32::from_le_bytes(obf_ip) as u64, &mut ip_msg);
                        p::bin(11, &ip_msg, &mut body);
                        p::vi(21, 20, &mut body);
                        p::bin(30, &standalone_machine_id(), &mut body);
                        p::bin(50, auth.account_name.as_bytes(), &mut body);
                        p::bin(96, hostname_or_fallback().as_bytes(), &mut body);
                        p::vi(102, 1, &mut body);
                        p::bin(108, auth.refresh_token.as_bytes(), &mut body);
                        let synthetic = p::identity(
                            &p::message(5514, &[], &body),
                            0x0110_0001_0000_0000,
                            0,
                        )?;
                        channel::send_frame(
                            &mut stream,
                            &envelope.encode(&synthetic),
                            deadline,
                        )
                        .map_err(SteamChatError::Io)?;
                        synthetic
                    }
                }
            }
            None => {
                gateway::event("steam_chat_logon_source", json!({
                    "source": "synthetic_fallback",
                    "reason": "no console logon captured yet this run",
                }));
                let mut body = Vec::new();
                p::vi(1, p::MODERN_PROTOCOL, &mut body);
                p::vi(5, 1771, &mut body);
                p::bin(6, b"english", &mut body);
                p::vi(7, 20, &mut body);
                p::vi(8, 1, &mut body);
                let obf_ip = (local_lan_ipv4() ^ 0xBAAD_F00Du32).to_le_bytes();
                let mut ip_msg = Vec::with_capacity(6);
                p::fixed32(1, u32::from_le_bytes(obf_ip) as u64, &mut ip_msg);
                p::bin(11, &ip_msg, &mut body);
                p::vi(21, 20, &mut body);
                p::bin(30, &standalone_machine_id(), &mut body);
                p::bin(50, auth.account_name.as_bytes(), &mut body);
                p::bin(96, hostname_or_fallback().as_bytes(), &mut body);
                p::vi(102, 1, &mut body);
                p::bin(108, auth.refresh_token.as_bytes(), &mut body);
                let synthetic = p::identity(
                    &p::message(5514, &[], &body),
                    0x0110_0001_0000_0000,
                    0,
                )?;
                channel::send_frame(&mut stream, &envelope.encode(&synthetic), deadline)
                    .map_err(SteamChatError::Io)?;
                synthetic
            }
        };
        // Body hex on the WIRE TAP (2026-12-04): the eresult-9 run's 751 is
        // dumped on failure, but the timeout run showed the OTHER failure
        // mode — a CM that never answers because the 5514 body itself was
        // unparseable (the fixed32 tag bug). Recording what we SENT makes
        // both directions diagnosable from one log.
        if let Ok((_, _, body)) = p::proto(&logon) {
            // Wire tap retained post-fix (2026-12-04): the logon body dump
            // paired with the 751's body_hex cracked the phantom-eresult-9
            // mystery (our parser had been reading the HEARTBEAT field as
            // the verdict; the CM accepted the logon all along). Cheap to
            // keep, decisive if Valve ever shifts the logon schema.
            gateway::event("steam_chat_logon_sent", json!({
                "emsg": 5514,
                "body_hex": body.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            }));
        }

        // Await the 751 LogOnResponse: need eresult == 1. The 751 HEADER
        // carries our own steamid — it must be stamped on every subsequent
        // service call (SteamKit discipline).
        let session_deadline = Instant::now() + Duration::from_secs(20);
        // Read once inside the loop; default only on the paths that RETURN,
        // so the compiler sees real reads (fixes unused_assignments).
        let steamid: u64;
        let session: i64;
        'wait: loop {
            if Instant::now() >= session_deadline || cancel.load(Ordering::Relaxed) {
                gateway::event("steam_chat_logon_timeout", json!({
                    "note": "5514 sent but no 751 LogOnResponse within 20 s",
                    "cancelled": cancel.load(Ordering::Relaxed),
                }));
                return Err(SteamChatError::LoginFailed("timeout awaiting logon response"));
            }
            let frame_deadline = session_deadline.min(Instant::now() + Duration::from_secs(2));
            let packet = match channel::read_frame(&mut stream, frame_deadline) {
                Ok(v) => v,
                Err(_) => continue,
            };
            // ENVELOPE DECODE (root-cause fix, 2026-12-04): the log's
            // "wait_packet" events showed garbage emsgs (659945791 etc.)
            // — those frames arrive INSIDE the RSA session envelope, and
            // this loop was parsing the raw encrypted bytes. Every send
            // goes through envelope.encode(); every read must decode().
            // The 144-byte "garbage" packet 200 ms after the 5514 was the
            // 751 LogOnResponse all along, discarded at the door.
            let packet = match envelope.decode(&packet) {
                Ok(decoded) => decoded,
                Err(_) => {
                    // Not enveloped (early plaintext replies) — try as-is.
                    packet
                }
            };
            // MULTI FLATTEN (root-cause fix #2, 2026-12-04): the decoded
            // packets all read emsg=1 — EMsg 1 is the CM's Multi wrapper
            // (protocol.rs flatten(): {1: uncompressed_size, 2: gzipped
            // members}); the real messages (incl. the 751) live INSIDE.
            // The gateway receiver flattens these; this loop didn't.
            let members = match p::flatten(&packet) {
                Ok(v) => v,
                Err(_) => vec![packet],
            };
            // BATCHED TAP (refreshed 2026-12-04, post-verification): inbound
            // CM wire-frames arrive Multi-wrapped; p::flatten() expands one
            // frame into its members (typically several heartbeats + the
            // 751 in a single batch, field-observed landing in one burst).
            // One aggregated event per WIRE-FRAME instead of one per member
            // removes the same-millisecond duplicate spam. Reading guide:
            // a 751 member = the logon verdict; absence of one = transport
            // problem upstream.
            gateway::event("steam_chat_logon_wait_batch", json!({
                "members": members.iter().filter_map(|m| p::id(m).ok())
                    .collect::<Vec<_>>(),
            }));
            for packet in members {
                if p::id(&packet).ok() != Some(751) {
                    continue;
                }
                // PARSE-TAP (2026-12-04): the 751 was SEEN in the log but
                // neither logon_ok nor logon_failed fired — the `?`s below
                // were swallowing parse failures as anonymous IO errors.
                // Every failure now logs its exact stage + error text.
                let (fields, body) = match split_packet(&packet) {
                    Ok(v) => v,
                    Err(e) => {
                        gateway::event("steam_chat_logon_parse_failed", json!({
                            "stage": "split_packet", "error": e.to_string(),
                        }));
                        continue;
                    }
                };
                // ERESULT (RESEARCH FIX, 2026-12-04): per
                // steammessages_clientserver_login.proto — the local
                // SteamKit checkout — CMsgClientLogonResponse carries
                // eresult in BODY FIELD 1 (field 2 is
                // legacy_out_of_game_heartbeat_seconds!). The field-9
                // "failures" across every run were this parser reading the
                // heartbeat value (9 seconds) and rejecting a LOGON THAT
                // HAD SUCCEEDED — body field 1 was 1 (OK) all along, with
                // our steamid, country and token right there in the same
                // body. Header field 13 stays only as a fallback for CMs
                // that stamp it there instead.
                let eresult = p::fields(body)
                    .ok()
                    .and_then(|bf| p::uint(&bf, 1).ok().flatten())
                    .or_else(|| header_uint(&fields, 13).ok().flatten());
                let Some(eresult) = eresult else {
                    gateway::event("steam_chat_logon_parse_failed", json!({
                        "stage": "eresult", "note": "absent in header 13 AND body 2",
                    }));
                    continue;
                };
                if eresult != 1 {
                    gateway::event("steam_chat_logon_failed", json!({
                        "eresult": eresult,
                        "body_hex": body.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    }));
                    return Err(SteamChatError::LoginFailed("Steam declined the logon"));
                }
                steamid = header_uint(&fields, 1).ok().flatten().unwrap_or(0);
                session = header_uint(&fields, 2).ok().flatten().map(|v| v as i32 as i64).unwrap_or(0);
                gateway::event("steam_chat_logon_ok", json!({
                    "steamid": steamid,
                    "session_id_present": session != 0,
                }));
                break 'wait;
            }
        }

        if steamid == 0 {
            // Without our own steamid the service calls have no author;
            // refuse rather than send anonymous chat.
            return Err(SteamChatError::LoginFailed("logon response lacked steamid"));
        }

        // NOTE: unlike SteamKit, we do not send heartbeats on this short-
        // lived session: pairing takes at most a couple of minutes and the
        // CM tolerates quiet periods of that length.

        Ok(Self {
            stream,
            envelope,
            steamid,
            session,
            peer_steamid,
            marker: room_marker(code),
            is_host,
            job_seq: Arc::new(AtomicU64::new(1)),
            cancel,
            deadline,
            last_sent: None,
            last_sent_at: Instant::now(),
            highest_seen: None,
        })
    }

    /// Public facts about one friend, for the GUI dropdown.
    pub fn fetch_friends(&mut self, cap: usize) -> io::Result<Vec<FriendEntry>> {
        fetch_friends_on(
            &mut self.stream, &self.envelope, self.steamid, self.session,
            self.cancel.as_ref(), self.job_seq.clone(), cap,
        )
    }

    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline || self.cancel.load(Ordering::Relaxed)
    }

    /// Send one pairing frame as a chat message. Fire-and-forget on the
    /// wire; reliability is handled by retransmit on the joiner side.
    pub fn send_frame(&mut self, bytes: &[u8]) -> io::Result<()> {
        let seq = self.job_seq.fetch_add(1, Ordering::Relaxed);
        let body = encode_body(&self.marker, seq, bytes);
        // Sanity: chat bodies beyond ~8 KB are at Valve's mercy; our
        // largest frame is the sealed payload (~1.4 KB base64) — safe.
        debug_assert!(body.len() < 8 * 1024);
        let req = build_send_request(self.peer_steamid, &body);
        // JOBID: next_gid() gives a proper SteamKit GlobalID-layout value
        // (seq|time|pid|box — GlobalID.cs blueprint); the 20-bit count it
        // draws from this session's counter keeps every frame unique.
        let header = build_call_header(next_gid(&self.job_seq), self.steamid, self.session);
        let packet = p::message(EMSG_SERVICE_METHOD_CALL, &header, &req);
        channel::send_frame(
            &mut self.stream,
            &self.envelope.encode(&packet),
            self.deadline,
        )?;
        self.last_sent = Some(body);
        self.last_sent_at = Instant::now();
        Ok(())
    }

    /// Receive the next pairing frame. Retransmits the joiner's last frame
    /// while waiting (the host never retransmits — it only responds).
    pub fn recv_frame(&mut self, cap: usize) -> io::Result<Vec<u8>> {
        loop {
            if self.out_of_time() {
                if self.cancel.load(Ordering::Relaxed) {
                    gateway::event("steam_chat_frame_timeout", json!({
                        "phase": "recv_frame", "note": "cancelled" }));
                } else {
                    gateway::event("steam_chat_frame_timeout", json!({
                        "phase": "recv_frame", "note": "no frame from friend" }));
                }
                return Err(io::Error::other("steam chat: no pairing frame in time"));
            }
            let frame_deadline = Instant::now() + Duration::from_millis(200);
            let packet = match channel::read_frame(&mut self.stream, frame_deadline) {
                Ok(v) => v,
                Err(_) => {
                    // Poll window elapsed: pump the joiner retransmit.
                    if !self.is_host {
                        if let Some(repeat) = self.last_sent.clone() {
                            if self.last_sent_at.elapsed() >= RETRANSMIT_EVERY {
                                let req = build_send_request(self.peer_steamid, &repeat);
                                let header = build_call_header(
                                    next_gid(&self.job_seq),
                                    self.steamid,
                                    self.session,
                                );
                                let packet = p::message(
                                    EMSG_SERVICE_METHOD_CALL,
                                    &header,
                                    &req,
                                );
                                let _ = channel::send_frame(
                                    &mut self.stream,
                                    &self.envelope.encode(&packet),
                                    self.deadline,
                                );
                                self.last_sent_at = Instant::now();
                            }
                        }
                    }
                    continue;
                }
            };
            // A packet arrived: ENVELOPE DECODE + MULTI FLATTEN (same fix
            // as the 751-wait loop, 2026-12-04) — inbound packets ride the
            // RSA envelope and are frequently Multi-wrapped (emsg 1);
            // neither was handled here, so pairing frames would never
            // have been recognized. Iterate every member as its own packet.
            let packet = match self.envelope.decode(&packet) {
                Ok(decoded) => decoded,
                Err(_) => packet, // plaintext fallback (early replies)
            };
            let members = match p::flatten(&packet) {
                Ok(v) => v,
                Err(_) => vec![packet],
            };
            for packet in members {
                let Ok(emsg) = p::id(&packet) else { continue };
                if emsg != EMSG_SERVICE_METHOD {
                    continue;
                }
                let (fields, body) = match split_packet(&packet) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let target = header_bytes(&fields, 12)?.unwrap_or_default();
                if target != NOTIFY_INCOMING.as_bytes() {
                    continue;
                }
                let body_fields = p::fields(body)?;
                // The sender's SteamID (steamid_friend, field 1): the host
                // starts with peer_steamid = 0 (unknown joiner) and adopts it
                // here — all replies then route to the right account.
                let sender = p::uint(&body_fields, 1)?.unwrap_or(0);
                let Some(message) = p::bytes(&body_fields, 4)?.map(|b| b.to_vec()) else {
                    continue;
                };
                let Some(body_str) = String::from_utf8(message).ok() else {
                    continue;
                };
                let Some((seq, frame)) = decode_body(&body_str, &self.marker.clone()) else {
                    continue; // someone's human chatter or another session
                };
                // local_echo suppression: we would see our own message echoed
                // back; skip frames flagged as echoes of our own sends.
                let local_echo = p::uint(&body_fields, 7)?.unwrap_or(0) != 0;
                if local_echo {
                    continue;
                }
                // Out-of-order/duplicate suppression.
                if let Some(h) = self.highest_seen {
                    if seq <= h {
                        continue;
                    }
                }
                self.highest_seen = Some(seq);
                // Host-side peer adoption: with peer_steamid == 0 (host waiting
                // for an unknown joiner), lock onto the first frame's sender.
                if self.peer_steamid == 0 && sender != 0 {
                    gateway::event("steam_chat_peer_adopted", json!({
                        "peer_steamid": sender,
                    }));
                    self.peer_steamid = sender;
                }
                if frame.len() > cap {
                    return Err(io::Error::other("steam chat: frame_too_large"));
                }
                return Ok(frame);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Friends-list dropdown support (REV: joiner picks the host by SteamID).
//
// One additional free function, reused by both the pairing channel and the
// standalone fetch: call FriendsList.GetFriendsList#1 over whatever session
// is already established, await the EMsg-152 reply keyed by jobid, and
// parse response { friendslist=1 -> CMsgClientFriendsList
// { friends=2 -> { ulfriendid=1 (fixed64), efriendrelationship=2 } } }.
// Shapes verified against the local SteamKit checkout
// (SteamKit2/Base/Generated/WebUI/SteamMsgFriendsList.cs) — no guessed
// field numbers.
// ---------------------------------------------------------------------------

/// EFriendRelationship.k_EFriendRelationshipFriend (SteamKit EFriendRelationship).
const RELATIONSHIP_FRIEND: u64 = 3;

/// One pickable friend for the GUI dropdown.
#[derive(Debug, Clone)]
pub struct FriendEntry {
    pub steamid: u64,
    /// Display name (persona name) when known — makes a long list usable.
    pub name: String,
    /// True when the CM's persona push says this friend is currently
    /// playing Portal 2 (game_played_app_id == 620).
    pub playing_p2: bool,
}

impl FriendEntry {
    /// Decimal SteamID64 as the joiner's text field expects it.
    pub fn steamid_str(&self) -> String {
        self.steamid.to_string()
    }

    /// Dropdown label: name first (fallback to the bare SteamID), with the
    /// in-game marker when the persona push reported Portal 2.
    pub fn label(&self) -> String {
        if self.playing_p2 {
            format!("{} — playing Portal 2", self.display_name())
        } else {
            self.display_name()
        }
    }

    fn display_name(&self) -> String {
        if self.name.is_empty() {
            self.steamid.to_string()
        } else {
            self.name.clone()
        }
    }
}

/// Failures surfaced to the GUI as a one-line hint. Never fatal to pairing:
/// the dropdown is a convenience, the manual SteamID field remains.
#[derive(Debug)]
pub enum FetchFriendsError {
    LoginFailed(&'static str),
    Timeout,
    Protocol(&'static str),
    Io(io::Error),
}

impl std::fmt::Display for FetchFriendsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchFriendsError::LoginFailed(s) => {
                write!(f, "Steam logon rejected: {s}")
            }
            FetchFriendsError::Timeout => {
                write!(f, "Steam did not answer the friends-list request in time")
            }
            FetchFriendsError::Protocol(s) => write!(f, "friends-list reply malformed: {s}"),
            FetchFriendsError::Io(e) => write!(f, "network error: {e}"),
        }
    }
}

impl From<io::Error> for FetchFriendsError {
    fn from(e: io::Error) -> Self {
        FetchFriendsError::Io(e)
    }
}

// ---------------------------------------------------------------------------
// CM endpoint fallback.
//
// `auth.cm` is pinned to the directory's FIRST server at QR sign-in time.
// Valve rotates CM nodes continuously, so a stored address can die later —
// TCP accepts, but the CM never speaks, and channel::connect dies with
// `frame_deadline` after the 15 s window (observed as the friends-list
// fetch's only reachable "frame_deadline" error path). Fix: try the stored
// address first (fast when alive — the common case), then a FRESH
// directory() list (the same source QR sign-in used — no new machinery).
// Every attempt gets its own short budget so the total stays within
// `deadline`.
// ---------------------------------------------------------------------------

/// Connect to a usable CM: stored address first, then fresh directory
/// candidates. Never exceeds the caller's deadline.
fn connect_cm_fallback(
    auth: &Authorization,
    deadline: Instant,
) -> io::Result<(TcpStream, Envelope)> {
    let per_attempt = Duration::from_secs(10);
    let attempt = |cm: std::net::SocketAddr| -> io::Result<(TcpStream, Envelope)> {
        channel::connect(cm, deadline.min(Instant::now() + per_attempt))
    };
    match attempt(auth.cm) {
        Ok(v) => return Ok(v),
        Err(first_err) => {
            gateway::event("steam_chat_cm_fallback", json!({
                "stored_cm": auth.cm.to_string(),
                "first_error": first_err.to_string(),
            }));
            // Fresh directory — the exact source QR sign-in trusted.
            match crate::auth::directory() {
                Ok(list) => {
                    for cm in &list {
                        // The stored address already failed above.
                        if *cm == auth.cm {
                            continue;
                        }
                        match attempt(*cm) {
                            Ok(v) => {
                                gateway::event("steam_chat_cm_recovered", json!({
                                    "cm": cm.to_string(),
                                }));
                                return Ok(v);
                            }
                            Err(err) => {
                                gateway::event("steam_chat_cm_attempt_failed", json!({
                                    "cm": cm.to_string(),
                                    "error": err.to_string(),
                                }));
                                continue;
                            }
                        }
                    }
                    Err(io::Error::other(format!(
                        "no CM server answered (stored {} and {} fresh \
                         candidates all failed; last error: {first_err})",
                        auth.cm,
                        list.len(),
                    )))
                }
                Err(dir_err) => Err(io::Error::other(format!(
                    "{first_err}; refreshing the CM list also failed: {dir_err}"
                ))),
            }
        }
    }
}

/// Parse a GetFriendsList#1 response BODY (the packet body after the
/// protobuf header) into friend entries. Exposed pub(crate) so the
/// gateway's live-session fetch can reuse the exact same, SteamKit-
/// verified parse instead of duplicating it.
pub(crate) fn parse_friendslist_body(body: &[u8]) -> io::Result<Vec<FriendEntry>> {
    let body_fields = p::fields(body)?;
    // CFriendsList_GetFriendsList_Response.friendslist = field 1
    // (a nested CMsgClientFriendsList).
    let Some(list_bytes) = p::bytes(&body_fields, 1)? else {
        return Err(io::Error::other("steam chat: friends-list reply empty"));
    };
    let list = p::fields(list_bytes)?;
    let mut friends = Vec::new();
    // CMsgClientFriendsList.friends = repeated field 2.
    for f in list.iter().filter(|f| f.number == 2 && f.wire == 2) {
        let ff = p::fields(f.value)?;
        let sid = p::uint(&ff, 1)?.unwrap_or(0);
        let rel = p::uint(&ff, 2)?.unwrap_or(0);
        // Keep only actual friends; relatives/clans/ignore entries drop.
        if rel == RELATIONSHIP_FRIEND && sid != 0 {
            friends.push(FriendEntry {
                steamid: sid,
                name: String::new(),
                playing_p2: false,
            });
        }
    }
    Ok(friends)
}

/// Friends-list fetch over the Steam WebAPI HTTPS gateway
/// (api.steampowered.com/IFriendsListService/GetFriendsList/v1) using the
/// QR sign-in's refresh token as the access token.
///
/// WHY THIS EXISTS (field-tested dead ends, see tunnel_setup.rs's own
/// documentation: "Several Proton exit servers swallow the CM greeting
/// frame on established outbound TCP"): a standalone CM dial dies on
/// VPN networks before any tunnel/bypass route exists. HTTPS to Valve's
/// API hosts is proven VPN-proof on the same network — the QR sign-in
/// (IAuthenticationService, auth.rs) rides it in every session.
///
/// FULLY DECOUPLED: no CM session, no PS3 bridge, no tunnel, no [tunnel]
/// settings — exactly what pairing-time needs, since the joiner picks the
/// host BEFORE the tunnel section of settings.toml is ever written.
///
/// Endpoint shape: IFriendsListService is the WebAPI spelling of the CM
/// service "FriendsList" (SteamKit's Generated/WebUI/SteamMsgFriendsList.cs
/// is generated from the same protobuf corpus; xpaw's auto-generated Steam
/// WebAPI reference lists IFriendsListService). Service methods take
/// `input_protobuf_encoded` (base64 body) + `access_token`, and answer
/// with the response protobuf as the raw body — parsed by the same
/// SteamKit-verified parse_friendslist_body the CM paths use.
/// Mint a short-lived WebAPI access token from the refresh token via
/// IAuthenticationService/GenerateAccessTokenForApp (HTTPS, same channel
/// the QR sign-in uses — VPN-proof). Request { refresh_token=1,
/// steamid=2, renewal_type=3 }, response { access_token=1,
/// refresh_token=2 } — field numbers verified in the local SteamKit
/// proto (Resources/Protobufs/webui/service_authentication.proto).
/// renewal_type 1 = k_ETokenRenewalType Allow, the permissive default.
fn mint_access_token(
    client: &reqwest::blocking::Client,
    auth: &Authorization,
) -> Result<String, FetchFriendsError> {
    // The refresh token is JWT-shaped: header.payload.signature. The
    // payload's SteamID is the "sub"-equivalent claim carrying the
    // decimal 7656… SteamID64. Extract it from the token; never invented.
    let steamid = steamid_from_jwt(&auth.refresh_token).ok_or(
        FetchFriendsError::Protocol("refresh_token_lacks_steamid"),
    )?;
    let mut body = Vec::with_capacity(auth.refresh_token.len() + 24);
    p::bin(1, auth.refresh_token.as_bytes(), &mut body);
    p::fixed64(2, steamid, &mut body);
    p::vi(3, 1, &mut body); // renewal_type: Allow
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&body);
    let response = client
        .post("https://api.steampowered.com/IAuthenticationService/GenerateAccessTokenForApp/v1/")
        .form(&[("input_protobuf_encoded", encoded.as_str())])
        .send()
        .map_err(|e| {
            gateway::event("friends_webapi_failed", serde_json::json!({
                "stage": "mint_https",
                "error": e.to_string(),
            }));
            FetchFriendsError::Io(io::Error::other(format!("mint_https: {e}")))
        })?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        gateway::event("friends_webapi_failed", serde_json::json!({
            "stage": "mint_http_status",
            "status": status,
        }));
        return Err(FetchFriendsError::Protocol("access_token_mint_rejected"));
    }
    let bytes = response
        .bytes()
        .map_err(|e| FetchFriendsError::Io(io::Error::other(format!("mint_body: {e}"))))?;
    let fields = p::fields(&bytes)
        .map_err(|_| FetchFriendsError::Protocol("mint_reply_malformed"))?;
    let token = p::bytes(&fields, 1)?
        .and_then(|b| std::str::from_utf8(b).ok().map(str::to_owned))
        .unwrap_or_default();
    if token.is_empty() {
        gateway::event("friends_webapi_failed", serde_json::json!({
            "stage": "mint_empty_token",
        }));
        return Err(FetchFriendsError::Protocol("access_token_mint_empty"));
    }
    gateway::event("friends_webapi_token_minted", serde_json::json!({
        "via": "GenerateAccessTokenForApp",
    }));
    Ok(token)
}

/// Extract the SteamID64 from a JWT-shaped Steam refresh token: the
/// payload segment's numeric claim (the token's subject). Best-effort,
/// local-only scan of the base64url-decoded payload JSON for a 17-digit
/// number; None when absent (caller surfaces the error).
fn steamid_from_jwt(token: &str) -> Option<u64> {
    let payload = token.split('.').nth(1)?;
    let decoded_len = payload.len() * 3 / 4 + 4;
    let mut buf = vec![0u8; decoded_len];
    use base64::Engine;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    buf.truncate(decoded.len());
    let text = std::str::from_utf8(&decoded).ok()?;
    // Scan for a 17-18 digit number in the JSON (SteamID64 decimal form;
    // the refresh token's subject claim carries it). The claim name varies
    // ("sub" and Valve's own), so a pure digit-run scan is the robust pick.
    let mut best: Option<u64> = None;
    let mut run = String::new();
    for ch in text.chars().chain(std::iter::once('"')) {
        if ch.is_ascii_digit() {
            run.push(ch);
        } else {
            if (17..=18).contains(&run.len()) {
                if let Ok(v) = run.parse::<u64>() {
                    // Prefer values with the Steam account-universe high
                    // bits (7656...): the marker of a SteamID64.
                    if (76561190000000000..=76561200000000000).contains(&v) {
                        return Some(v);
                    }
                    best = best.or(Some(v));
                }
            }
            run.clear();
        }
    }
    best
}

/// Percent-encode for a query-string value: tokens are base64url-ish
/// (letters, digits, -, _, .) but be strict — encode everything outside
/// the unreserved set so the credential can never break the URL.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn fetch_friends_webapi(
    auth: &Authorization,
    cap: usize,
) -> Result<Vec<FriendEntry>, FetchFriendsError> {
    use reqwest::blocking::Client;    let client = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .user_agent("Portal2LocalGateway/0.1")
        .build()
        .map_err(|_| FetchFriendsError::Io(io::Error::other("https_client")))?;
    // Request body (CFriendsList_GetFriendsList_Request) is EMPTY — the
    // authenticated user's own list is implied by the access token.
    // input_protobuf_encoded (empty) selects protobuf encoding for the
    // REPLY too — the same parameter auth.rs's rpc() uses; without it the
    // API host can answer in JSON instead of raw response-protobuf bytes.
    // This reqwest vintage has no .query() on the builder, so parameters go
    // into the URL by hand. GET is REQUIRED: Valve answers POST with
    // 405 "This API must be called with a HTTP GET request" (field-observed).
    // CREDENTIAL (401 fix): the WebAPI accepts the ACCESS token, not the
    // refresh token (401 "verify your key= parameter", field-observed
    // 2026-12-04). Sources in order: the access token captured at QR
    // sign-in (PollAuthSessionStatus field 4), else MINT a fresh one from
    // the refresh token via GenerateAccessTokenForApp — request
    // { refresh_token=1, steamid=2, renewal_type=3 }, response
    // { access_token=1, refresh_token=2 } (verified in the local SteamKit
    // proto Resources/Protobufs/webui/service_authentication.proto).
    let access_token = if auth.access_token.is_empty() {
        mint_access_token(&client, auth)?
    } else {
        auth.access_token.clone()
    };
    let url = format!(
        "https://api.steampowered.com/IFriendsListService/GetFriendsList/v1/?access_token={}&input_protobuf_encoded=",
        urlencode(&access_token),
    );
    let response = client
        .get(&url)
        .send()
        .map_err(|e| {
            gateway::event("friends_webapi_failed", serde_json::json!({
                "stage": "https",
                "error": e.to_string(),
            }));
            FetchFriendsError::Io(io::Error::other(format!("webapi_https: {e}")))
        })?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        // Body preview (bounded): the eresult/message lives in it on
        // rejections. No credentials ever appear in a response body.
        let body = response
            .bytes()
            .map(|b| b[..b.len().min(256)].to_vec())
            .unwrap_or_default();
        gateway::event("friends_webapi_failed", serde_json::json!({
            "stage": "http_status",
            "status": status,
            "body_preview": String::from_utf8_lossy(&body).to_string(),
        }));
        return Err(FetchFriendsError::Protocol("webapi_http_status_rejected"));
    }
    // Valve speaks results through the x-eresult header on the API host —
    // same check auth.rs's bounded() applies.
    if let Some(result) = response
        .headers()
        .get("x-eresult")
        .and_then(|v| v.to_str().ok())
    {
        if result != "1" {
            gateway::event("friends_webapi_rejected", serde_json::json!({
                "eresult": result.parse::<u32>().ok(),
            }));
            return Err(FetchFriendsError::LoginFailed(
                "Steam declined the WebAPI friends-list call",
            ));
        }
    }
    // The GET body IS CFriendsList_GetFriendsList_Response when the
    // protobuf form was requested; a JSON wrapper is also possible on this
    // endpoint ({"response":{...}} — field-observed 2026-12-04 despite
    // requesting protobuf: Valve answered JSON with ulfriendid as a
    // STRING). Try protobuf first; on failure fall back to a JSON parse
    // of the same body — never fail while the data is in hand.
    let body = response
        .bytes()
        .map_err(|e| {
            gateway::event("friends_webapi_failed", serde_json::json!({
                "stage": "body_read",
                "error": e.to_string(),
            }));
            FetchFriendsError::Io(io::Error::other(format!("webapi_body: {e}")))
        })?;
    let mut friends = match parse_friendslist_body(&body) {
        Ok(v) => v,
        Err(protobuf_err) => {
            // JSON fallback: {"response":{"friendslist":{"friends":[
            //   {"ulfriendid":"<decimal-string>","efriendrelationship":3}]}}}
            // ulfriendid arrives as a STRING (JSON big-number convention).
            gateway::event("friends_webapi_json_fallback", serde_json::json!({
                "protobuf_error": protobuf_err.to_string(),
            }));
            let text = String::from_utf8_lossy(&body);
            let parsed: Option<Vec<FriendEntry>> = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|root| {
                    let arr = root
                        .pointer("/response/friendslist/friends")
                        .and_then(|v| v.as_array())?;
                    let mut out = Vec::new();
                    for entry in arr {
                        // Accept string OR number for both fields — robust
                        // against either JSON encoding Valve chooses.
                        let sid = entry
                            .get("ulfriendid")
                            .and_then(|v| {
                                v.as_str().and_then(|s| s.parse::<u64>().ok())
                                    .or_else(|| v.as_u64())
                            })
                            .unwrap_or(0);
                        let rel = entry
                            .get("efriendrelationship")
                            .and_then(|v| {
                                v.as_u64()
                                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                            })
                            .unwrap_or(0);
                        if rel == RELATIONSHIP_FRIEND && sid != 0 {
                            out.push(FriendEntry {
                                steamid: sid,
                                name: String::new(),
                                playing_p2: false,
                            });
                        }
                    }
                    Some(out)
                });
            match parsed {
                Some(list) if !list.is_empty() => list,
                _ => {
                    gateway::event("friends_webapi_failed", serde_json::json!({
                        "stage": "protobuf_parse",
                        "error": protobuf_err.to_string(),
                        "body_preview": String::from_utf8_lossy(&body[..body.len().min(256)]).to_string(),
                    }));
                    return Err(FetchFriendsError::Io(protobuf_err));
                }
            }
        }
    };
    friends.truncate(cap);
    gateway::event("friends_webapi_received", serde_json::json!({
        "count": friends.len(),
    }));
    // NAME ENRICHMENT: the WebAPI reply carries bare SteamIDs only. Fill
    // persona names over the same HTTPS channel (community XML) so the
    // PS3-off/VPN-on pairing-time dropdown is usable with names. Budget is
    // generous (60 s): this is the ONLY name source on this path, the call
    // rides the user's fetch thread, and every entry is eligible.
    enrich_names_https(&mut friends, Duration::from_secs(60));
    Ok(friends)
}

/// Persona NAMES over key-free HTTPS community XML (user-requested
/// enrichment, 2026-12-04). The CM persona push (EMsg 766) is the ideal
/// source but needs a live CM session; on the pairing-time paths (WebAPI,
/// or standalone CM where persona collection was skipped) we hold bare
/// SteamIDs. Valve's community endpoint
/// `https://steamcommunity.com/profiles/<id64>/?xml=1` answers over the
/// same HTTPS channel the QR sign-in uses (VPN-proof, field-proven on
/// this project's network) and carries the persona name as
/// <steamID>NAME</steamID>. Key-free, no developer-API registration.
///
/// GRACEFUL BY DESIGN: on any failure an entry keeps its bare SteamID —
/// the dropdown worked like that before this existed. Sequential requests
/// with a 4 s per-request timeout, `budget` caps the whole pass, so a long
/// list degrades to partial names instead of hanging the fetch thread.
pub fn enrich_names_https(friends: &mut [FriendEntry], budget: Duration) {
    use reqwest::blocking::Client;
    let targets: Vec<usize> = friends
        .iter()
        .enumerate()
        .filter(|(_, f)| f.name.is_empty())
        .map(|(i, _)| i)
        .collect();
    if targets.is_empty() {
        return;
    }
    let requested = targets.len();
    let Ok(client) = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .user_agent("Portal2LocalGateway/0.1")
        .build()
    else {
        return;
    };
    let start = Instant::now();
    let mut named = 0usize;
    for idx in targets {
        if start.elapsed() >= budget {
            break;
        }
        let url = format!(
            "https://steamcommunity.com/profiles/{}/?xml=1",
            friends[idx].steamid
        );
        let Ok(response) = client.get(&url).send() else { continue };
        if !response.status().is_success() {
            continue;
        }
        let Ok(body) = response.bytes() else { continue };
        let text = String::from_utf8_lossy(&body);
        // Exact-tag needle: "<steamID>" cannot match "<steamID64>".
        let Some(open) = text.find("<steamID>") else { continue };
        let rest = &text[open + "<steamID>".len()..];
        let Some(close) = rest.find("</steamID>") else { continue };
        let raw = rest[..close].trim();
        // Valve's community XML wraps the name in <![CDATA[...]]> — strip
        // it (field-observed 2026-12-04: labels showed the raw CDATA text).
        let raw = raw
            .strip_prefix("<![CDATA[")
            .map(|s| s.strip_suffix("]]>").unwrap_or(s))
            .unwrap_or(raw)
            .trim();
        if raw.is_empty() || raw.len() > 128 {
            continue;
        }
        let name = xml_unescape(raw);
        if !name.is_empty() {
            friends[idx].name = name;
            named += 1;
        }
    }
    gateway::event(
        "friends_names_enriched",
        json!({"named": named, "unnamed_targets": requested}),
    );
}

/// Minimal XML entity decode for persona names. Ampersand-first can in
/// theory fabricate an entity from "&amp;lt;"-style input; acceptable for
/// display names (worst case: a cosmetic misspelling in a dropdown label).
fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

/// Core: run GetFriendsList#1 on an already-logged-on session.
///
/// Reads with short poll windows so `cancel` stays responsive. Other
/// traffic on the wire (e.g. 146 notifications) is skipped, never
/// consumed destructively — pairing channels may share the stream
/// afterwards only if they have not yet entered their frame loops.
fn fetch_friends_on(
    stream: &mut TcpStream,
    envelope: &Envelope,
    steamid: u64,
    session: i64,
    cancel: &AtomicBool,
    job_seq: Arc<AtomicU64>,
    cap: usize,
) -> io::Result<Vec<FriendEntry>> {
    // JOBID (SteamKit GlobalID blueprint, 2026-12-04, user-directed): the
    // fetch uses next_gid() — seq|time|pid|box layout verified against
    // SteamKit/Types/GlobalID.cs — not the bare counter value.
    let jobid = next_gid(&job_seq);
    let header = build_rpc_header(TARGET_FRIENDSLIST, jobid, steamid, session);
    // CFriendsList_GetFriendsList_Request is empty — no body fields.
    let packet = p::message(EMSG_SERVICE_METHOD_CALL, &header, &[]);
    channel::send_frame(stream, &envelope.encode(&packet), Instant::now() + Duration::from_secs(5))?;
    gateway::event("friends_list_requested", serde_json::json!({
        "rpc": TARGET_FRIENDSLIST,
        "jobid": jobid,
    }));

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if Instant::now() >= deadline || cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other("steam chat: friends-list reply timed out"));
        }
        // 2 s windows — same cadence as the proven 751-logon loop. A
        // shorter window could consume a frame's first bytes and then
        // expire mid-header, desyncing the stream permanently.
        let frame_deadline = Instant::now() + Duration::from_secs(2);
        let packet = match channel::read_frame(stream, frame_deadline) {
            Ok(v) => v,
            Err(_) => continue,
        };
        // ENVELOPE DECODE + MULTI FLATTEN (same fix as the 751-wait loop,
        // 2026-12-04): inbound CM frames ride the RSA envelope and are
        // frequently Multi-wrapped (emsg 1); neither was handled here, so
        // the friends RPC reply was never recognized. Iterate every
        // member as its own candidate packet.
        let packet = match envelope.decode(&packet) {
            Ok(decoded) => decoded,
            Err(_) => packet, // plaintext fallback (early replies)
        };
        let members = match p::flatten(&packet) {
            Ok(v) => v,
            Err(_) => vec![packet],
        };
        // BATCHED TAP (refreshed 2026-12-04, post-verification): one
        // aggregated event per wire-frame (the per-member events burst
        // same-millisecond duplicates — one Multi frame carries e.g.
        // 146 + 5553 + 147 together), and the events carry OUR jobid so
        // a reply can be attributed at a glance. Jobid is 1 on a fresh
        // session by construction (counter starts at 1, RPC is first
        // user); it is jobid_TARGET (header 11) that the 147 reply
        // echoes. Reading guide: a 147/152 member = the RPC reply;
        // 305 = the push path; nothing at all = transport.
        gateway::event("friends_wait_packet", serde_json::json!({
            "jobid": jobid,
            "members": members.iter().filter_map(|m| p::id(m).ok())
                .collect::<Vec<_>>(),
        }));
        for packet in members {
            let Ok(emsg) = p::id(&packet) else { continue };
            // UNSOLICITED FRIENDS PUSH (2026-12-04): the CM can push
            // CMsgClientFriendsList (EMsg 305) to a freshly logged-on
            // client on its own — how real Steam clients (and SteamKit's
            // SteamFriends) primarily obtain the list. This session type
            // ended up NOT needing it: the field-verified reply path is
            // EMsg 147 (below) ~200 ms after the 151 RPC. The 305 catch
            // remains as a belt-and-braces delivery path — same
            // CMsgClientFriendsList body shape in either case.
            if emsg == 305 {                let (_h, body) = match split_packet(&packet) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let list = match p::fields(body) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let mut friends = Vec::new();
                for f in list.iter().filter(|f| f.number == 2 && f.wire == 2) {
                    let Ok(ff) = p::fields(f.value) else { continue };
                    let sid = p::uint(&ff, 1).ok().flatten().unwrap_or(0);
                    let rel = p::uint(&ff, 2).ok().flatten().unwrap_or(0);
                    if rel == RELATIONSHIP_FRIEND && sid != 0 {
                        friends.push(FriendEntry {
                            steamid: sid,
                            name: String::new(),
                            playing_p2: false,
                        });
                    }
                    if friends.len() >= cap {
                        break;
                    }
                }
                gateway::event("friends_list_received", serde_json::json!({
                    "count": friends.len(),
                    "via": "emsg_305_push",
                }));
                return Ok(friends);
            }
            // REPLY GATE (field-verified 2026-12-04 via the body-hex tap):
            // this CM answers modern 151 service calls on the LEGACY
            // response channel, EMsg 147 ClientServiceMethodLegacyResponse
            // — the 106-byte GetFriendsList reply arrived with
            // jobid_target=1, target_job_name="FriendsList.GetFriendsList#1",
            // eresult=1, and a GetFriendsList_Response body. Accept 147 AND
            // the modern 152; both carry the same proto header + response
            // body shapes. The pre-logon 305 push also remains accepted
            // above as a third delivery path.
            if emsg != EMSG_SERVICE_METHOD_LEGACY_RESPONSE
                && emsg != EMSG_SERVICE_METHOD_RESPONSE
            {
                continue; // 146 notifications, heartbeats — not ours
            }
            let (fields, body) = match split_packet(&packet) {
                Ok(v) => v,
                Err(_) => continue,
            };
        // SteamKit discipline: replies echo the request's jobid. Some
        // response paths carry it in jobid_source (10), others in
        // jobid_target (11) — accept either, never both-absent.
        let job_src = header_uint(&fields, 10)?.unwrap_or(0);
        let job_dst = header_uint(&fields, 11)?.unwrap_or(0);
        if jobid != 0 && job_src != jobid && job_dst != jobid {
            continue; // someone else's RPC
        }
        let body_fields = p::fields(body)?;
        // CFriendsList_GetFriendsList_Response.friendslist = field 1
        // (bytes-wire: a nested CMsgClientFriendsList).
        let Some(list_bytes) = p::bytes(&body_fields, 1)? else {
            return Err(io::Error::other("steam chat: friends-list reply empty"));
        };
        let list = p::fields(list_bytes)?;
        let mut friends = Vec::new();
        // CMsgClientFriendsList.friends = repeated field 2.
        for f in list.iter().filter(|f| f.number == 2 && f.wire == 2) {
            let ff = p::fields(f.value)?;
            let sid = p::uint(&ff, 1)?.unwrap_or(0);
            let rel = p::uint(&ff, 2)?.unwrap_or(0);
            // Keep only actual friends; relatives/clans/ignore entries drop.
            if rel == RELATIONSHIP_FRIEND && sid != 0 {
                friends.push(FriendEntry {
                    steamid: sid,
                    name: String::new(),
                    playing_p2: false,
                });
            }
            if friends.len() >= cap {
                break;
            }
        }
        gateway::event("friends_list_received", serde_json::json!({
            "count": friends.len(),
        }));
        return Ok(friends);
        }
    }
}

// ---------------------------------------------------------------------------
// Persona enrichment: names + "playing Portal 2" (joiner dropdown filter).
//
// The friend list gives bare SteamIDs; the persona push (EMsg 766) supplies
// display names and which app each friend is currently playing. All field
// numbers verified against OpenSteamworks' generated
// SteammessagesClientserverFriends.cs (CMsgClientPersonaState /
// CMsgClientRequestFriendData FieldNumber constants):
//   CMsgClientRequestFriendData { persona_state_requested=1 (varint),
//                                 friends=2 (repeated fixed64) }
//   CMsgClientPersonaState      { status_flags=1, friends=2 (repeated
//                                 Friend) }
//   Friend { friendid=1 (fixed64), persona_state=2 (varint),
//            game_played_app_id=3 (varint), player_name=15 (string),
//            game_name=55 (string), gameid=56 (fixed64),
//            rich_presence=71 (repeated KV { key=1, value=2 }) }
// ---------------------------------------------------------------------------

/// Fail-fast source check: a (person, game) pair a friend push can supply.
#[derive(Debug, Clone, Default)]
struct PersonaPush {
    steamid: u64,
    name: String,
    playing_p2: bool,
}

/// Parse one EMsg-766 packet body into the pushes the dropdown cares about.
fn parse_persona_state(body: &[u8]) -> io::Result<Vec<PersonaPush>> {
    let fields = p::fields(body)?;
    let mut out = Vec::new();
    // friends = repeated field 2 (len-delimited Friend messages).
    for f in fields.iter().filter(|f| f.number == 2 && f.wire == 2) {
        let ff = p::fields(f.value)?;
        let steamid = p::uint(&ff, 1)?.unwrap_or(0);
        if steamid == 0 {
            continue;
        }
        let name = p::bytes(&ff, 15)?
            .and_then(|b| String::from_utf8(b.to_vec()).ok())
            .unwrap_or_default();
        let appid = p::uint(&ff, 3)?.unwrap_or(0);
        out.push(PersonaPush {
            steamid,
            name,
            playing_p2: appid == PORTAL2_APPID,
        });
    }
    Ok(out)
}

/// Send the persona subscription request (EMsg 815) for the given friends.
/// Fields: persona_state_requested=1, friends=2 (repeated fixed64).
/// EMsg 815 is a plain CM message (no target_job_name) — only our own
/// steamid (header 1) and session (header 2) are stamped, mirroring how
/// the logon built its headers.
fn send_request_friend_data(
    stream: &mut TcpStream,
    envelope: &Envelope,
    steamid: u64,
    session: i64,
    friend_ids: &[u64],
    deadline: Instant,
) -> io::Result<()> {
    let mut body = Vec::with_capacity(8 + friend_ids.len() * 10);
    p::vi(1, PERSONA_REQUEST_FLAGS, &mut body);
    for fid in friend_ids {
        p::fixed64(2, *fid, &mut body);
    }
    let mut h = Vec::with_capacity(24);
    p::fixed64(1, steamid, &mut h);
    if session != 0 {
        p::vi(2, session as i64 as u64, &mut h);
    }
    let packet = p::message(EMSG_REQUEST_FRIEND_DATA, &h, &body);
    channel::send_frame(stream, &envelope.encode(&packet), deadline)?;
    gateway::event("persona_subscription_sent", serde_json::json!({
        "emsg": EMSG_REQUEST_FRIEND_DATA,
        "friends": friend_ids.len(),
    }));
    Ok(())
}

/// Collect persona pushes for a short window after subscribing. Returns
/// when every requested friend has been heard from or the window lapses —
/// never blocking the caller's progress indefinitely.
fn collect_persona_pushes(
    stream: &mut TcpStream,
    envelope: &Envelope,
    wanted: &[u64],
    deadline: Instant,
) -> io::Result<Vec<PersonaPush>> {
    let mut seen: std::collections::HashMap<u64, PersonaPush> =
        std::collections::HashMap::new();
    while Instant::now() < deadline {
        // 2 s windows — same cadence as the logon loop (a 200 ms window
        // could split a partially-arriving frame and desync the stream).
        let frame_deadline = Instant::now() + Duration::from_secs(2);
        let packet = match channel::read_frame(stream, frame_deadline) {
            Ok(v) => v,
            Err(_) => {
                if seen.len() >= wanted.len() {
                    break; // everyone reported — done early
                }
                continue;
            }
        };
        // ENVELOPE DECODE + MULTI FLATTEN (same fix as the other readers,
        // 2026-12-04): inbound CM frames ride the RSA envelope and are
        // frequently Multi-wrapped; without this, the 766 persona pushes
        // were never seen here and names fell back to community XML.
        let Ok(packet) = envelope.decode(&packet) else { continue };
        let members = match p::flatten(&packet) {
            Ok(v) => v,
            Err(_) => vec![packet],
        };
        for packet in members {
            let Ok(emsg) = p::id(&packet) else { continue };
            if emsg != EMSG_CLIENT_PERSONA_STATE {
                continue;
            }
            let (_, _, body) = p::proto(&packet)?;
            for push in parse_persona_state(body)? {
                if wanted.contains(&push.steamid) {
                    seen.insert(push.steamid, push);
                }
            }
            if seen.len() >= wanted.len() {
                break;
            }
        }
        if seen.len() >= wanted.len() {
            break;
        }
    }
    Ok(seen.into_values().collect())
}

/// Standalone friends-list fetch for the GUI: a fresh, SHORT-LIVED CM
/// session (same standalone-logon discipline as pairing — never the
/// gateway's live session). Own thread; the GUI drops the receiver on
/// sign-out or toggle-away.
pub fn fetch_friends(
    auth: &Authorization,
    cancel: Arc<AtomicBool>,
    cap: usize,
) -> Result<Vec<FriendEntry>, FetchFriendsError> {
    // Reuse SteamChatChannel::connect purely for its logon+session capture:
    // peer_steamid/code are irrelevant to a lookup-only session.
    // REV: the connect budget was 20 s — enough for ONE CM attempt. With the
    // endpoint fallback that starved every fresh candidate to instant
    // frame_deadline failures (observed: 23 endpoints "failed" in 29 s).
    // This is a background thread behind a "loading friends…" indicator:
    // 90 s overall / 10 s per endpoint lets several candidates be tried
    // for real.
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut ch = SteamChatChannel::connect(auth, 0, "000000", false, deadline, cancel)
        .map_err(|e| match e {
            SteamChatError::LoginFailed(s) => FetchFriendsError::LoginFailed(s),
            SteamChatError::NotFriends | SteamChatError::PeerUnreachable => {
                FetchFriendsError::Protocol("unexpected_session_state")
            }
            SteamChatError::Io(e) => FetchFriendsError::Io(e),
        })?;
    let mut friends = fetch_friends_on(
        &mut ch.stream, &ch.envelope, ch.steamid, ch.session,
        ch.cancel.as_ref(), ch.job_seq.clone(), cap,
    )
    .map_err(|e| {
        if e.kind() == io::ErrorKind::TimedOut || e.to_string().contains("timed out") {
            FetchFriendsError::Timeout
        } else {
            FetchFriendsError::Io(e)
        }
    })?;

    // Persona enrichment: request names + game state for everyone we got,
    // then collect pushes for at most 8 s (earlier when all respond).
    // Degradation is graceful: a missing push leaves the entry with its
    // bare SteamID and no Portal-2 tag; nothing here is fatal.
    if !friends.is_empty() {
        let ids: Vec<u64> = friends.iter().map(|f| f.steamid).collect();
        let sub_deadline = Instant::now() + Duration::from_secs(5);
        if send_request_friend_data(
            &mut ch.stream, &ch.envelope, ch.steamid, ch.session,
            &ids, sub_deadline,
        )
        .is_ok()
        {
            let push_deadline = Instant::now() + Duration::from_secs(8);
            if let Ok(pushes) =
                collect_persona_pushes(&mut ch.stream, &ch.envelope, &ids, push_deadline)
            {
                for push in pushes {
                    if let Some(f) = friends.iter_mut().find(|f| f.steamid == push.steamid) {
                        if !push.name.is_empty() {
                            f.name = push.name;
                        }
                        f.playing_p2 = push.playing_p2;
                    }
                }
            }
        }
        // Portal 2 players float to the top of the dropdown.
        friends.sort_by_key(|f| !f.playing_p2);
    }
    // NAME ENRICHMENT (2026-12-04, user-requested): whatever the CM persona
    // pass left unnamed gets its persona name from the key-free community
    // XML endpoint over HTTPS — VPN-proof, graceful to bare SteamIDs. The
    // 45 s budget bounds the whole pass; a standalone logon + friends RPC +
    // persona push already consumed most of the 90 s fetch deadline, and the
    // fetch runs on a background thread behind a "loading friends…"
    // indicator, so a partial result is better than names-or-nothing.
    enrich_names_https(&mut friends, Duration::from_secs(45));
    Ok(friends)
}

// ---------------------------------------------------------------------------
// Tests — codec roundtrips mirror the rendezvous suite
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_roundtrip() {
        let marker = room_marker("123456");
        let frame = b"handshake frame bytes";
        let body = encode_body(&marker, 7, frame);
        assert!(body.starts_with("P2PAIR:"));
        let (seq, decoded) = decode_body(&body, &marker).unwrap();
        assert_eq!(seq, 7);
        assert_eq!(decoded, frame);
        // Wrong marker: rejected as foreign chatter.
        assert!(decode_body(&body, &room_marker("654321")).is_none());
        // Human chatter: rejected.
        assert!(decode_body("hey, join my lobby!", &marker).is_none());
    }

    #[test]
    fn marker_is_stable_and_short() {
        let m = room_marker("000000");
        assert_eq!(m.len(), 16);
        assert!(m.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(m, room_marker("000000"));
        assert_ne!(m, room_marker("000001"));
    }

    #[test]
    fn send_request_fields() {
        let req = build_send_request(0x0110_0001_0000_0001, "hello");
        let f = p::fields(&req).unwrap();
        assert_eq!(p::uint(&f, 1).unwrap(), Some(0x0110_0001_0000_0001));
        assert_eq!(p::uint(&f, 2).unwrap(), Some(1)); // chat_entry_type
        assert_eq!(p::bytes(&f, 3).unwrap(), Some(b"hello".as_slice()));
    }

    #[test]
    fn call_header_carries_job_and_target() {
        let h = build_call_header(42, 0x0110_0001_0000_0001, 0);
        let f = p::fields(&h).unwrap();
        assert_eq!(p::uint(&f, 1).unwrap(), Some(0x0110_0001_0000_0001));
        assert_eq!(p::uint(&f, 10).unwrap(), Some(42));
        let target = p::bytes(&f, 12).unwrap().unwrap();
        assert_eq!(target, b"FriendMessages.SendMessage#1");
    }

    // ---------------------------------------------------------------
    // Friends-list dropdown: response-shape parsing (SteamKit-verified).
    // ---------------------------------------------------------------

    /// Build one friend record { ulfriendid=1 (fixed64),
    /// efriendrelationship=2 } the way Valve's CMsgClientFriendsList
    /// encodes it, then a full GetFriendsList#1 response wrapping a list
    /// of them as CMsgClientFriendsList.friends (field 2) inside
    /// GetFriendsList_Response.friendslist (field 1).
    fn sample_friendslist_response(
        entries: &[(u64, u64)],
    ) -> Vec<u8> {
        let mut list = Vec::new();
        for (sid, rel) in entries {
            let mut fr = Vec::new();
            p::fixed64(1, *sid, &mut fr);
            p::vi(2, *rel, &mut fr);
            p::bin(2, &fr, &mut list); // friends = repeated field 2
        }
        p::vi(1, 0, &mut list); // bincremental = false
        let mut resp = Vec::new();
        p::bin(1, &list, &mut resp); // friendslist = field 1
        resp
    }

    #[test]
    fn friendslist_response_parses_friends_only() {
        let body = sample_friendslist_response(&[
            (0x0110_0001_0000_0001, 3), // Friend — keep
            (0x0110_0001_0000_0002, 5), // RequestRecipient — drop
            (0x0110_0001_0000_0003, 3), // Friend — keep
            (0x0110_0001_0000_0004, 2), // RequestInitiator — drop
            (0, 3),                     // zero steamid — drop
        ]);
        let outer = p::fields(&body).unwrap();
        let list = p::bytes(&outer, 1).unwrap().unwrap();
        let lf = p::fields(list).unwrap();
        let mut kept = Vec::new();
        for f in lf.iter().filter(|f| f.number == 2 && f.wire == 2) {
            let ff = p::fields(f.value).unwrap();
            let sid = p::uint(&ff, 1).unwrap().unwrap();
            let rel = p::uint(&ff, 2).unwrap().unwrap();
            if rel == RELATIONSHIP_FRIEND && sid != 0 {
                kept.push(sid);
            }
        }
        assert_eq!(
            kept,
            vec![0x0110_0001_0000_0001, 0x0110_0001_0000_0003],
            "only efriendrelationship==3 with nonzero steamid survives"
        );
    }

    #[test]
    fn rpc_header_generalizes_over_target() {
        // The friends RPC must carry ITS target name, not the chat one.
        let h = build_rpc_header(TARGET_FRIENDSLIST, 7, 0x0110_0001_0000_0001, 99);
        let f = p::fields(&h).unwrap();
        assert_eq!(p::uint(&f, 10).unwrap(), Some(7));
        assert_eq!(p::uint(&f, 2).unwrap(), Some(99), "session stamped");
        let target = p::bytes(&f, 12).unwrap().unwrap();
        assert_eq!(target, b"FriendsList.GetFriendsList#1");
        // Original chat header unchanged (regression guard).
        let old = build_call_header(1, 0x0110_0001_0000_0001, 5);
        let fo = p::fields(&old).unwrap();
        assert_eq!(
            p::bytes(&fo, 12).unwrap().unwrap(),
            b"FriendMessages.SendMessage#1"
        );
    }

    // ---------------------------------------------------------------
    // Persona pushes (names + "playing Portal 2"), OpenSteamworks-
    // verified CMsgClientPersonaState shapes.
    // ---------------------------------------------------------------

    /// One Friend submessage encoded the way the CM does it:
    /// friendid=1 (fixed64), game_played_app_id=3 (varint),
    /// player_name=15 (string). Wrapped in CMsgClientPersonaState
    /// { friends=2 (repeated) }.
    fn sample_persona_body(entries: &[(u64, u64, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        p::vi(1, 0x03FF, &mut body); // status_flags
        for (sid, appid, name) in entries {
            let mut fr = Vec::new();
            p::fixed64(1, *sid, &mut fr);
            if *appid != 0 {
                p::vi(3, *appid, &mut fr); // game_played_app_id
            }
            if !name.is_empty() {
                p::bin(15, name.as_bytes(), &mut fr); // player_name
            }
            p::bin(2, &fr, &mut body); // friends = repeated field 2
        }
        body
    }

    #[test]
    fn persona_push_parses_names_and_portal2() {
        let body = sample_persona_body(&[
            (0x0110_0001_0000_0001, 620, "Dave"), // playing Portal 2
            (0x0110_0001_0000_0002, 440, "Gordon"), // TF2 — not Portal 2
            (0x0110_0001_0000_0003, 0, ""), // no game, no name pushed
        ]);
        let pushes = parse_persona_state(&body).unwrap();
        assert_eq!(pushes.len(), 3);
        let dave = pushes.iter().find(|p| p.steamid == 0x0110_0001_0000_0001).unwrap();
        assert_eq!(dave.name, "Dave");
        assert!(dave.playing_p2, "appid 620 must set playing_p2");
        let gordon = pushes.iter().find(|p| p.steamid == 0x0110_0001_0000_0002).unwrap();
        assert_eq!(gordon.name, "Gordon");
        assert!(!gordon.playing_p2, "appid 440 must NOT set playing_p2");
        let anon = pushes.iter().find(|p| p.steamid == 0x0110_0001_0000_0003).unwrap();
        assert!(anon.name.is_empty());
        assert!(!anon.playing_p2);
    }

    #[test]
    fn persona_dedup_keeps_last_push_per_friend() {
        // The CM commonly sends several 766s; collect_persona_pushes keys
        // by steamid, so the last push per friend wins. Duplicate entries
        // in one packet: parser keeps BOTH in order; dedup by steamid
        // happens in the collector's HashMap insert.
        let body = sample_persona_body(&[
            (0x0110_0001_0000_0001, 440, "Dave"),
            (0x0110_0001_0000_0001, 620, "Dave"),
        ]);
        let pushes = parse_persona_state(&body).unwrap();
        assert_eq!(pushes.len(), 2);
        assert!(!pushes[0].playing_p2, "first push (440) unmarked");
        assert!(pushes[1].playing_p2, "second push (620) marked");
    }

    #[test]
    fn friend_entry_label_marks_portal2() {
        let in_game = FriendEntry {
            steamid: 76561198000000001,
            name: "Dave".into(),
            playing_p2: true,
        };
        assert_eq!(in_game.label(), "Dave — playing Portal 2");
        let plain = FriendEntry {
            steamid: 76561198000000002,
            name: String::new(),
            playing_p2: false,
        };
        // No name pushed: label falls back to the SteamID digits.
        assert_eq!(plain.label(), "76561198000000002");
    }

    #[test]
    fn portal2_players_sort_first() {
        let mut list = vec![
            FriendEntry { steamid: 1, name: "a".into(), playing_p2: false },
            FriendEntry { steamid: 2, name: "b".into(), playing_p2: true },
            FriendEntry { steamid: 3, name: "c".into(), playing_p2: false },
        ];
        list.sort_by_key(|f| !f.playing_p2);
        assert_eq!(list[0].steamid, 2);
    }
}
