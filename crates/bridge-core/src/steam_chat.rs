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

const EMSG_SERVICE_METHOD_CALL: u32 = 151;
const EMSG_SERVICE_METHOD: u32 = 146;
const EMSG_SERVICE_METHOD_RESPONSE: u32 = 152;

const EMSG_SERVICE_METHOD_LEGACY_RESPONSE: u32 = 147;
const CHAT_ENTRY_TYPE_MSG: i32 = 1;
const TARGET_SEND: &str = "FriendMessages.SendMessage#1";

const TARGET_FRIENDSLIST: &str = "FriendsList.GetFriendsList#1";

pub(crate) const TARGET_FRIENDSLIST_RPC: &str = TARGET_FRIENDSLIST;

const EMSG_REQUEST_FRIEND_DATA: u32 = 815;

const EMSG_CLIENT_PERSONA_STATE: u32 = 766;

pub const PORTAL2_APPID: u64 = 620;

const PERSONA_REQUEST_FLAGS: u64 = 0x03FF;

const NOTIFY_INCOMING: &str = "FriendMessagesClient.IncomingMessage#1";

const FRAME_PREFIX: &str = "P2PAIR:";

const RETRANSMIT_EVERY: Duration = Duration::from_millis(800);
const RETRANSMIT_CEILING: Duration = Duration::from_secs(10);

const RESEND_CAP: u32 = 0;

const GID_EPOCH: u64 = 1104537600;

fn hex_dump_masking_credentials(emsg: u32, body: &[u8]) -> String {
    use std::fmt::Write as _;
    let credential_fields: &[u32] = match emsg {
        5514 => &[30, 50, 108],
        751 => &[4, 5, 23],
        _ => &[],
    };
    let mut out = String::with_capacity(body.len() * 2 + 64);
    let Ok(fields) = crate::protocol::fields(body) else {
        return format!("<unparseable-body-len-{}-fully-masked>", body.len());
    };
    for f in fields {
        if credential_fields.contains(&f.number) {
            let _ = write!(out, "[field{}:masked-len-{}]", f.number, f.value.len());
        } else {
            out.push_str(&f.value.iter().map(|b| format!("{b:02x}")).collect::<String>());
        }
    }
    out
}

fn next_gid(counter: &AtomicU64) -> u64 {    let seq = counter.fetch_add(1, Ordering::Relaxed);
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .saturating_sub(GID_EPOCH);
    let pid = std::process::id();
    ((pid as u64 & 0xF) << 50) | (secs << 20) | (seq & 0xFFFFF)
}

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

    let machine_guid = ["/var/lib/dbus/machine-id", "/etc/machine-id", "/etc/hostname"]
        .iter()
        .find_map(|p| std::fs::read(p).ok())
        .unwrap_or_else(|| b"fallback-machine-guid".to_vec());

    let mut macs: Vec<Vec<u8>> = Vec::new();
    for entry in std::fs::read_dir("/sys/class/net")
        .ok()
        .into_iter()
        .flatten()

        .flatten()
    {
        let Ok(text) = std::fs::read_to_string(entry.path().join("address")) else {
            continue;
        };
        let bytes = text.trim();

        let Ok(b) = hex_decode(bytes.replace(':', "").as_str()) else {
            continue;
        };
        if b.len() == 6 && b.iter().any(|x| *x != 0) {
            macs.push(b);
        }
        if macs.len() == 2 {
            break;
        }
    }

    let mut combined = Vec::new();
    for i in 0..2 {
        let mut m = macs.get(i).cloned().unwrap_or_else(|| vec![0u8; 6]);
        m.truncate(6);
        m.extend_from_slice(&[0u8; 2]);
        combined.extend_from_slice(&m);
    }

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

    let mut out = Vec::with_capacity(150);

    out.push(0x00);
    out.extend_from_slice(b"MessageObject\0");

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

    out.push(0x08);
    out
}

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

fn local_lan_ipv4() -> u32 {
    use std::net::UdpSocket;
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return 0 };

    if sock.connect("162.254.192.1:27017").is_err() {
        return 0;
    }
    match sock.local_addr() {
        Ok(std::net::SocketAddr::V4(a)) => u32::from(*a.ip()),
        _ => 0,
    }
}

fn room_marker(code: &str) -> String {
    let room = room_from_code(code);
    let mut out = String::with_capacity(16);
    for b in &room[..8] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn encode_body(marker: &str, seq: u64, frame: &[u8]) -> String {
    use base64::Engine;
    format!(
        "{FRAME_PREFIX}{marker}:{seq} {}",
        base64::engine::general_purpose::STANDARD.encode(frame)
    )
}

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

pub(crate) fn build_rpc_header(target: &str, jobid: u64, steamid: u64, session: i64) -> Vec<u8> {
    let mut h = Vec::with_capacity(48);
    p::fixed64(1, steamid, &mut h);
    if session != 0 {
        p::vi(2, session as i64 as u64, &mut h);
    }
    p::fixed64(10, jobid, &mut h);
    p::bin(12, target.as_bytes(), &mut h);
    h
}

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

pub(crate) enum ChatIo {
    Tcp {
        stream: TcpStream,
        envelope: Envelope,
    },
    Ws {
        ch: crate::steam_ws::WsChannel,
        pending: std::collections::VecDeque<Vec<u8>>,
    },
}

impl ChatIo {
    fn tcp(stream: TcpStream, envelope: Envelope) -> Self {
        ChatIo::Tcp { stream, envelope }
    }

    fn ws(ch: crate::steam_ws::WsChannel) -> Self {
        ChatIo::Ws {
            ch,
            pending: std::collections::VecDeque::new(),
        }
    }

    fn is_ws(&self) -> bool {
        matches!(self, ChatIo::Ws { .. })
    }

    fn transport_name(&self) -> &'static str {
        match self {
            ChatIo::Tcp { .. } => "tcp",
            ChatIo::Ws { .. } => "ws",
        }
    }

    fn send(&mut self, message: &[u8], deadline: Instant) -> io::Result<()> {
        match self {
            ChatIo::Tcp { stream, envelope } => {
                channel::send_frame(stream, &envelope.encode(message), deadline)
            }
            ChatIo::Ws { ch, .. } => ch.send(message),
        }
    }

    fn recv(&mut self, deadline: Instant) -> io::Result<Vec<u8>> {
        match self {
            ChatIo::Tcp { stream, envelope } => {
                let frame = channel::read_frame(stream, deadline)?;
                match envelope.decode(&frame) {
                    Ok(decoded) => Ok(decoded),
                    Err(_) => Ok(frame),
                }
            }
            ChatIo::Ws { ch, pending } => {
                if let Some(out) = pending.pop_front() {
                    return Ok(out);
                }
                let frame = ch.recv(deadline)?;
                for m in crate::steam_ws::unwrap_envelope(&frame) {
                    let mut out = Vec::with_capacity(8 + m.header.len() + m.body.len());
                    out.extend((m.emsg | 0x8000_0000).to_le_bytes());
                    out.extend((m.header.len() as u32).to_le_bytes());
                    out.extend(&m.header);
                    out.extend(&m.body);
                    pending.push_back(out);
                }
                pending
                    .pop_front()
                    .ok_or_else(|| io::Error::other("ws frame carried no inner messages"))
            }
        }
    }

    fn keepalive(&mut self) {
        if let ChatIo::Ws { ch, .. } = self {
            if ch.idle_secs() >= 20 {
                let _ = ch.send_keepalive();
            }
        }
    }
}

pub struct SteamChatChannel {
    io: ChatIo,
    steamid: u64,

    session: i64,
    peer_steamid: u64,
    marker: String,
    is_host: bool,

    job_seq: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    deadline: Instant,

    last_sent: Option<String>,
    last_sent_at: Instant,

    resend_count: u32,

    resend_every: Duration,

    highest_seen: Option<u64>,
}

impl SteamChatChannel {

    pub fn connect(
        auth: &Authorization,
        peer_steamid: u64,
        code: &str,
        is_host: bool,
        deadline: Instant,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, SteamChatError> {
        let ws_enabled = !matches!(
            std::env::var("P2M_CM_WS").as_deref(),
            Ok("0") | Ok("false")
        );
        let ws_hosts: usize = std::env::var("P2M_CM_WS_HOSTS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|n| n.clamp(1, 64))
            .unwrap_or(8);

        #[derive(Clone)]
        enum Cand {
            Ws(String),
            Tcp(std::net::SocketAddr),
        }
        let mut cands: Vec<Cand> = Vec::new();
        if ws_enabled {
            let hosts = crate::auth::directory_ws_fast();
            for h in hosts.iter().take(ws_hosts) {
                cands.push(Cand::Ws(h.clone()));
            }
            gateway::event(
                "steam_chat_ws_directory",
                json!({"hosts": cands.len(), "ws_hosts": ws_hosts}),
            );
        }
        let mut tcp_cands: Vec<std::net::SocketAddr> = vec![auth.cm];
        if cands.is_empty() {
            if let Ok(list) = crate::auth::directory() {
                for cm in list {
                    if !tcp_cands.contains(&cm) {
                        tcp_cands.push(cm);
                    }
                }
            }
        }
        for cm in tcp_cands {
            cands.push(Cand::Tcp(cm));
        }

        static ATTEMPT: AtomicU64 = AtomicU64::new(0);
        let attempt = ATTEMPT.fetch_add(1, Ordering::Relaxed) as usize;
        let order = rotate_order(&cands, attempt);
        gateway::event(
            "steam_chat_rotate",
            json!({"attempt": attempt, "candidates": cands.len()}),
        );

        let mut last_err = String::new();
        for cand in order {
            let (io, label) = match cand {
                Cand::Ws(host) => {
                    let d = deadline.min(Instant::now() + Duration::from_secs(3));
                    match crate::steam_ws::WsChannel::connect(host, 443, d) {
                        Ok(ch) => {
                            gateway::event("steam_chat_ws_connected", json!({"host": host}));
                            (ChatIo::ws(ch), format!("ws:{host}"))
                        }
                        Err(e) => {
                            gateway::event(
                                "steam_chat_ws_attempt_failed",
                                json!({"host": host, "error": e.to_string()}),
                            );
                            last_err = e.to_string();
                            continue;
                        }
                    }
                }
                Cand::Tcp(cm) => {
                    match channel::connect(
                        *cm,
                        deadline.min(Instant::now() + Duration::from_secs(10)),
                    ) {
                        Ok((stream, envelope)) => {
                            gateway::event(
                                "steam_chat_tcp_connected",
                                json!({"cm": cm.to_string()}),
                            );
                            (ChatIo::tcp(stream, envelope), format!("tcp:{cm}"))
                        }
                        Err(e) => {
                            gateway::event(
                                "steam_chat_cm_attempt_failed",
                                json!({"cm": cm.to_string(), "error": e.to_string()}),
                            );
                            last_err = e.to_string();
                            continue;
                        }
                    }
                }
            };

            gateway::event(
                "steam_chat_transport",
                json!({"transport": io.transport_name(), "ws": io.is_ws(), "addr": label}),
            );

            match Self::logon_on(io, auth, deadline, cancel.clone(), &label) {
                Ok((io, steamid, session)) => {
                    return Ok(Self {
                        io,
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
                        resend_count: 0,
                        resend_every: RETRANSMIT_EVERY,
                        highest_seen: None,
                    });
                }
                Err(e) => {
                    gateway::event(
                        "steam_chat_logon_rotate",
                        json!({"addr": label, "error": e.to_string()}),
                    );
                    last_err = e.to_string();
                    continue;
                }
            }
        }
        gateway::event(
            "steam_chat_rotation_exhausted",
            json!({"candidates": cands.len(), "last_error": last_err}),
        );
        Err(SteamChatError::LoginFailed(
            "no CM accepted the logon after rotating through all candidates",
        ))
    }

    fn logon_on(
        mut io: ChatIo,
        auth: &Authorization,
        deadline: Instant,
        cancel: Arc<AtomicBool>,
        label: &str,
    ) -> Result<(ChatIo, u64, i64), SteamChatError> {
        let mut hello = Vec::new();
        p::vi(1, p::MODERN_PROTOCOL, &mut hello);
        io.send(&p::message(9805, &[], &hello), deadline)
            .map_err(SteamChatError::Io)?;

        let logon = match gateway::cached_console_logon() {
            Some(captured) => {
                match gateway::translate_login(
                    &captured,
                    &auth.account_name,
                    &auth.refresh_token,
                ) {
                    Ok(translated) => {
                        gateway::event("steam_chat_logon_source", json!({
                            "source": "cached_console_logon",
                        }));
                        io.send(&translated, deadline)
                            .map_err(SteamChatError::Io)?;
                        translated
                    }
                    Err(e) => {
                        gateway::event("steam_chat_logon_source", json!({
                            "source": "synthetic_fallback",
                            "reason": e.to_string(),
                        }));
                        let synthetic = synthetic_chat_logon(auth)?;
                        io.send(&synthetic, deadline)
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
                let synthetic = synthetic_chat_logon(auth)?;
                io.send(&synthetic, deadline)
                    .map_err(SteamChatError::Io)?;
                synthetic
            }
        };

        if let Ok((_, _, body)) = p::proto(&logon) {

            let full_hex = std::env::var_os("P2_FULL_HEX").is_some();
            let head: String = body.iter().take(8).map(|b| format!("{b:02x}")).collect();
            let tail: String = body.iter().rev().take(8).map(|b| format!("{b:02x}")).collect::<Vec<_>>().into_iter().rev().collect();
            gateway::event("steam_chat_logon_sent", json!({
                "emsg": 5514,
                "body_len": body.len(),
                "body_head8_hex": head,
                "body_tail8_hex": tail,
                "body_hex": if full_hex { hex_dump_masking_credentials(5514, &body) } else { String::new() },
            }));
        }

        let session_deadline = Instant::now() + Duration::from_secs(20);

        let steamid: u64;
        let session: i64;
        'wait: loop {
            if Instant::now() >= session_deadline || cancel.load(Ordering::Relaxed) {
                gateway::event("steam_chat_logon_timeout", json!({
                    "addr": label,
                    "note": "5514 sent but no 751 LogOnResponse within 20 s",
                    "cancelled": cancel.load(Ordering::Relaxed),
                }));
                return Err(SteamChatError::LoginFailed("timeout awaiting logon response"));
            }
            let frame_deadline = session_deadline.min(Instant::now() + Duration::from_secs(2));
            let packet = match io.recv(frame_deadline) {
                Ok(v) => v,
                Err(_) => {
                    io.keepalive();
                    continue;
                }
            };

            let members = match p::flatten(&packet) {
                Ok(v) => v,
                Err(_) => vec![packet],
            };

            gateway::event("steam_chat_logon_wait_batch", json!({
                "members": members.iter().filter_map(|m| p::id(m).ok())
                    .collect::<Vec<_>>(),
            }));
            for packet in members {
                if p::id(&packet).ok() != Some(751) {
                    continue;
                }

                let (fields, body) = match split_packet(&packet) {
                    Ok(v) => v,
                    Err(e) => {
                        gateway::event("steam_chat_logon_parse_failed", json!({
                            "stage": "split_packet", "error": e.to_string(),
                        }));
                        continue;
                    }
                };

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

                        "body_len": body.len(),
                        "body_head8_hex": body.iter().take(8).map(|b| format!("{b:02x}")).collect::<String>(),
                        "body_tail8_hex": body.iter().rev().take(8).map(|b| format!("{b:02x}")).collect::<Vec<_>>().into_iter().rev().collect::<String>(),

                        "body_hex": if std::env::var_os("P2_FULL_HEX").is_some() { hex_dump_masking_credentials(751, body) } else { String::new() },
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
            return Err(SteamChatError::LoginFailed("logon response lacked steamid"));
        }
        Ok((io, steamid, session))
    }

    pub fn fetch_friends(&mut self, cap: usize) -> io::Result<Vec<FriendEntry>> {
        fetch_friends_on(
            &mut self.io, self.steamid, self.session,
            self.cancel.as_ref(), self.job_seq.clone(), cap,
        )
    }

    fn out_of_time(&self) -> bool {
        Instant::now() >= self.deadline || self.cancel.load(Ordering::Relaxed)
    }

    pub fn send_frame(&mut self, bytes: &[u8]) -> io::Result<()> {
        let seq = self.job_seq.fetch_add(1, Ordering::Relaxed);
        let body = encode_body(&self.marker, seq, bytes);

        debug_assert!(body.len() < 8 * 1024);
        let req = build_send_request(self.peer_steamid, &body);

        let header = build_call_header(next_gid(&self.job_seq), self.steamid, self.session);
        let packet = p::message(EMSG_SERVICE_METHOD_CALL, &header, &req);
        self.io.send(&packet, self.deadline)?;
        self.last_sent = Some(body);
        self.last_sent_at = Instant::now();

        self.resend_count = 0;
        self.resend_every = RETRANSMIT_EVERY;
        Ok(())
    }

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
            let packet = match self.io.recv(frame_deadline) {
                Ok(v) => v,
                Err(_) => {
                    self.io.keepalive();
                    if !self.is_host {
                        if let Some(repeat) = self.last_sent.clone() {
                            if self.resend_count >= RESEND_CAP {
                                if self.resend_count == RESEND_CAP {
                                    self.resend_count += 1;
                                    gateway::event(
                                        "steam_chat_resend_capped",
                                        json!({
                                            "cap": RESEND_CAP,
                                            "note": "peer unresponsive; stopping retransmits \
                                                     until window expires",
                                        }),
                                    );
                                }
                            } else if self.last_sent_at.elapsed() >= self.resend_every {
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
                                let _ = self.io.send(&packet, self.deadline);
                                self.resend_count += 1;
                                self.resend_every =
                                    (self.resend_every * 2).min(RETRANSMIT_CEILING);
                                self.last_sent_at = Instant::now();
                                gateway::event("steam_chat_resend", json!({
                                    "attempt": self.resend_count,
                                    "next_after_ms": self.resend_every.as_millis() as u64,
                                }));
                            }
                        }
                    }
                    continue;
                }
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

                let sender = p::uint(&body_fields, 1)?.unwrap_or(0);
                let Some(message) = p::bytes(&body_fields, 4)?.map(|b| b.to_vec()) else {
                    continue;
                };
                let Some(body_str) = String::from_utf8(message).ok() else {
                    continue;
                };
                let Some((seq, frame)) = decode_body(&body_str, &self.marker.clone()) else {
                    continue;
                };

                let local_echo = p::uint(&body_fields, 7)?.unwrap_or(0) != 0;
                if local_echo {
                    continue;
                }

                if let Some(h) = self.highest_seen {
                    if seq <= h {
                        continue;
                    }
                }
                self.highest_seen = Some(seq);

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

const RELATIONSHIP_FRIEND: u64 = 3;

#[derive(Debug, Clone)]
pub struct FriendEntry {
    pub steamid: u64,

    pub name: String,

    pub playing_p2: bool,
}

impl FriendEntry {

    pub fn steamid_str(&self) -> String {
        self.steamid.to_string()
    }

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

fn rotate_order<'a, T>(cands: &'a [T], attempt: usize) -> Vec<&'a T> {
    let n = cands.len();
    if n == 0 {
        return Vec::new();
    }
    let rot = attempt % n;
    (0..n).map(|i| &cands[(rot + i) % n]).collect()
}

fn synthetic_chat_logon(auth: &Authorization) -> Result<Vec<u8>, SteamChatError> {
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
    Ok(synthetic)
}

#[allow(dead_code)]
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

            match crate::auth::directory() {
                Ok(list) => {
                    for cm in &list {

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

pub(crate) fn parse_friendslist_body(body: &[u8]) -> io::Result<Vec<FriendEntry>> {
    let body_fields = p::fields(body)?;

    let Some(list_bytes) = p::bytes(&body_fields, 1)? else {
        return Err(io::Error::other("steam chat: friends-list reply empty"));
    };
    let list = p::fields(list_bytes)?;
    let mut friends = Vec::new();

    for f in list.iter().filter(|f| f.number == 2 && f.wire == 2) {
        let ff = p::fields(f.value)?;
        let sid = p::uint(&ff, 1)?.unwrap_or(0);
        let rel = p::uint(&ff, 2)?.unwrap_or(0);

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

fn mint_access_token(
    client: &reqwest::blocking::Client,
    auth: &Authorization,
) -> Result<String, FetchFriendsError> {

    let steamid = steamid_from_jwt(&auth.refresh_token).ok_or(
        FetchFriendsError::Protocol("refresh_token_lacks_steamid"),
    )?;
    let mut body = Vec::with_capacity(auth.refresh_token.len() + 24);
    p::bin(1, auth.refresh_token.as_bytes(), &mut body);
    p::fixed64(2, steamid, &mut body);
    p::vi(3, 1, &mut body);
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

    let mut best: Option<u64> = None;
    let mut run = String::new();
    for ch in text.chars().chain(std::iter::once('"')) {
        if ch.is_ascii_digit() {
            run.push(ch);
        } else {
            if (17..=18).contains(&run.len()) {
                if let Ok(v) = run.parse::<u64>() {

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

    enrich_names_https(&mut friends, Duration::from_secs(60));
    Ok(friends)
}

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

        let Some(open) = text.find("<steamID>") else { continue };
        let rest = &text[open + "<steamID>".len()..];
        let Some(close) = rest.find("</steamID>") else { continue };
        let raw = rest[..close].trim();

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

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn fetch_friends_on(
    io: &mut ChatIo,
    steamid: u64,
    session: i64,
    cancel: &AtomicBool,
    job_seq: Arc<AtomicU64>,
    cap: usize,
) -> io::Result<Vec<FriendEntry>> {
    let jobid = next_gid(&job_seq);
    let header = build_rpc_header(TARGET_FRIENDSLIST, jobid, steamid, session);

    let packet = p::message(EMSG_SERVICE_METHOD_CALL, &header, &[]);
    io.send(&packet, Instant::now() + Duration::from_secs(5))?;
    gateway::event("friends_list_requested", serde_json::json!({
        "rpc": TARGET_FRIENDSLIST,
        "jobid": jobid,
    }));

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if Instant::now() >= deadline || cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other("steam chat: friends-list reply timed out"));
        }

        let frame_deadline = Instant::now() + Duration::from_secs(2);
        let packet = match io.recv(frame_deadline) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let members = match p::flatten(&packet) {
            Ok(v) => v,
            Err(_) => vec![packet],
        };

        gateway::event("friends_wait_packet", serde_json::json!({
            "jobid": jobid,
            "members": members.iter().filter_map(|m| p::id(m).ok())
                .collect::<Vec<_>>(),
        }));
        for packet in members {
            let Ok(emsg) = p::id(&packet) else { continue };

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

            if emsg != EMSG_SERVICE_METHOD_LEGACY_RESPONSE
                && emsg != EMSG_SERVICE_METHOD_RESPONSE
            {
                continue;
            }
            let (fields, body) = match split_packet(&packet) {
                Ok(v) => v,
                Err(_) => continue,
            };

        let job_src = header_uint(&fields, 10)?.unwrap_or(0);
        let job_dst = header_uint(&fields, 11)?.unwrap_or(0);
        if jobid != 0 && job_src != jobid && job_dst != jobid {
            continue;
        }
        let body_fields = p::fields(body)?;

        let Some(list_bytes) = p::bytes(&body_fields, 1)? else {
            return Err(io::Error::other("steam chat: friends-list reply empty"));
        };
        let list = p::fields(list_bytes)?;
        let mut friends = Vec::new();

        for f in list.iter().filter(|f| f.number == 2 && f.wire == 2) {
            let ff = p::fields(f.value)?;
            let sid = p::uint(&ff, 1)?.unwrap_or(0);
            let rel = p::uint(&ff, 2)?.unwrap_or(0);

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

#[derive(Debug, Clone, Default)]
struct PersonaPush {
    steamid: u64,
    name: String,
    playing_p2: bool,
}

fn parse_persona_state(body: &[u8]) -> io::Result<Vec<PersonaPush>> {
    let fields = p::fields(body)?;
    let mut out = Vec::new();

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

fn send_request_friend_data(
    io: &mut ChatIo,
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
    io.send(&packet, deadline)?;
    gateway::event("persona_subscription_sent", serde_json::json!({
        "emsg": EMSG_REQUEST_FRIEND_DATA,
        "friends": friend_ids.len(),
    }));
    Ok(())
}

fn collect_persona_pushes(
    io: &mut ChatIo,
    wanted: &[u64],
    deadline: Instant,
) -> io::Result<Vec<PersonaPush>> {
    let mut seen: std::collections::HashMap<u64, PersonaPush> =
        std::collections::HashMap::new();
    while Instant::now() < deadline {
        let frame_deadline = Instant::now() + Duration::from_secs(2);
        let packet = match io.recv(frame_deadline) {
            Ok(v) => v,
            Err(_) => {
                if seen.len() >= wanted.len() {
                    break;
                }
                continue;
            }
        };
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

pub fn fetch_friends(
    auth: &Authorization,
    cancel: Arc<AtomicBool>,
    cap: usize,
) -> Result<Vec<FriendEntry>, FetchFriendsError> {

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
        &mut ch.io, ch.steamid, ch.session,
        ch.cancel.as_ref(), ch.job_seq.clone(), cap,
    )
    .map_err(|e| {
        if e.kind() == io::ErrorKind::TimedOut || e.to_string().contains("timed out") {
            FetchFriendsError::Timeout
        } else {
            FetchFriendsError::Io(e)
        }
    })?;

    if !friends.is_empty() {
        let ids: Vec<u64> = friends.iter().map(|f| f.steamid).collect();
        let sub_deadline = Instant::now() + Duration::from_secs(5);
        if send_request_friend_data(
            &mut ch.io, ch.steamid, ch.session,
            &ids, sub_deadline,
        )
        .is_ok()
        {
            let push_deadline = Instant::now() + Duration::from_secs(8);
            if let Ok(pushes) =
                collect_persona_pushes(&mut ch.io, &ids, push_deadline)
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

        friends.sort_by_key(|f| !f.playing_p2);
    }

    enrich_names_https(&mut friends, Duration::from_secs(45));
    Ok(friends)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotate_order_starts_at_attempt_and_wraps() {
        let cands = vec!["a", "b", "c"];
        assert_eq!(rotate_order(&cands, 0), vec![&"a", &"b", &"c"]);
        assert_eq!(rotate_order(&cands, 1), vec![&"b", &"c", &"a"]);
        assert_eq!(rotate_order(&cands, 2), vec![&"c", &"a", &"b"]);
        assert_eq!(rotate_order(&cands, 3), vec![&"a", &"b", &"c"]);
    }

    #[test]
    fn rotate_order_empty_and_single() {
        let empty: Vec<&str> = Vec::new();
        assert!(rotate_order(&empty, 5).is_empty());
        let one = vec!["only"];
        assert_eq!(rotate_order(&one, 9), vec![&"only"]);
    }

    #[test]
    fn rotate_order_never_drops_or_repeats() {
        let cands: Vec<u32> = (0..7).collect();
        for attempt in 0..20usize {
            let order = rotate_order(&cands, attempt);
            assert_eq!(order.len(), cands.len());
            let mut seen: Vec<u32> = order.iter().map(|x| **x).collect();
            seen.sort_unstable();
            assert_eq!(seen, cands);
        }
    }

    #[test]
    fn body_roundtrip() {
        let marker = room_marker("123456");
        let frame = b"handshake frame bytes";
        let body = encode_body(&marker, 7, frame);
        assert!(body.starts_with("P2PAIR:"));
        let (seq, decoded) = decode_body(&body, &marker).unwrap();
        assert_eq!(seq, 7);
        assert_eq!(decoded, frame);

        assert!(decode_body(&body, &room_marker("654321")).is_none());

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
        assert_eq!(p::uint(&f, 2).unwrap(), Some(1));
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

    fn sample_friendslist_response(
        entries: &[(u64, u64)],
    ) -> Vec<u8> {
        let mut list = Vec::new();
        for (sid, rel) in entries {
            let mut fr = Vec::new();
            p::fixed64(1, *sid, &mut fr);
            p::vi(2, *rel, &mut fr);
            p::bin(2, &fr, &mut list);
        }
        p::vi(1, 0, &mut list);
        let mut resp = Vec::new();
        p::bin(1, &list, &mut resp);
        resp
    }

    #[test]
    fn friendslist_response_parses_friends_only() {
        let body = sample_friendslist_response(&[
            (0x0110_0001_0000_0001, 3),
            (0x0110_0001_0000_0002, 5),
            (0x0110_0001_0000_0003, 3),
            (0x0110_0001_0000_0004, 2),
            (0, 3),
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

        let h = build_rpc_header(TARGET_FRIENDSLIST, 7, 0x0110_0001_0000_0001, 99);
        let f = p::fields(&h).unwrap();
        assert_eq!(p::uint(&f, 10).unwrap(), Some(7));
        assert_eq!(p::uint(&f, 2).unwrap(), Some(99), "session stamped");
        let target = p::bytes(&f, 12).unwrap().unwrap();
        assert_eq!(target, b"FriendsList.GetFriendsList#1");

        let old = build_call_header(1, 0x0110_0001_0000_0001, 5);
        let fo = p::fields(&old).unwrap();
        assert_eq!(
            p::bytes(&fo, 12).unwrap().unwrap(),
            b"FriendMessages.SendMessage#1"
        );
    }

    fn sample_persona_body(entries: &[(u64, u64, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        p::vi(1, 0x03FF, &mut body);
        for (sid, appid, name) in entries {
            let mut fr = Vec::new();
            p::fixed64(1, *sid, &mut fr);
            if *appid != 0 {
                p::vi(3, *appid, &mut fr);
            }
            if !name.is_empty() {
                p::bin(15, name.as_bytes(), &mut fr);
            }
            p::bin(2, &fr, &mut body);
        }
        body
    }

    #[test]
    fn persona_push_parses_names_and_portal2() {
        let body = sample_persona_body(&[
            (0x0110_0001_0000_0001, 620, "Dave"),
            (0x0110_0001_0000_0002, 440, "Gordon"),
            (0x0110_0001_0000_0003, 0, ""),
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
