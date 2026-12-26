use crate::{
    bad,
    channel::{self, Envelope},
    lobby_advertisement::AdvertisePlatform,
    lobby_diagnostics::{SearchDistance, SearchPlatform},
    protocol as p,
    steam_chat::FriendEntry,
    sync_core,
};
use crate::sync_core::{CloudSyncPolicy, HDR_STEAMID_FIELD};
use crate::sync_core::{tap_payload, tap_raw};
use crate::sync_engine::sync_helpers::to_hex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    io,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, OnceLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use std::sync::atomic::Ordering::Relaxed;
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub account_name: String,
    pub refresh_token: String,
    pub cm: SocketAddr,

    #[serde(default)]
    pub access_token: String,

    #[serde(default)]
    pub tunnel_key: Option<String>,
}
impl Drop for Authorization {
    fn drop(&mut self) {
        self.account_name.zeroize();
        self.refresh_token.zeroize();

        self.access_token.zeroize();

        self.tunnel_key.zeroize();
    }
}
impl Authorization {

    pub fn duplicate_hardened(&self) -> Authorization {
        let json = Zeroizing::new(
            serde_json::to_string(self).expect("Authorization serde round-trip"),
        );
        serde_json::from_str(&json).expect("Authorization serde round-trip")
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.account_name.is_empty()
            || self.account_name.len() > 128
            || self.refresh_token.len() < 32
            || self.refresh_token.len() > 8192
        {
            return Err(bad("authorization_shape"));
        }
        if self.cm.port() == 0
            || !self.cm.ip().is_ipv4()
            || self.cm.ip().is_loopback()
            || self.cm.ip().is_unspecified()
        {
            return Err(bad("cm_address"));
        }
        Ok(())
    }
}

pub fn event(name: &str, data: serde_json::Value) {
    eprintln!(
        "{}",
        json!({"unix_ms":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis(),"event":name,"data":data})
    );
}

pub fn pairing_event(name: &str, data: serde_json::Value) {
    eprintln!(
        "[pairing] {}",
        json!({"unix_ms":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis(),"event":name,"data":data})
    );
}

fn tap_hex_enabled() -> bool {
    !matches!(
        std::env::var("P2_TAP_HEX").as_deref(),
        Ok("off") | Ok("OFF") | Ok("Off")
    )
}

fn tap_uds_session(direction: &str, id: u32, message: &[u8]) {
    if !matches!(id, 7001 | 7002) {
        return;
    }
    let decoded = (|| -> io::Result<serde_json::Value> {
        let (_mid, _hdr, body) = p::proto(message)?;
        let f = p::fields(body)?;
        let mut v = serde_json::Map::new();
        if let Some(x) = p::uint(&f, 1)? {
            v.insert("steamid_remote".into(), json!(x));
        }
        if let Some(x) = p::uint(&f, 2)? {
            v.insert("appid".into(), json!(x));
        }
        if id == 7002 {
            for (number, name) in [
                (3, "session_length_sec"),
                (4, "session_error"),
                (5, "nattype"),
                (6, "bytes_recv"),
                (7, "bytes_sent"),
                (8, "bytes_sent_relay"),
                (9, "bytes_recv_relay"),
                (10, "time_to_connect_ms"),
            ] {
                if let Some(x) = p::uint(&f, number)? {
                    v.insert(name.into(), json!(x));
                }
            }
        }
        Ok(serde_json::Value::Object(v))
    })()
    .unwrap_or_else(|e| json!({"decode_error": e.to_string()}));
    event(
        "uds_p2p_session_tap",
        json!({
            "direction": direction,
            "emsg": id,
            "name": if id == 7001 { "ClientUDSP2PSessionStarted" } else { "ClientUDSP2PSessionEnded" },
            "bytes": message.len(),
            "decoded": decoded,
            "payload_hex": crate::stun::hex(&message),
        }),
    );
}

static CONSOLE_LOGON: OnceLock<Mutex<Option<zeroize::Zeroizing<Vec<u8>>>>> = OnceLock::new();

fn console_logon_cell() -> &'static Mutex<Option<zeroize::Zeroizing<Vec<u8>>>> {
    CONSOLE_LOGON.get_or_init(|| Mutex::new(None))
}

fn console_logon_cache_store(input: &[u8]) {

    let valid = p::proto(input)
        .ok()
        .and_then(|(_, _, b)| p::fields(b).ok())
        .map(|fields| {
            p::bytes(&fields, 90).is_ok_and(|v| v.is_some_and(|x| !x.is_empty()))
                && p::bytes(&fields, 91).is_ok_and(|v| v.is_some_and(|x| !x.is_empty()))
        })
        .unwrap_or(false);
    if !valid {

        event(
            "console_logon_capture_rejected",
            json!({"reason": "missing_psn_ticket_or_service"}),
        );
        return;
    }
    let mut slot = console_logon_cell().lock().unwrap();
    *slot = Some(zeroize::Zeroizing::new(input.to_vec()));
}

pub fn cached_console_logon() -> Option<zeroize::Zeroizing<Vec<u8>>> {
    console_logon_cell().lock().unwrap().clone()
}
pub fn translate_login(input: &[u8], account: &str, token: &str) -> io::Result<Vec<u8>> {
    let (id, h, b) = p::proto(input)?;
    if id != 5514 {
        return Err(bad("first_message_not_logon"));
    }

    console_logon_cache_store(input);
    let fields = p::fields(b)?;
    if p::bytes(&fields, 90)?.is_none_or(|v| v.is_empty())
        || p::bytes(&fields, 91)?.is_none_or(|v| v.is_empty())
    {
        return Err(bad("missing_psn_ticket_or_service"));
    }

    let mut body = p::without(
        b,
        &[1, 4, 7, 8, 21, 22, 41, 42, 43, 50, 51, 52, 60, 80, 81, 83, 84, 85, 86, 87, 90, 91, 92, 93, 94, 95, 101, 103, 105, 108],
    )?;
    p::vi(1, p::MODERN_PROTOCOL, &mut body);

    let os_type: i32 = std::env::var("P2M_LOGIN_OS_TYPE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    p::vi(7, os_type as i64 as u64, &mut body);
    p::vi(8, 1, &mut body);

    p::vi(21, 3, &mut body);
    p::bin(50, account.as_bytes(), &mut body);
    p::bin(108, token.as_bytes(), &mut body);

    let message = p::message(id, h, &body);
    p::identity(&message, 0x0110_0001_0000_0000, 0)
}

#[derive(Default)]
struct Session {
    identity: Option<(u64, u32)>,
    downstream_messages: u64,
    upstream_messages: u64,
    cloud: sync_core::CloudSyncState,

    steamid: u64,

    minted_session_token: Option<u64>,

    cloud_upload: Arc<Mutex<sync_core::UploadBrokerState>>,

    completed_uploads: Vec<sync_core::AdmittedUpload>,
}

static UFS_REGISTRY: OnceLock<Mutex<Option<(u64, Arc<Mutex<Session>>)>>> = OnceLock::new();

fn ufs_registry() -> &'static Mutex<Option<(u64, Arc<Mutex<Session>>)>> {
    UFS_REGISTRY.get_or_init(|| Mutex::new(None))
}

const FRIENDS_JOB_TAG: u64 = 0xF1E0_0000_0000_0000;

pub(crate) struct FriendsRequest {

    pub jobid: u64,

    pub cap: usize,

    pub reply: std::sync::mpsc::Sender<Result<Vec<FriendEntry>, String>>,
}

static FRIENDS_SLOT: OnceLock<Mutex<Option<FriendsRequest>>> = OnceLock::new();

fn friends_slot() -> &'static Mutex<Option<FriendsRequest>> {
    FRIENDS_SLOT.get_or_init(|| Mutex::new(None))
}

static FRIENDS_PENDING_JOBID: OnceLock<Mutex<Option<u64>>> = OnceLock::new();
static FRIENDS_REPLY_SINK:
    OnceLock<Mutex<Option<std::sync::mpsc::Sender<Result<Vec<FriendEntry>, String>>>>> =
    OnceLock::new();
static FRIENDS_CAP: OnceLock<Mutex<Option<usize>>> = OnceLock::new();

fn friends_pending_jobid() -> &'static Mutex<Option<u64>> {
    FRIENDS_PENDING_JOBID.get_or_init(|| Mutex::new(None))
}

fn friends_reply_sink()
-> &'static Mutex<Option<std::sync::mpsc::Sender<Result<Vec<FriendEntry>, String>>>> {
    FRIENDS_REPLY_SINK.get_or_init(|| Mutex::new(None))
}

fn friends_cap() -> &'static Mutex<Option<usize>> {
    FRIENDS_CAP.get_or_init(|| Mutex::new(None))
}

pub fn request_friends_via_bridge(cap: usize) -> Result<
    std::sync::mpsc::Receiver<Result<Vec<FriendEntry>, String>>,
    &'static str,
> {

    if ufs_active_session().is_none_or(|s| s.lock().unwrap().steamid == 0) {
        return Err("no live Steam bridge session");
    }
    let mut slot = friends_slot().lock().unwrap();
    if slot.is_some() {
        return Err("a friends-list fetch is already in progress");
    }
    static COUNTER: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(1);
    let jobid = FRIENDS_JOB_TAG | COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (tx, rx) = std::sync::mpsc::channel();
    *slot = Some(FriendsRequest {
        jobid,
        cap,
        reply: tx,
    });
    Ok(rx)
}

struct UfsRegistration {
    generation: u64,
}

impl Drop for UfsRegistration {
    fn drop(&mut self) {
        let mut reg = ufs_registry().lock().unwrap();
        if reg.as_ref().is_some_and(|(g, _)| *g == self.generation) {
            *reg = None;
        }
    }
}

fn ufs_register(shared: &Arc<Mutex<Session>>) -> UfsRegistration {
    let mut reg = ufs_registry().lock().unwrap();
    let generation = reg.as_ref().map_or(1, |(g, _)| g + 1);

    crate::sync_engine::sync_http_broker::set_http_broker_handle(
        published_broker_handle(),
    );
    *reg = Some((generation, shared.clone()));
    UfsRegistration { generation }
}

pub fn published_broker_handle() -> Arc<Mutex<sync_core::UploadBrokerState>> {
    static HANDLE: OnceLock<Arc<Mutex<sync_core::UploadBrokerState>>> = OnceLock::new();
    HANDLE
        .get_or_init(|| Arc::new(Mutex::new(sync_core::UploadBrokerState::default())))
        .clone()
}

fn ufs_active_session() -> Option<Arc<Mutex<Session>>> {
    ufs_registry().lock().unwrap().as_ref().map(|(_, s)| s.clone())
}

static HANDOFF_HOST: Mutex<Option<std::net::Ipv4Addr>> = Mutex::new(None);

pub fn record_ufs_handoff_host(peer: std::net::SocketAddr) {
    if let Ok(v4) = console_facing_ipv4(peer) {
        *HANDOFF_HOST.lock().unwrap() = Some(v4);
    }
}

pub fn record_ufs_handoff_host_cm_leg(ps3: &TcpStream) {
    if let Ok(peer) = ps3.peer_addr() {
        record_ufs_handoff_host(peer);
    }
}

pub fn ufs_handoff_host() -> Option<std::net::Ipv4Addr> {
    *HANDOFF_HOST.lock().unwrap()
}

#[derive(Clone, Debug, Default)]
pub struct LobbyPolicies {
    pub search_platform: SearchPlatform,
    pub search_distance: SearchDistance,
    pub advertise_platform: AdvertisePlatform,
    pub cloud: CloudSyncPolicy,

    pub gameserver_rewrite: Option<String>,

    #[cfg(target_os = "linux")]
    pub tunnel_net: Option<(std::net::Ipv4Addr, u16)>,
}

pub fn spawn_ufs_listener(port: u16, ttl: Duration) {

    if std::env::var("P2M_NO_UFS_ENDPOINT").ok().as_deref() == Some("1") {
        event(
            "cloud_sync_ufs_listener_suppressed",
            json!({"mode": "no_ufs_endpoint", "port": port}),
        );
        return;
    }
    thread::spawn(move || {
        let listener = match TcpListener::bind(("0.0.0.0", port)) {
            Ok(l) => l,
                  Err(e) => {
                      event(
                          "cloud_sync_ufs_listener_bind_failed",
                          json!({"error": e.to_string(), "port": port}),
                      );
                      return;
                  }
        };
        event("cloud_sync_ufs_listener_ready", json!({"port": port}));
        let deadline = Instant::now() + ttl;
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                  Err(_) => continue,
            };
            if Instant::now() >= deadline {
                break;
            }

            thread::spawn(move || {
                let opened_at = Instant::now();
                if let Err(e) = ufs_console_leg(stream, deadline, opened_at) {
                    event(
                        "cloud_sync_ufs_session_end",
                        json!({"kind": e.kind().to_string(), "reason": e.to_string(), "elapsed_ms": opened_at.elapsed().as_millis() as u64}),
                    );
                }
            });
        }
    });
}

fn ufs_console_leg(mut stream: TcpStream, deadline: Instant, opened_at: Instant) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let _ = opened_at;

    if let Ok(peer) = stream.peer_addr() {
        crate::gateway::record_ufs_handoff_host(peer);
    }

    let unsolicited = std::env::var("P2M_UFS_UNSOLICITED_1305")
        .map(|v| v != "0")
        .unwrap_or(true);
    if unsolicited {
        let accept = p::old_message(1305, &1u32.to_le_bytes());
        tap_raw("ufs_handshake_1305_tx_unsolicited", &accept);
        channel::send_frame(&mut stream, &accept, deadline)?;
        event("cloud_sync_ufs_session_open", json!({
            "handshake": "unsolicited_1305_ok_plaintext",
            "handshake_hex": to_hex(&accept),
        }));
    } else {
    let mut challenge = Vec::with_capacity(24);
    challenge.extend(1u32.to_le_bytes());
    challenge.extend(1u32.to_le_bytes());
    {
        use rand::{rngs::OsRng, RngCore};
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        challenge.extend(nonce);
    }
    let req = p::old_message(1303, &challenge);
    tap_raw("ufs_handshake_1303_tx", &req);
    channel::send_frame(&mut stream, &req, deadline)?;
    event("cloud_sync_ufs_handshake_1303_sent", json!({
        "protocol_version": 1,
        "universe": 1,
    }));

    let resp = channel::read_frame(&mut stream, deadline.min(Instant::now() + Duration::from_secs(5)))?;
    tap_raw("ufs_handshake_1304_rx", &resp);
    if p::id(&resp).ok() == Some(1304) {
        event("cloud_sync_ufs_handshake_1304_seen", json!({
            "bytes": resp.len(),
        }));
    } else {

        event("cloud_sync_ufs_handshake_unexpected", json!({
            "emsg": p::id(&resp).ok(),
            "bytes": resp.len(),
        }));
        return Err(bad("ufs_handshake_unexpected"));
    }

    let accept = p::old_message(1305, &1u32.to_le_bytes());
    tap_raw("ufs_handshake_1305_tx_ok", &accept);
    channel::send_frame(&mut stream, &accept, deadline)?;
    event("cloud_sync_ufs_session_open", json!({
        "handshake": "1303_1304_1305_ok_plaintext",
        "handshake_hex": to_hex(&accept),
    }));
    }

    let attach_deadline = Instant::now() + Duration::from_secs(15);
    let session = loop {
        match ufs_active_session() {
            Some(s) if s.lock().unwrap().steamid != 0 => break s,
            _ if Instant::now() >= attach_deadline => {
                event("cloud_sync_ufs_attach_timeout", json!({}));
                return Ok(());
            }
            _ => thread::sleep(Duration::from_millis(100)),
        }
    };
    event("cloud_sync_ufs_session_attached", json!({}));

    const UFS_HEARTBEAT_SECS: u64 = 5;
    let write_guard = std::sync::Arc::new(std::sync::Mutex::new(()));
    let hb_stream = stream.try_clone().map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("hb_clone: {e}"))
    })?;
    let hb_write_guard = write_guard.clone();
    let mut hb_stream = hb_stream;
    let hb_steamid = session.lock().unwrap().steamid;
    let hb_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hb_stop_writer = hb_stop.clone();

    let hb_session = session.clone();
    std::thread::spawn(move || {
        while !hb_stop_writer.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(UFS_HEARTBEAT_SECS));

            if !hb_session.lock().unwrap().cloud.policy_armed_cached() {
                continue;
            }

            let mut sid = Vec::new();
            p::fixed64(HDR_STEAMID_FIELD, hb_steamid, &mut sid);
            let frame = Envelope::legacy().encode(&Zeroizing::new(
                p::message(sync_core::EMSG_UFS_TRANSFER_HEARTBEAT, &sid, &[]),
            ));
            tap_payload("ufs_hb_tx", sync_core::EMSG_UFS_TRANSFER_HEARTBEAT, &p::message(sync_core::EMSG_UFS_TRANSFER_HEARTBEAT, &sid, &[]));
            {
                let _guard = hb_write_guard.lock().unwrap();
                if channel::send_frame(&mut hb_stream, &frame, Instant::now() + Duration::from_secs(2)).is_err() {
                    break;
                }
            }

            let (window_frames, finish_frames, mut admitted_uploads) = {
                let st = hb_session.lock().unwrap();
                let mut admitted_uploads = Vec::new();
                let window_frames =
                    sync_core::pump_upload_heartbeats(&mut st.cloud_upload.lock().unwrap());

                sync_core::http_intake_tick();

                let finish_frames = sync_core::try_finish_console_uploads(
                    &mut st.cloud_upload.lock().unwrap(),
                    &mut admitted_uploads,
                );
                (window_frames, finish_frames, admitted_uploads)
            };

            if !admitted_uploads.is_empty() {
                let mut st = hb_session.lock().unwrap();

                for entry in &admitted_uploads {
                    st.cloud.journal_spool_upload(entry);
                }
                st.cloud.pending_replay_jobs.append(&mut admitted_uploads);
            }
            for wf in window_frames {

                tap_payload("ufs_hb_tx", p::id(&wf).unwrap_or(0), &wf);
                let wf = Envelope::legacy().encode(&wf);
                let _guard = hb_write_guard.lock().unwrap();
                if channel::send_frame(&mut hb_stream, &wf, Instant::now() + Duration::from_secs(2)).is_err() {
                    break;
                }
            }

            for ff in finish_frames {

                tap_payload("ufs_hb_tx", p::id(&ff).unwrap_or(0), &ff);
                let ff = Envelope::legacy().encode(&Zeroizing::new(ff));
                let _guard = hb_write_guard.lock().unwrap();
                if channel::send_frame(&mut hb_stream, &ff, Instant::now() + Duration::from_secs(2)).is_err() {
                    break;
                }
            }
        }
    });

    let cloud_sync_armed = {
        let st = session.lock().unwrap();
        st.cloud.policy_armed_cached()
    };
    if !cloud_sync_armed {
        event(
            "cloud_sync_ufs_leg_disabled",
            json!({"note": "sync-engine off: UFS leg observes only; no replies, no state changes"}),
        );

        loop {
            let packet = channel::read_frame(&mut stream, deadline)?;
            let plain = Zeroizing::new(Envelope::legacy().decode(&packet)?);
            let reply = {
                let mut st = session.lock().unwrap();
                sync_core::disabled_busy_reply(&mut st.cloud, &plain)
            };
            if let Some(frame) = reply {
                let _guard = write_guard.lock().unwrap();
                if channel::send_frame(&mut stream, &Envelope::legacy().encode(&frame), deadline)
                    .is_err()
                {

                }
                continue;
            }
            let emsg = p::id(&plain).unwrap_or(0);
            if emsg != 0 {
                event(
                    "cloud_sync_ufs_frame_swallowed_disabled",
                    json!({"emsg": emsg, "note": "sync engine off; no Busy reply shape exists"}),
                );
            }

            if ufs_active_session().is_none_or(|s| !Arc::ptr_eq(&s, &session)) {
                event("cloud_sync_ufs_session_superseded", json!({}));
                return Ok(());
            }
        }
    }

    loop {
        let packet = channel::read_frame(&mut stream, deadline)?;
        let plain = Zeroizing::new(Envelope::legacy().decode(&packet)?);

        {
            let id = p::id(&plain).unwrap_or(0);
            tap_payload("ufs_console_rx", id, &plain);
            tap_raw("ufs_console_rx_envelope", &packet);
        }

        if ufs_active_session().is_none_or(|s| !Arc::ptr_eq(&s, &session)) {
            hb_stop.store(true, Relaxed);
            event("cloud_sync_ufs_session_superseded", json!({}));
            return Ok(());
        }

        let (broker_frames, consumed) = {
            let mut guard = session.lock().unwrap();
            let s = &mut *guard;
            let r = sync_core::ufs_relay_dispatch(
                &mut s.cloud_upload.lock().unwrap(),
                &plain,
                s.steamid,
                s.minted_session_token,
                &mut s.completed_uploads,
                &mut s.cloud,
            );

            for entry in &s.completed_uploads {
                s.cloud.journal_spool_upload(entry);
            }
            s.cloud
                .pending_replay_jobs
                .append(&mut s.completed_uploads);
            (r.console_frames, r.consumed)
        };
        if !consumed {

            event(
                "cloud_sync_ufs_frame_unhandled",
                json!({"emsg": p::id(&plain).unwrap_or(0)}),
            );
            continue;
        }
        for frame in broker_frames {
            let frame = Zeroizing::new(frame);

            tap_payload("ufs_console_tx", p::id(&frame).unwrap_or(0), &frame);
            let _g = write_guard.lock().unwrap();
            channel::send_frame(&mut stream, &Envelope::legacy().encode(&frame), deadline)?;
        }

        let admitted: Vec<sync_core::AdmittedUpload> = {
            let mut st = session.lock().unwrap();
            std::mem::take(&mut st.completed_uploads)
        };
        if !admitted.is_empty() {
            let mut st = session.lock().unwrap();
            st.cloud.pending_replay_jobs.extend(admitted);
        }
    }
}

pub fn console_facing_ipv4(peer: std::net::SocketAddr) -> io::Result<std::net::Ipv4Addr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0")?;
    s.connect(peer)?;
    match s.local_addr()?.ip() {
        std::net::IpAddr::V4(v4) => Ok(v4),
        _ => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no IPv4 route to console",
        )),
    }
}

pub fn relay(ps3: TcpStream, auth: &Authorization, deadline: Instant) -> io::Result<()> {
    relay_with_search_policy(ps3, auth, deadline, SearchPlatform::Preserve)
}
pub fn relay_with_search_policy(
    ps3: TcpStream,
    auth: &Authorization,
    deadline: Instant,
    search_platform: SearchPlatform,
) -> io::Result<()> {
    relay_with_search_policies(
        ps3,
        auth,
        deadline,
        search_platform,
        SearchDistance::Preserve,
    )
}
pub fn relay_with_search_policies(
    ps3: TcpStream,
    auth: &Authorization,
    deadline: Instant,
    search_platform: SearchPlatform,
    search_distance: SearchDistance,
) -> io::Result<()> {
    relay_with_lobby_policies(
        ps3,
        auth,
        deadline,
        LobbyPolicies {
            gameserver_rewrite: None,
            search_platform,
            search_distance,
            advertise_platform: AdvertisePlatform::Preserve,
            cloud: CloudSyncPolicy::default(),
            #[cfg(target_os = "linux")]
            tunnel_net: None,
        },
    )
}
pub fn relay_with_lobby_policies(
    ps3: TcpStream,
    auth: &Authorization,
    deadline: Instant,
    policies: LobbyPolicies,
) -> io::Result<()> {
    let connect = dial_cm(auth, deadline)?;
    event(
        "official_channel_ready",
        json!({
            "rsa_oaep_sha1": true,
            "hmac_verified_on_receive": true,
            "transport": connect.transport_name(),
        }),
    );
    relay_connected(ps3, connect, auth, deadline, policies)
}

fn dial_cm(auth: &Authorization, deadline: Instant) -> io::Result<channel::CmTransport> {
    const PER_ATTEMPT_SECS: u64 = 10;
    let ws_enabled = !matches!(
        std::env::var("P2M_CM_WS").as_deref(),
        Ok("0") | Ok("false")
    );
    let ws_hosts: usize = std::env::var("P2M_CM_WS_HOSTS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 32))
        .unwrap_or(4);
    let mut last_err: Option<String> = None;
    let mut note = |s: String| last_err = Some(s);
    if ws_enabled {
        match crate::auth::directory_ws_result() {
            Ok(hosts) => {
                for host in hosts.iter().take(ws_hosts) {
                    let d = deadline.min(Instant::now() + Duration::from_secs(PER_ATTEMPT_SECS));
                    match crate::steam_ws::WsChannel::connect(host, 443, d) {
                        Ok(ch) => {
                            event("official_relay_ws_connected", json!({ "host": host }));
                            return Ok(channel::CmTransport::ws(ch));
                        }
                        Err(err) => {
                            note(err.to_string());
                            event(
                                "official_relay_ws_attempt_failed",
                                json!({ "host": host, "error": err.to_string() }),
                            );
                        }
                    }
                }
            }
            Err(e) => {
                note(e.to_string());
                event(
                    "official_relay_ws_directory_failed",
                    json!({ "error": e.to_string() }),
                );
            }
        }
    }

    let attempt_tcp = |cm: SocketAddr| -> io::Result<channel::CmTransport> {
        let d = deadline.min(Instant::now() + Duration::from_secs(PER_ATTEMPT_SECS));
        channel::connect(cm, d).map(|(s, e)| channel::CmTransport::tcp(s, e))
    };
    match attempt_tcp(auth.cm) {
        Ok(t) => return Ok(t),
        Err(e) => {
            note(e.to_string());
            event(
                "official_relay_cm_fallback",
                json!({ "stored_cm": auth.cm.to_string(), "first_error": e.to_string() }),
            );
        }
    }
    if let Ok(candidates) = crate::auth::directory() {
        for cm in candidates.iter().take(6) {
            if *cm == auth.cm {
                continue;
            }
            match attempt_tcp(*cm) {
                Ok(t) => {
                    event("official_relay_cm_recovered", json!({ "cm": cm.to_string() }));
                    return Ok(t);
                }
                Err(err) => {
                    note(err.to_string());
                    event(
                        "official_relay_cm_attempt_failed",
                        json!({ "cm": cm.to_string(), "error": err.to_string() }),
                    );
                }
            }
        }
    }
    Err(io::Error::other(format!(
        "no CM transport answered (last error: {})",
        last_err.unwrap_or_default()
    )))
}

fn relay_connected(
    mut ps3: TcpStream,
    steam: channel::CmTransport,
    auth: &Authorization,
    deadline: Instant,
    policies: LobbyPolicies,
) -> io::Result<()> {
    let mut hello = Vec::new();
    p::vi(1, p::MODERN_PROTOCOL, &mut hello);
    steam.send_message(&p::message(9805, &[], &hello), deadline)?;
    ps3.set_nodelay(true)?;
    channel::send_frame(
        &mut ps3,
        &p::old_message(1305, &1u32.to_le_bytes()),
        deadline,
    )?;
    let first = channel::read_frame(
        &mut ps3,
        deadline.min(Instant::now() + Duration::from_secs(20)),
    )?;

    let first_emsg = p::id(&Envelope::legacy().decode(&first)?).unwrap_or(0);
    event(
        "login_phase_first_frame",
        json!({"emsg": first_emsg, "bytes": first.len()}),
    );
    if first_emsg != 5514 {
        event(
            "login_phase_first_frame_unexpected",
            json!({"emsg": first_emsg, "note": "expected 5514 ClientLogon; session may hang"}),
        );
    }
    let clear = Zeroizing::new(Envelope::legacy().decode(&first)?);
    let translated = Zeroizing::new(translate_login(
        &clear,
        &auth.account_name,
        &auth.refresh_token,
    )?);
    steam.send_message(&translated, deadline)?;
    event(
        "login_translated",
        json!({"emsg":5514,"psn_fields_forwarded":false,"steam_token_downstream":false,"login_os_masked":"windows11"}),
    );

    drop(clear);
    drop(translated);
    let shared = Arc::new(Mutex::new(Session {
        cloud: sync_core::CloudSyncState::new(policies.cloud),
                                     steamid: 0,
                                     minted_session_token: None,
                                     cloud_upload: published_broker_handle(),
                                     completed_uploads: Vec::new(),
                                     ..Session::default()
    }));

    let _ufs_registration = ufs_register(&shared);

    shared.lock().unwrap().cloud.set_credentials(&auth.refresh_token);
    let mut from_ps3 = ps3.try_clone()?;
    let closing_ps3 = ps3.try_clone()?;
    let steam = Arc::new(steam);
    let to_steam = steam.clone();
    let closing_steam = steam.clone();

    let ps3_writes = Arc::new(Mutex::new(ps3.try_clone()?));
    let sender_ps3_writes = ps3_writes.clone();
    let state = shared.clone();
    let shared_received = Arc::clone(&shared);
    let sender = thread::spawn(move || {
        let result = (|| -> io::Result<()> {
            loop {
                let packet = channel::read_frame(&mut from_ps3, deadline)?;
                let plain = Zeroizing::new(Envelope::legacy().decode(&packet)?);

                {
                    let id = p::id(&plain).unwrap_or(0);
                    if sync_core::is_ufs_family(id) {
                        tap_payload("cm_thread_rx", id, &plain);
                    }
                }

                let (broker_frames, consumed) = {

                    let mut guard = state.lock().unwrap();
                    let session = &mut *guard;
                    let result = sync_core::ufs_relay_dispatch(
                        &mut session.cloud_upload.lock().unwrap(),
                        &plain,
                        session.steamid,
                        session.minted_session_token,
                        &mut session.completed_uploads,
                        &mut session.cloud,
                    );

                    for entry in &session.completed_uploads {
                        session.cloud.journal_spool_upload(entry);
                    }
                    session
                        .cloud
                        .pending_replay_jobs
                        .append(&mut session.completed_uploads);
                    (result.console_frames, result.consumed)
                };
                if consumed {
                    for rf in broker_frames {

                        tap_payload("cm_thread_tx", p::id(&rf).unwrap_or(0), &rf);
                        let env = Envelope::legacy().encode(&rf);
                        channel::send_frame(&mut sender_ps3_writes.lock().unwrap(), &env, deadline)?;
                    }
                    continue;
                }

                {
                    let leftover: Vec<sync_core::AdmittedUpload> = {
                        let mut st = state.lock().unwrap();
                        std::mem::take(&mut st.completed_uploads)
                    };
                    if !leftover.is_empty() {
                        let mut st = state.lock().unwrap();
                        st.cloud.pending_replay_jobs.extend(leftover);
                    }
                }

                for mut message in p::flatten(&plain)? {
                    let id = p::id(&message)?;
                    if id == 5514 || (1303..=1305).contains(&id) {
                        return Err(bad("unexpected_reauthentication"));
                    }
                    let identity = state
                        .lock()
                        .unwrap()
                        .identity
                        .ok_or_else(|| bad("client_message_before_authenticated"))?;

                    let extras = {
                        let mut st = state.lock().unwrap();
                        sync_core::check_wake(&mut st.cloud);
                        sync_core::drain_pending_console_frames(&mut st.cloud)
                    };
                    for extra in extras {
                        let extra = Zeroizing::new(extra);
                        channel::send_frame(
                            &mut sender_ps3_writes.lock().unwrap(),
                                            &Envelope::legacy().encode(&extra),
                                            deadline,
                        )?;
                    }

                    let up_extras = {
                        let mut st = state.lock().unwrap();
                        sync_core::drain_pending_upstream_frames(&mut st.cloud)
                    };
                    for extra in up_extras {
                        let extra = Zeroizing::new(extra);
                        to_steam.send_message(&extra, deadline)?;
                    }

                    if let Some(req) = friends_slot().lock().unwrap().take() {
                        let identity = state.lock().unwrap().identity;
                        let Some((steamid, session)) = identity else {
                            let _ = req.reply.send(Err(
                                "The bridge session is not signed in yet.".into(),
                            ));
                            continue;
                        };
                        let header = crate::steam_chat::build_rpc_header(
                            crate::steam_chat::TARGET_FRIENDSLIST_RPC,
                            req.jobid,
                            steamid,
                            session as i64,
                        );

                        let packet = p::message(151, &header, &[]);
                        to_steam.send_message(&packet, deadline)?;

                        friends_pending_jobid()
                            .lock()
                            .unwrap()
                            .replace(req.jobid);
                        friends_reply_sink()
                            .lock()
                            .unwrap()
                            .replace(req.reply);
                        friends_cap().lock().unwrap().replace(req.cap);
                        event(
                            "friends_fetch_rpc_sent",
                            json!({"jobid": req.jobid, "via": "live_bridge_session"}),
                        );
                    }

                    let action = {
                        let mut session = state.lock().unwrap();
                        sync_core::observe_up(id, &message, &mut session.cloud)?
                    };
                    match action {
                        Some(sync_core::UpAction::Continue(v)) => message = v,
                        Some(sync_core::UpAction::Respond(frame)) => {

                            let frame = Zeroizing::new(frame);
                            channel::send_frame(
                                &mut sender_ps3_writes.lock().unwrap(),
                                &Envelope::legacy().encode(&frame),
                                deadline,
                            )?;
                        message.zeroize();
                        continue;
                        }
                        Some(sync_core::UpAction::Inject(frame)) => {
                            let frame = Zeroizing::new(frame);
                            to_steam.send_message(&frame, deadline)?;

                            message.zeroize();
                            continue;
                        }

                        None => {}
                    }
                    let (effective, audit) = crate::lobby_diagnostics::adapt_with_distance(
                        &message,
                        policies.search_platform,
                        policies.search_distance,
                    );
                    if let Some(audit) = audit {
                        event("lobby_search_policy", audit);
                    }
                    let (advertised, audit) =
                        crate::lobby_advertisement::adapt(&effective, policies.advertise_platform);
                    if let Some(audit) = audit {
                        event("lobby_advertisement_policy", audit);
                    }

                    let advertised = match &policies.gameserver_rewrite {
                        Some(endpoint) => {
                            let (out, audit) =
                                crate::lobby_gameserver::adapt(
                                    &advertised,
                                    crate::lobby_gameserver::GameserverPolicy::Rewrite,
                                    endpoint,
                                );
                            if let Some(audit) = &audit {
                                event("lobby_gameserver_policy", audit.clone());
                            }
                            out
                        }
                        None => advertised,
                    };
                    let translated =
                        Zeroizing::new(p::identity(&advertised, identity.0, identity.1)?);
                    drop(advertised);
                    drop(effective);
                    if let Some(summary) = crate::lobby_advertisement::summarize(&message) {
                        event(
                            "lobby_publication_diagnostic",
                            json!({"direction":"client","summary":summary}),
                        );
                    }
                    if let Some(summary) = crate::lobby_diagnostics::summarize(&message) {
                        event(
                            "lobby_search_diagnostic",
                            json!({"direction":"client","summary":summary}),
                        );
                    }

                    tap_uds_session("client", id, &message);

                    if id == 5434 {
                        event("5434_hex_rev", json!({
                            "direction": "client",
                            "emsg": id,
                            "bytes": message.len(),
                                                             "payload_hex": crate::stun::hex(&message),
                        }));

                        crate::candidate_filter::observe_own_offer(&message);
                    }

                    if id == 6613 {
                        crate::lobby_member_obs::observe_gameserver("client", &message);
                        crate::stats_guard::observe_map_edge(&message);
                        if tap_hex_enabled() && !crate::invite_tap::watched(id) {
                            event("lobby_member_data_hex", json!({
                                "direction": "client",
                                "emsg": id,
                                "bytes": message.len(),
                                                                 "payload_hex": crate::stun::hex(&message),
                            }));
                        }
                    }

                    let full_hex = std::env::var_os("P2_FULL_HEX").is_some();
                    if crate::invite_tap::watched(id) {
                        if let Some(v) = crate::invite_tap::summarize(id, &message) {

                            let head: String = crate::stun::hex(&message[..message.len().min(8)]);
                            let tail: String = message.len()
                                .checked_sub(8)
                                .map(|s| crate::stun::hex(&message[s..]))
                                .unwrap_or_default();
                            event("invite_tap", json!({
                                "direction": "client",
                                "decoded": v,
                                "payload_len": message.len(),
                                "payload_head8_hex": head,
                                "payload_tail8_hex": tail,

                                "payload_hex": if full_hex { crate::stun::hex(&message) } else { String::new() },
                            }));

                            let dir = "client".to_string();
                            let _ = crate::invite_pairing::observe(&v, &dir);
                        }
                    }

                    if id == 5466 {
                        crate::stats_guard::remember_store(&message);
                    }
                    message.zeroize();
                    to_steam.send_message(&translated, deadline)?;
                    let mut state = state.lock().unwrap();
                    state.downstream_messages += 1;
                    event(
                        "client_message",
                        json!({"emsg":id,"bytes":translated.len()}),
                    );
                    if id == 706 {
                        return Ok(());
                    }
                }
            }
        })();
        closing_steam.shutdown();
        let _ = closing_ps3.shutdown(Shutdown::Both);
        result
    });
    let received = (|| -> io::Result<()> {
        let mut login_deadline = deadline.min(Instant::now() + Duration::from_secs(30));
        loop {
            let plain = Zeroizing::new(steam.recv_message(login_deadline)?);
            for mut message in p::flatten(&plain)? {
                let id = p::id(&message)?;

                if id == 152 {
                    let pending = friends_pending_jobid()
                        .lock()
                        .unwrap()
                        .is_some();
                    if pending {
                        let (matched, body_take) = (|| -> io::Result<(bool, Option<Vec<u8>>)> {
                            let (_id, _h, b) = p::proto(&message)?;
                            let hf = p::fields(_h)?;
                            let job_src = p::uint(&hf, 10)?.unwrap_or(0);
                            let job_dst = p::uint(&hf, 11)?.unwrap_or(0);
                            let want = friends_pending_jobid()
                                .lock()
                                .unwrap()
                                .unwrap_or(0);
                            if job_src == want || job_dst == want {
                                Ok((true, Some(b.to_vec())))
                            } else {
                                Ok((false, None))
                            }
                        })()
                        .unwrap_or((false, None));
                        if matched {

                            let sink = friends_reply_sink()
                                .lock()
                                .unwrap()
                                .take();
                            let cap = friends_cap()
                                .lock()
                                .unwrap()
                                .take()
                                .unwrap_or(500);
                            friends_pending_jobid().lock().unwrap().take();
                            let _ = (|| {
                                let Some(sink) = sink else { return };
                                let Some(body) = body_take else {
                                    let _ = sink.send(Err(
                                        "friends-list reply was malformed".into(),
                                    ));
                                    return;
                                };
                                match crate::steam_chat::parse_friendslist_body(&body) {
                                    Ok(mut list) => {
                                        list.truncate(cap);
                                        event(
                                            "friends_fetch_reply",
                                            json!({"count": list.len()}),
                                        );
                                        let _ = sink.send(Ok(list));
                                    }
                                    Err(e) => {
                                        let _ = sink.send(Err(format!(
                                            "friends-list reply parse failed: {e}"
                                        )));
                                    }
                                }
                            })();

                            message.zeroize();
                            continue;
                        }
                    }
                }

                {
                    let mut st = shared_received.lock().unwrap();
                    sync_core::check_wake(&mut st.cloud);
                }
                let action = {
                    let mut session = shared_received.lock().unwrap();
                    sync_core::observe_down(id, &message, &mut session.cloud)?
                };
                match action {
                    sync_core::DownAction::Deliver(v) => message = v,
                    sync_core::DownAction::Withhold => {
                        message.zeroize();
                        continue;
                    }
                    sync_core::DownAction::Respond(frame) => {
                        let frame = Zeroizing::new(frame);
                        channel::send_frame(&mut ps3_writes.lock().unwrap(), &Envelope::legacy().encode(&frame), deadline)?;
                        let extras = {
                            let mut st = shared_received.lock().unwrap();
                            sync_core::drain_pending_console_frames(&mut st.cloud)
                        };
                        for extra in extras {
                            channel::send_frame(&mut ps3_writes.lock().unwrap(), &Envelope::legacy().encode(&extra), deadline)?;
                        }
                        message.zeroize();
                        continue;
                    }
                    sync_core::DownAction::Abort(reason) => {
                        event("cloud_sync_session_aborted", json!({ "reason": reason }));
                        return Err(bad(reason));
                    }
                }

                if id == 821 {
                    if let Some(rewritten) = crate::stats_guard::inspect(&message) {
                        message.zeroize();
                        message = rewritten;
                    }
                }
                if let Some(summary) = crate::lobby_diagnostics::summarize(&message) {
                    event(
                        "lobby_search_diagnostic",
                        json!({"direction":"server","summary":summary}),
                    );
                }
                if let Some(summary) = crate::lobby_advertisement::summarize(&message) {
                    event(
                        "lobby_publication_diagnostic",
                        json!({"direction":"server","summary":summary}),
                    );
                }

                tap_uds_session("server", id, &message);

                if id == 5434 {
                    event("5434_hex_rev", json!({
                        "direction": "server",
                        "emsg": id,
                        "bytes": message.len(),
                                                "payload_hex": crate::stun::hex(&message),
                    }));

                    crate::candidate_filter::observe_peer_offer(&message);

                    let steer =
                        crate::candidate_filter::steer_peer_candidates(&message);
                    if let Some(audit) = &steer.1 {
                        event("candidate_steering_policy", audit.clone());
                    }
                    match steer.0 {
                        std::borrow::Cow::Owned(v) => {
                            message = v;
                        }
                        std::borrow::Cow::Borrowed(_) => {}
                    }

                    #[cfg(target_os = "linux")]
                    if let Some((alias, catch_all)) = policies.tunnel_net {
                        if !crate::ps3_tunnel::await_divert(alias, catch_all, 3) {
                            event("offer_release_blocked", json!({
                                "alias": alias.to_string(),
                                                                 "catch_all_port": catch_all,
                                                                 "action": "relay_abort",
                            }));
                            return Err(bad("divert_not_ready_at_offer"));
                        }
                    }
                }

                if id == 6612 || id == 6613 || id == 6614 {
                    if id == 6613 {
                        crate::lobby_member_obs::observe_gameserver("server", &message);
                    }

                    if id == 6614 {
                        crate::lobby_member_obs::observe_host_advertisement(&message);
                    }
                    if id == 6613 || id == 6614 {
                        crate::stats_guard::observe_map_edge(&message);
                    }
                    if tap_hex_enabled() && !crate::invite_tap::watched(id) {
                        event("lobby_member_data_hex", json!({
                            "direction": "server",
                            "emsg": id,
                            "bytes": message.len(),
                                                         "payload_hex": crate::stun::hex(&message),
                        }));
                    }
                }

                if crate::invite_tap::watched(id) {
                    if let Some(v) = crate::invite_tap::summarize(id, &message) {

                        let full_hex = std::env::var_os("P2_FULL_HEX").is_some();
                        let head: String = crate::stun::hex(&message[..message.len().min(8)]);
                        let tail: String = message.len()
                            .checked_sub(8)
                            .map(|s| crate::stun::hex(&message[s..]))
                            .unwrap_or_default();
                        event("invite_tap", json!({
                            "direction": "server",
                            "decoded": v,
                            "payload_len": message.len(),
                            "payload_head8_hex": head,
                            "payload_tail8_hex": tail,

                            "payload_hex": if full_hex { crate::stun::hex(&message) } else { String::new() },
                        }));

                        let dir = "server".to_string();
                        let _ = crate::invite_pairing::observe(&v, &dir);
                    }
                }
                if id == 751 {
                    let (_, header, body) = p::proto(&message)?;
                    let hf = p::fields(header)?;
                    let bf = p::fields(body)?;
                    let result = p::uint(&bf, 1)?.unwrap_or(2);
                    event("official_login_result", json!({"eresult":result, "751_fields_extra": [21, 22, 23]}));
                    if result == 1 {
                        let steamid =
                            p::uint(&hf, 1)?.ok_or_else(|| bad("login_missing_steamid"))?;
                        let session =
                            p::uint(&hf, 2)?.ok_or_else(|| bad("login_missing_session"))? as u32;
                        if steamid & 0xffff_ffff == 0
                            || steamid >> 56 != 1
                            || (steamid >> 52) & 15 != 1
                        {
                            return Err(bad("login_invalid_identity"));
                        }
                        let mut state = shared_received.lock().unwrap();
                        if state.identity.is_some() {
                            return Err(bad("duplicate_login_response"));
                        }
                        state.identity = Some((steamid, session));
                        login_deadline = deadline;
                    }

                    let mut legacy = Vec::new();
                    for f in bf {
                        if [1, 2, 3, 4, 5, 6, 7, 10, 12, 20, 21, 22, 23].contains(&f.number) {
                            legacy.extend(f.raw);
                        }
                    }

                    let lf = p::fields(&legacy)?;
                    if p::uint(&lf, 2)?.unwrap_or(0) == 0 {
                        if let Some(seconds) = p::uint(&lf, 3)? {
                            p::vi(2, seconds, &mut legacy);
                        }
                    }
                    let lf = p::fields(&legacy)?;
                    if p::uint(&lf, 4)?.unwrap_or(0) == 0 {
                        if let Some(ip) = p::bytes(&p::fields(body)?, 15)? {
                            if let Some(ipv4) = p::uint(&p::fields(ip)?, 1)? {
                                p::vi(4, ipv4, &mut legacy);
                            }
                        }
                    }
                    message = p::message(751, header, &legacy);
                }

                if id == 783
                    || ([5463].contains(&id) && !shared_received.lock().unwrap().cloud.suppression_override(id))
                    {
                    event("server_message_suppressed", json!({"emsg":id}));
                    message.zeroize();
                    continue;
                }
                if message.len() >= 8 && message[3] & 128 != 0 {
                    let (id, h, b) = p::proto(&message)?;
                    let mut legacy_header = Vec::new();
                    for f in p::fields(h)? {
                        if [1, 2, 3, 10, 11].contains(&f.number) {
                            legacy_header.extend(f.raw);
                        }
                    }
                    let cleaned = p::message(id, &legacy_header, b);
                    message.zeroize();
                    message = cleaned;
                }
                channel::send_frame(
                    &mut ps3_writes.lock().unwrap(),
                    &Envelope::legacy().encode(&message),
                    deadline,
                )?;
                shared_received.lock().unwrap().upstream_messages += 1;
                event("server_message", json!({"emsg":id,"bytes":message.len()}));
                message.zeroize();

                if id == 751 {
                    let (steamid, session) = match shared_received.lock().unwrap().identity {
                        Some(v) => v,
                    None => continue,
                    };

                    shared_received.lock().unwrap().steamid = steamid;

                    shared_received.lock().unwrap().cloud.journal_replay_on_attach();

                    sync_core::bump_replay_session_generation();

                    let (frame, minted_token) = {
                        let mut st = shared_received.lock().unwrap();
                        let frame = sync_core::session_token_frame(&mut st.cloud, steamid, session);
                        (frame, sync_core::minted_am_session_token(&st.cloud))
                    };
                    if let Some(token_value) = minted_token {

                        {
                            let mut sess = shared_received.lock().unwrap();
                            sess.minted_session_token = Some(token_value);
                        }
                    }
                    if let Some(frame) = frame {
                        sync_core::cs_event_pub(
                            "cloud_sync_session_token_pushed",
                            json!({"bytes": frame.len()}),
                        );
                        channel::send_frame(
                            &mut ps3_writes.lock().unwrap(),
                                            &Envelope::legacy().encode(&frame),
                                            deadline,
                        )?;
                    }

                    let endpoint_chosen = (|| -> Option<u32> {
                        let peer = ps3.peer_addr().ok()?;

                        match console_facing_ipv4(peer) {
                            Ok(v4) => {
                                let addr = std::net::SocketAddr::from((v4, crate::sync_engine::sync_wire::ufs_relay_port()));
                                let servable = std::net::TcpStream::connect_timeout(
                                    &addr,
                                    Duration::from_secs(5),
                                )
                                .is_ok();
                                event(
                                    "cloud_sync_ufs_endpoint_resolved",
                                    json!({
                                        "console_peer": peer.to_string(),
                                          "route_local_ip": v4.to_string(),
                                          "advertised": "bridge_own_ip",
                                          "servable_self_check": servable,
                                          "port": crate::sync_engine::sync_wire::ufs_relay_port(),
                                    }),
                                );
                                if servable {

                                    event(
                                        "cloud_sync_ufs_intercept_note",
                                        json!({
                                            "intercept": crate::sync_engine::sync_tap::ufs_redirect_status(),
                                            "primary": "advertise_bridge_own_ip",
                                        }),
                                    );
                                    return Some(u32::from_be_bytes(v4.octets()));
                                }
                                event(
                                    "cloud_sync_ufs_endpoint_unservable",
                                    json!({
                                        "candidate": addr.to_string(),
                                          "action": "trying_cm_conn_local_next",
                                    }),
                                );
                            }
                            Err(e) => {
                                event(
                                    "cloud_sync_ufs_endpoint_failed",
                                    json!({"console_peer": peer.to_string(), "error": e.to_string()}),
                                );
                            }
                        }

                        if let Some(local) = ps3.local_addr().ok() {
                            if let std::net::IpAddr::V4(v4) = local.ip() {
                                let addr =
                                std::net::SocketAddr::from((v4, crate::sync_engine::sync_wire::ufs_relay_port()));
                                let servable = std::net::TcpStream::connect_timeout(
                                    &addr,
                                    Duration::from_secs(1),
                                )
                                .is_ok();
                                event(
                                    "cloud_sync_ufs_endpoint_resolved",
                                    json!({
                                        "console_peer": peer.to_string(),
                                          "tcp_local_addr": local.to_string(),
                                          "advertised": "tcp_local_alias",
                                          "servable_self_check": servable,
                                          "port": crate::sync_engine::sync_wire::ufs_relay_port(),
                                    }),
                                );
                                if servable {
                                    event(
                                        "cloud_sync_ufs_intercept_note",
                                        json!({
                                            "intercept": crate::sync_engine::sync_tap::ufs_redirect_status(),
                                            "primary": "advertise_bridge_own_ip_unavailable_alias_fallback",
                                        }),
                                    );
                                    return Some(u32::from_be_bytes(v4.octets()));
                                }
                                event(
                                    "cloud_sync_ufs_endpoint_unservable",
                                    json!({
                                        "candidate": addr.to_string(),
                                          "action": "falling_back_to_route_address",
                                    }),
                                );
                            }
                        }

                        None
                    })();
                    if let Some(ip_be) = endpoint_chosen {
                        {
                            let mut sr = shared_received.lock().unwrap();
                            sr.cloud.set_ufs_endpoint(ip_be, crate::sync_engine::sync_wire::ufs_relay_port());
                        }

                        let frame = {
                            let mut st = shared_received.lock().unwrap();
                            sync_core::server_list_frame(
                                &mut st.cloud,
                                steamid,
                                session,
                                ip_be,
                                crate::sync_engine::sync_wire::ufs_relay_port(),
                            )
                        };
                        if let Some(frame) = frame {
                            sync_core::cs_event_pub(
                                "cloud_sync_ufs_server_list_pushed",
                                json!({"bytes": frame.len(), "port": crate::sync_engine::sync_wire::ufs_relay_port()}),
                            );
                            channel::send_frame(
                                &mut ps3_writes.lock().unwrap(),
                                                &Envelope::legacy().encode(&frame),
                                                deadline,
                            )?;
                        }

                        let avail = {
                            let mut st = shared_received.lock().unwrap();
                            sync_core::ufs_availability_push_frame(
                                &mut st.cloud,
                                steamid,
                                session,
                            )
                        };
                        if let Some(frame) = avail {
                            channel::send_frame(
                                &mut ps3_writes.lock().unwrap(),
                                                &Envelope::legacy().encode(&frame),
                                                deadline,
                            )?;
                        }

                        if let std::net::IpAddr::V4(v4) =
                            ps3.local_addr().map(|a| a.ip()).unwrap_or(
                                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
                            {
                                let ip_be = u32::from_be_bytes(v4.octets());
                                let frame = {
                                    let mut st = shared_received.lock().unwrap();
                                    sync_core::cm_list_frame(
                                        &mut st.cloud, steamid, session, &[(ip_be, 27017)],
                                    )
                                };
                                if let Some(frame) = frame {
                                    sync_core::cs_event_pub(
                                        "cloud_sync_cm_list_delivered",
                                        json!({"bytes": frame.len()}),
                                    );
                                    channel::send_frame(
                                        &mut ps3_writes.lock().unwrap(),
                                                        &Envelope::legacy().encode(&frame),
                                                        deadline,
                                    )?;
                                }
                            }
                    }

                    for emsg in [
                        sync_core::EMSG_CLIENT_APP_INFO_REQUEST,
                        sync_core::EMSG_CLIENT_APP_INFO_RESPONSE,
                        sync_core::EMSG_CLIENT_APP_INFO_UPDATE,
                        sync_core::EMSG_CLIENT_APP_INFO_CHANGES,
                    ] {
                        sync_core::cs_event_pub(
                            "cloud_sync_appinfo_watch_armed",
                            json!({"emsg": emsg}),
                        );
                    }
                }
            }
        }
    })();
    let _ = steam.shutdown();
    let _ = ps3.shutdown(Shutdown::Both);
    let sent = sender.join().map_err(|_| bad("relay_thread"))?;
    let state = shared_received.lock().unwrap();
    event(
        "relay_summary",
        json!({"authenticated":state.identity.is_some(),"client_messages":state.downstream_messages,"server_messages":state.upstream_messages,"cloud": crate::sync_core::summary(&state.cloud)}),
    );
    received.and(sent)
}
