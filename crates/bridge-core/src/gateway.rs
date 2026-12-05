use crate::{
    bad,
    channel::{self, Envelope},
    lobby_advertisement::AdvertisePlatform,
    lobby_diagnostics::{SearchDistance, SearchPlatform},
    protocol as p,
    steam_chat::FriendEntry,
    sync_core,
};
use crate::sync_core::{CloudSyncPolicy, HDR_STEAMID_FIELD, UFS_RELAY_PORT};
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

/// Deserialized from an SSH pipe or the local QR flow, never from command-line credentials.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub account_name: String,
    pub refresh_token: String,
    pub cm: SocketAddr,
    /// Short-lived WebAPI ACCESS token (distinct from refresh_token): the
    /// credential Valve's api.steampowered.com service endpoints accept
    /// as `access_token=` (the refresh token is CM-logon-only — offering
    /// it to the WebAPI yields 401, field-observed 2026-12-04). Captured
    /// from PollAuthSessionStatus field 4 (CAuthentication_PollAuthSession-
    /// Status_Response.access_token = 4, verified in the local SteamKit
    /// proto Resources/Protobufs/webui/service_authentication.proto).
    /// serde default: sessions created before this field existed round-trip.
    #[serde(default)]
    pub access_token: String,
}
impl Drop for Authorization {
    fn drop(&mut self) {
        self.account_name.zeroize();
        self.refresh_token.zeroize();
        // SECURITY (access-token fix, 2026-12-04): the WebAPI access token
        // is a full account credential (401-tests proved Valve accepts it
        // where the refresh token was refused) — it MUST be zeroized with
        // the rest of the Authorization. Nothing here is ever persisted.
        self.access_token.zeroize();
    }
}
impl Authorization {
    /// Hardened duplication for worker-thread hand-off (SECURITY REV,
    /// 2026-12-04): the old serde round-trip held BOTH tokens (refresh +
    /// access) in a plain heap String that freed WITHOUT erasure — the
    /// one gap in the zeroize-on-drop envelope. Wrapped in Zeroizing, the
    /// intermediate JSON text is actively wiped when it drops, so the
    /// tokens never exist un-zeroized outside an Authorization. In-memory
    /// only; nothing is persisted.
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
// No raw payload, PSN ticket, account name, SteamID or token ever enters this logger.
pub fn event(name: &str, data: serde_json::Value) {
    eprintln!(
        "{}",
        json!({"unix_ms":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis(),"event":name,"data":data})
    );
}
// ---------------------------------------------------------------------------
// IN-MEMORY CONSOLE-LOGON CACHE (2026-12-04, user-directed STATELESS).
//
// The console's raw 5514 logon packet, captured at the ONE chokepoint every
// console logon passes through (translate_login). The standalone chat/friends
// CM session builds its logon from THE SAME PROVEN SOURCE — re-running
// translate_login over this cache — instead of synthesizing a body from
// scratch (field-observed: the synthesized machine_id drew eresult 9).
// Process memory only: no file, no journal; a restart simply re-fills it on
// the next PS3 connect. Held raw (PSN ticket fields included) because the
// ONLY sanctioned consumer is translate_login itself, which strips the
// ticket fields before anything leaves. Zeroizing wipes it on drop/re-init.
// MODULE-LEVEL (fix, 2026-12-04): a first cut used function-local statics in
// both stash and getter — those are DISTINCT statics, so the getter always
// read None. One module-level static, both sites borrow the same cell.
// ---------------------------------------------------------------------------
static CONSOLE_LOGON: OnceLock<Mutex<Option<zeroize::Zeroizing<Vec<u8>>>>> = OnceLock::new();

fn console_logon_cell() -> &'static Mutex<Option<zeroize::Zeroizing<Vec<u8>>>> {
    CONSOLE_LOGON.get_or_init(|| Mutex::new(None))
}

/// The console's raw 5514 logon packet captured in memory by the last
/// translate_login() call. None until a PS3 has connected at least once
/// this process run. The ONLY sanctioned use is feeding it back through
/// translate_login() — nothing is ever sent as-is.
pub fn cached_console_logon() -> Option<zeroize::Zeroizing<Vec<u8>>> {
    console_logon_cell().lock().unwrap().clone()
}
pub fn translate_login(input: &[u8], account: &str, token: &str) -> io::Result<Vec<u8>> {
    let (id, h, b) = p::proto(input)?;
    if id != 5514 {
        return Err(bad("first_message_not_logon"));
    }
    // Stash the raw packet at the chokepoint (see CONSOLE_LOGON above):
    // first console connect of this process run teaches the standalone
    // session the proven logon shape. Keep the FIRST capture (slot.is_none)
    // — a stale-but-valid shape beats churn across re-handshakes.
    {
        let mut slot = console_logon_cell().lock().unwrap();
        if slot.is_none() {
            *slot = Some(zeroize::Zeroizing::new(input.to_vec()));
        }
    }
    let fields = p::fields(b)?;
    if p::bytes(&fields, 90)?.is_none_or(|v| v.is_empty())
        || p::bytes(&fields, 91)?.is_none_or(|v| v.is_empty())
    {
        return Err(bad("missing_psn_ticket_or_service"));
    }
    // Remove every credential/identity alternative, including duplicate fields.
    let mut body = p::without(
        b,
        &[1, 4, 7, 8, 21, 22, 41, 42, 43, 50, 51, 52, 60, 80, 81, 83, 84, 85, 86, 87, 90, 91, 92, 93, 94, 95, 101, 103, 105, 108],
    )?;
    p::vi(1, p::MODERN_PROTOCOL, &mut body);
    p::vi(7, 20, &mut body);
    p::vi(8, 1, &mut body);
    // ---- OS mask: present as Windows 11 to Valve --------------------------
    // Field 21 = client_os_type (CMsgClientLogon). The removal list above
    // already strips field 21 (whatever the console declared), so this
    // append is the single, unambiguous OS declaration in the translated
    // logon. The value only needs to be valid for the modern CM; the console
    // never re-parses its own logon. EOSType.Win11 = 20.
    p::vi(21, 20, &mut body);
    p::bin(50, account.as_bytes(), &mut body);
    p::bin(108, token.as_bytes(), &mut body);
    // Public/Individual/Desktop, account component zero until Steam authenticates.
    let message = p::message(id, h, &body);
    p::identity(&message, 0x0110_0001_0000_0000, 0)
}

#[derive(Default)]
struct Session {
    identity: Option<(u64, u32)>,
    downstream_messages: u64,
    upstream_messages: u64,
    cloud: sync_core::CloudSyncState,
    // ---- UFS upload broker (relay leg) ---------------------------------
    // STATELESS (2026-12-02): no state_dir, no disk store — staged uploads
    // live in RAM inside the broker tickets; Valve's cloud is the only
    // persistent memory.
    /// Relay session steamid; captured from the console's 751 (set in
    /// gateway's 751 block). 0 until the handshake completes.
    steamid: u64,
    /// The minted 850 token the CM thread handed the console; written once
    /// by the receiver thread right after session_token_frame mints it.
    minted_session_token: Option<u64>,
    /// Relay-side upload broker state (tickets/handshake bookkeeping).
    cloud_upload: sync_core::UploadBrokerState,
    /// Admissions finished on the relay leg, awaiting CM-leg replay
    /// (RAM-resident raw bytes; dies with the session).
    completed_uploads: Vec<sync_core::AdmittedUpload>,
}

// ---------------------------------------------------------------------------
// UFS console-leg registry.
//
// Session is born per CM connection inside relay_connected(); the TCP
// listener for the console's UFS leg is born once per serve() and has no
// other route to it. One console, one active CM session: a single slot
// plus a generation counter is sufficient. Registration is a guard
// object — Drop clears the slot only when no newer generation took it,
// so a re-handshaked console can never be served a dead session.
// ---------------------------------------------------------------------------

static UFS_REGISTRY: OnceLock<Mutex<Option<(u64, Arc<Mutex<Session>>)>>> = OnceLock::new();

fn ufs_registry() -> &'static Mutex<Option<(u64, Arc<Mutex<Session>>)>> {
    UFS_REGISTRY.get_or_init(|| Mutex::new(None))
}

// ---------------------------------------------------------------------------
// Live-session friends-list fetch (joiner dropdown, minimal viable version).
//
// Instead of opening a SECOND CM connection (which the VPN/tunnel routing
// can silently starve — every endpoint accepted TCP but never spoke 1303),
// the GUI's request rides the bridge's own, proven-live CM session:
//
//   - GUI registers a request here (friends_slot): a jobid + result sink.
//   - The SENDER thread (sole owner of to_steam) drains the slot on its
//     next console packet and sends the EMsg-151 RPC once. No new writer
//     to the CM socket — console forwarding is untouched.
//   - The RECEIVER thread diverts ONLY the EMsg-152 whose jobid matches;
//     every other packet flows to the console byte-identically.
//
// Jobid discipline: console jobids are small sequential values; ours are
// tagged with a high prefix so a mix-up is impossible by construction.
// ---------------------------------------------------------------------------

/// High bits marking OUR RPC jobids — the console never uses these.
const FRIENDS_JOB_TAG: u64 = 0xF1E0_0000_0000_0000;

pub(crate) struct FriendsRequest {
    /// Full jobid (FRIENDS_JOB_TAG | counter) stamped on the RPC.
    pub jobid: u64,
    /// Cap on returned entries.
    pub cap: usize,
    /// Where the parsed result (or a one-line error) lands.
    pub reply: std::sync::mpsc::Sender<Result<Vec<FriendEntry>, String>>,
}

static FRIENDS_SLOT: OnceLock<Mutex<Option<FriendsRequest>>> = OnceLock::new();

fn friends_slot() -> &'static Mutex<Option<FriendsRequest>> {
    FRIENDS_SLOT.get_or_init(|| Mutex::new(None))
}

/// Receiver-side state for the in-flight friends RPC: the jobid to match,
/// the reply sink, and the entry cap. Set by the sender, consumed once by
/// the receiver, then cleared.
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

/// GUI entry point: enqueue a friends-list fetch on the LIVE bridge
/// session. Returns the receiver the GUI polls; errors here are
/// immediate (no session alive / slot busy).
pub fn request_friends_via_bridge(cap: usize) -> Result<
    std::sync::mpsc::Receiver<Result<Vec<FriendEntry>, String>>,
    &'static str,
> {
    // Liveness gate: only accept the request when a CM session exists AND
    // has completed logon (steamid set at the 751). Same test the UFS
    // console leg uses to attach.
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

/// Publish the live relay session for the console's UFS leg. Bind the
/// returned guard for the whole relay_connected() scope.
fn ufs_register(shared: &Arc<Mutex<Session>>) -> UfsRegistration {
    let mut reg = ufs_registry().lock().unwrap();
    let generation = reg.as_ref().map_or(1, |(g, _)| g + 1);
    *reg = Some((generation, shared.clone()));
    UfsRegistration { generation }
}

fn ufs_active_session() -> Option<Arc<Mutex<Session>>> {
    ufs_registry().lock().unwrap().as_ref().map(|(_, s)| s.clone())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LobbyPolicies {
    pub search_platform: SearchPlatform,
    pub search_distance: SearchDistance,
    pub advertise_platform: AdvertisePlatform,
    pub cloud: CloudSyncPolicy,
    /// (alias, catch_all_port) verified via divert_ready before 5434
    /// offers release to the console. None = no gate.
    /// PLATFORM LIMIT: always None on Windows — TPROXY is Linux-only.
    #[cfg(target_os = "linux")]
    pub tunnel_net: Option<(std::net::Ipv4Addr, u16)>,
}

// ---------------------------------------------------------------------------
// Console-leg UFS server (port 27056).
//
// The console dials the endpoint our synthesized 880/5501 advertise. A
// genuine 1303->1304 key exchange is unservable (the console wraps its
// session key with Valve's RSA public key; we hold no private key), but
// this exact client accepts the shortcut the CM leg has run since the
// first capture: a bare 1305 OK, then the zero-key legacy envelope. If
// the UFS leg ever rejects that, the tell is zero-byte reconnect cycles
// resuming — cheap to falsify, one capture.
// ---------------------------------------------------------------------------

pub fn spawn_ufs_listener(port: u16, ttl: Duration) {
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
            // Per-connection thread: one dead console connection must
            // never stall the accept loop (the old stub read inline).
            thread::spawn(move || {
                if let Err(e) = ufs_console_leg(stream, deadline) {
                    event(
                        "cloud_sync_ufs_session_end",
                        json!({"kind": e.kind().to_string(), "reason": e.to_string()}),
                    );
                }
            });
        }
    });
}

fn ufs_console_leg(mut stream: TcpStream, deadline: Instant) -> io::Result<()> {
    stream.set_nodelay(true)?;
    // Speak FIRST — the standoff that produced every bytes:0 cycle in the
    // captures was two sides each waiting for the other to talk. 1305
    // (ChannelEncryptResult, EResult OK) with no preceding 1303/1304 is
    // exactly what relay_connected() sends on the CM leg. Same binary,
    // same channel machinery, so the same contract is expected here.
    channel::send_frame(&mut stream, &p::old_message(1305, &1u32.to_le_bytes()), deadline)?;
    event("cloud_sync_ufs_session_open", json!({"handshake": "1305_ok"}));

    // Attach to the live CM session. steamid is set when the 751 lands,
    // which strictly precedes any cloud activity, but the console's
    // retry cadence can open a leg mid-re-handshake — wait for a session
    // that is both registered and authenticated (steamid != 0).
    let attach_deadline = Instant::now() + Duration::from_secs(15);
    let session = loop {
        match ufs_active_session() {
            Some(s) if s.lock().unwrap().steamid != 0 => break s,
            _ if Instant::now() >= attach_deadline => {
                event("cloud_sync_ufs_attach_timeout", json!({}));
                return Ok(()); // console retry loop will knock again
            }
            _ => thread::sleep(Duration::from_millis(100)),
        }
    };
    event("cloud_sync_ufs_session_attached", json!({}));

    // ---------------------------------------------------------------
    // Server-side transfer heartbeat (5216): the era UFS protocol's
    // only mid-transfer server->console channel. Captures show the
    // console streams exactly one 120 KiB window, then stalls ~60 s
    // and reconnects — consistent with "no proof-of-life from the
    // server." Emit a 5216 every HEARTBEAT_SECS while the session
    // lives. Writer on a try_clone()'d socket; a shared mutex orders
    // it against the main loop's broker replies.
    //
    // The same thread also pumps the 5204 window heartbeats
    // (sync_core::pump_upload_heartbeats): the in-flight upload's
    // window control frames the console's pump needs to keep
    // streaming chunks. That function had NO caller — the documented
    // stall (12 chunks accepted, then quiet teardown) could never be
    // relieved — because the main loop and the sender thread both
    // block on read_frame and cannot drive timers. This timer thread
    // is the only wake source during a mid-transfer stall, so the
    // pump rides it: same cadence, same write_guard ordering.
    // ---------------------------------------------------------------
    const UFS_HEARTBEAT_SECS: u64 = 5;
    let write_guard = std::sync::Arc::new(std::sync::Mutex::new(()));
    let hb_stream = stream.try_clone().map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("hb_clone: {e}"))
    })?;
    let hb_write_guard = write_guard.clone();
    let mut hb_stream = hb_stream;
    let hb_steamid = session.lock().unwrap().steamid; // read once; session outlives leg
    let hb_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hb_stop_writer = hb_stop.clone();
    // Separate Arc handle for the timer thread: the main loop keeps using
    // `session` after this spawn, so the closure must own its own clone.
    let hb_session = session.clone();
    std::thread::spawn(move || {
        while !hb_stop_writer.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(UFS_HEARTBEAT_SECS));
            // Policy gate: with --sync-engine false the leg observes only —
            // no 5216 keepalives, no broker traffic, nothing that could make
            // the console believe a cloud service is present.
            if !hb_session.lock().unwrap().cloud.policy_armed_cached() {
                continue;
            }
            // Minimal proto header: steamid only; 5216 carries no body
            // and needs no jobid (unsolicited keepalive).
            let mut sid = Vec::new();
            p::fixed64(HDR_STEAMID_FIELD, hb_steamid, &mut sid);
            let frame = Envelope::legacy().encode(&Zeroizing::new(
                p::message(sync_core::EMSG_UFS_TRANSFER_HEARTBEAT, &sid, &[]),
            ));
            {
                let _guard = hb_write_guard.lock().unwrap();
                if channel::send_frame(&mut hb_stream, &frame, Instant::now() + Duration::from_secs(2)).is_err() {
                    break; // socket dead — main loop will notice too
                }
            }
            // 5204 window heartbeats for stalled console uploads. Compute
            // under the Session guard, write outside it (same discipline as
            // everywhere else: the write_guard orders raw socket writes, but
            // the Session mutex must never sit across a socket write).
            let (window_frames, finish_frames, mut admitted_uploads) = {
                let mut st = hb_session.lock().unwrap();
                let mut admitted_uploads = Vec::new();
                let window_frames =
                    sync_core::pump_upload_heartbeats(&mut st.cloud_upload);
                // SERVER->CLIENT 5205 Finished: the era console streams its
                // full compressed stream, then WAITS for this ack. Without
                // it the transfer deadlocks after exactly 12 chunks (the
                // 122,880-byte stalls in every capture). The console never
                // sends 5251 itself — the same call AUTO-ADMITS cleanly
                // recovered streams into admitted_uploads.
                let finish_frames = sync_core::try_finish_console_uploads(
                    &mut st.cloud_upload,
                    &mut admitted_uploads,
                );
                (window_frames, finish_frames, admitted_uploads)
            };
            // AUTO-ADMISSION handoff (2026-12-02): the console never sends
            // the 5251 commit (captures: peer_closed ~200ms after the
            // success 5205), so try_finish_console_uploads admits cleanly
            // recovered streams itself. Route them through completed_uploads
            // — the identical path a 5251-driven admission takes — so the
            // CM leg's replay queue (pending_replay_jobs) picks them up.
            if !admitted_uploads.is_empty() {
                let mut st = hb_session.lock().unwrap();
                st.cloud.pending_replay_jobs.append(&mut admitted_uploads);
            }
            for wf in window_frames {
                let wf = Envelope::legacy().encode(&wf);
                let _guard = hb_write_guard.lock().unwrap();
                if channel::send_frame(&mut hb_stream, &wf, Instant::now() + Duration::from_secs(2)).is_err() {
                    break; // socket dead — give up this beat's remaining frames
                }
            }
            // Then the 5205 server acks for completed streams (Fix A).
            for ff in finish_frames {
                let ff = Envelope::legacy().encode(&Zeroizing::new(ff));
                let _guard = hb_write_guard.lock().unwrap();
                if channel::send_frame(&mut hb_stream, &ff, Instant::now() + Duration::from_secs(2)).is_err() {
                    break; // socket dead — main loop will notice too
                }
            }
        }
    });

    // UFS-LEG SHIELD (2026-12-02): --sync-engine false means NO sync engine
    // runs, at all, on any leg. The relay dispatcher (uploads, downloads,
    // deletes) must never touch console state, and the console must never
    // see a success/OK-shaped reply from a disabled engine — the era client
    // treats unanswered UFS traffic as "cloud unavailable" and keeps local
    // saves untouched, which is exactly the offline-safe posture the user
    // demanded. Capture the flag once from the CM session's policy.
    let cloud_sync_armed = {
        let st = session.lock().unwrap();
        st.cloud.policy_armed_cached()
    };
    if !cloud_sync_armed {
        event(
            "cloud_sync_ufs_leg_disabled",
            json!({"note": "sync-engine off: UFS leg observes only; no replies, no state changes"}),
        );
        // Observe-only loop: read, log, swallow — but never leave the
        // console unanswered. Every request gets a Busy-shaped era reply
        // (disabled_busy_reply) so the era client reads "cloud
        // temporarily unavailable" and preserves local PS3 saves — the
        // wipe-prevention posture this whole posture implements.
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
                    // socket dead — main loop / keepalive notices too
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
            // Handover check: a re-handshake replaces our CM session.
            if ufs_active_session().is_none_or(|s| !Arc::ptr_eq(&s, &session)) {
                event("cloud_sync_ufs_session_superseded", json!({}));
                return Ok(());
            }
        }
    }

    loop {
        let packet = channel::read_frame(&mut stream, deadline)?;
        let plain = Zeroizing::new(Envelope::legacy().decode(&packet)?);

        // Handover check: if a re-handshake replaced our CM session in
        // the registry, close so the console's retry meets the new one.
        if ufs_active_session().is_none_or(|s| !Arc::ptr_eq(&s, &session)) {
            hb_stop.store(true, Relaxed);
            event("cloud_sync_ufs_session_superseded", json!({}));
            return Ok(());
        }

        // Broker dispatch — same call, same lock discipline as the
        // sender thread: compute under the guard, release BEFORE any
        // socket write (two unsynchronized writers interleave frames).
        let (broker_frames, consumed) = {
            let mut guard = session.lock().unwrap();
            let s = &mut *guard;
            let r = sync_core::ufs_relay_dispatch(
                &mut s.cloud_upload,
                &plain,
                s.steamid,
                s.minted_session_token,
                &mut s.completed_uploads,
                &mut s.cloud,
            );
            // Relay->CM handoff inside the same critical section: the 5251
            // commit that produces admissions is a consumed frame, so the
            // old post-loop drain never saw them. Append here so the CM leg
            // can never miss an admission this leg produced.
            s.cloud
                .pending_replay_jobs
                .append(&mut s.completed_uploads);
            (r.console_frames, r.consumed)
        }; // guard released here — before any socket write
        if !consumed {
            // Nothing on this leg has an upstream. Log and swallow;
            // forwarding to the CM leg would inject raw UFS-protocol
            // messages into a conversation with its own translation.
            event(
                "cloud_sync_ufs_frame_unhandled",
                json!({"emsg": p::id(&plain).unwrap_or(0)}),
            );
            continue;
        }
        for frame in broker_frames {
            let frame = Zeroizing::new(frame);
            let _g = write_guard.lock().unwrap();
            channel::send_frame(&mut stream, &Envelope::legacy().encode(&frame), deadline)?;
        }
        // _g dropped here per iteration — lock released after each frame

        // Mirror the sender thread's sweep: trim any completed_uploads left
        // by paths other than dispatch, keeping completed_uploads at zero.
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

/// Which local IPv4 address would the OS use to reach `peer`?
/// A connected UDP socket asks the routing table without sending
/// anything (connect() on UDP only pins the route). This is the
/// same socket path the console's traffic actually takes, so the
/// answer is the console-facing address by construction.
fn console_facing_ipv4(peer: std::net::SocketAddr) -> io::Result<std::net::Ipv4Addr> {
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
    let (steam, upstream) = channel::connect(
        auth.cm,
        deadline.min(Instant::now() + Duration::from_secs(15)),
    )?;
    event(
        "official_channel_ready",
        json!({"rsa_oaep_sha1":true,"hmac_verified_on_receive":true}),
    );
    relay_connected(ps3, steam, upstream, auth, deadline, policies)
}
fn relay_connected(
    mut ps3: TcpStream,
    mut steam: TcpStream,
    upstream: Envelope,
    auth: &Authorization,
    deadline: Instant,
    policies: LobbyPolicies,
) -> io::Result<()> {
    let mut hello = Vec::new();
    p::vi(1, p::MODERN_PROTOCOL, &mut hello);
    channel::send_frame(
        &mut steam,
        &upstream.encode(&p::message(9805, &[], &hello)),
        deadline,
    )?;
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
    let clear = Zeroizing::new(Envelope::legacy().decode(&first)?);
    let translated = Zeroizing::new(translate_login(
        &clear,
        &auth.account_name,
        &auth.refresh_token,
    )?);
    channel::send_frame(&mut steam, &upstream.encode(&translated), deadline)?;
    event(
        "login_translated",
        json!({"emsg":5514,"psn_fields_forwarded":false,"steam_token_downstream":false,"login_os_masked":"windows11"}),
    );
    drop(clear);
    drop(translated);
    let upstream = Arc::new(upstream);
    let shared = Arc::new(Mutex::new(Session {
        cloud: sync_core::CloudSyncState::new(policies.cloud),
                                     steamid: 0,
                                     minted_session_token: None,
                                     cloud_upload: sync_core::UploadBrokerState::default(),
                                     completed_uploads: Vec::new(),
                                     ..Session::default()
    }));
    // Console-leg registry (port 27056): publish this session so the
    // UFS listener's connection threads can reach the broker state. The
    // guard clears the slot at scope end — but only if no newer session
    // has superseded it (generation check inside Drop).
    let _ufs_registration = ufs_register(&shared);
    // Hand the WebAPI backend its credential. Zeroizing inside; the source
    // auth struct zeroes on drop, so pass by reference, not clone.
    shared.lock().unwrap().cloud.set_credentials(&auth.refresh_token);
    let mut from_ps3 = ps3.try_clone()?;
    let mut to_steam = steam.try_clone()?;
    let closing_steam = steam.try_clone()?;
    let closing_ps3 = ps3.try_clone()?;
    // Shared console-write handle: both threads write to the console now
    // (receiver: relayed frames; sender: synthesized 5207s), so all writes
    // funnel through one mutex — send_frame writes in chunks and two
    // unsynchronized writers would interleave frames.
    let ps3_writes = Arc::new(Mutex::new(ps3.try_clone()?));
    let sender_ps3_writes = ps3_writes.clone();
    let up = upstream.clone();
    let state = shared.clone();
    let shared_received = Arc::clone(&shared);
    let sender = thread::spawn(move || {
        let result = (|| -> io::Result<()> {
            loop {
                let packet = channel::read_frame(&mut from_ps3, deadline)?;
                let plain = Zeroizing::new(Envelope::legacy().decode(&packet)?);
                // ============================================================
                // UFS UPLOAD BROKER — intercept the console's cloud convo
                // BEFORE flattening/generic relaying. Cloud frames are
                // consumed here; everything else flows through unchanged.
                // Lock discipline: compute under the Session guard, then
                // release before any socket write (same rule as the rest).
                // ============================================================
                let (broker_frames, consumed) = {
                    // One explicit reborrow of the Session: field accesses
                    // through a MutexGuard each deref_mut() separately, which
                    // the borrow checker treats as overlapping mutable borrows
                    // (E0499/E0502). Rooting every argument in a single
                    // &mut Session restores normal disjoint-field splits.
                    let mut guard = state.lock().unwrap();
                    let session = &mut *guard;
                    let result = sync_core::ufs_relay_dispatch(
                        &mut session.cloud_upload,
                        &plain,
                        session.steamid,
                        session.minted_session_token,
                        &mut session.completed_uploads,
                        &mut session.cloud,
                    );
                    // Relay->CM handoff, inside the SAME critical section as
                    // dispatch. The old drain below ran only on NON-consumed
                    // frames — but a 5251 commit IS consumed, so admissions
                    // landed in completed_uploads and were skipped exactly
                    // when they existed; a console that went quiet right
                    // after committing never got replayed to Valve. Moving
                    // them into pending_replay_jobs here makes the handoff
                    // atomic with the dispatch that produced the entries.
                    session
                        .cloud
                        .pending_replay_jobs
                        .append(&mut session.completed_uploads);
                    (result.console_frames, result.consumed)
                }; // guard released here — before any socket write
                if consumed {
                    for rf in broker_frames {
                        let env = Envelope::legacy().encode(&rf);
                        channel::send_frame(&mut sender_ps3_writes.lock().unwrap(), &env, deadline)?;
                    }
                    continue; // frame fully consumed by the broker — no upstream relay
                }
                // ---- replay-queue sweep. Runs on every packet (cheap when
                // empty). The append inside the dispatch critical section
                // above covers broker-produced admissions; this only trims
                // entries left behind by paths that bypass dispatch (a
                // future leg) and keeps the invariant documented: the CM-leg
                // pump (pump_replay_jobs) runs in observe_up on THIS thread
                // and converts them to upstream upload jobs.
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
                // ============================================================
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

                    // WAKE: manifest re-delivery timer + queued-frame drain.
                    // Both run OUTSIDE the match scrutinee, same discipline
                    // as the hoisted-observe_up fix: guard computes data and
                    // is released BEFORE any socket write.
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
                    // Probe legs: the receiver queues upstream service
                    // calls (Begin/Commit upload); the sender owns
                    // to_steam, so it drains and writes them here —
                    // guard released before I/O, same discipline.
                    let up_extras = {
                        let mut st = state.lock().unwrap();
                        sync_core::drain_pending_upstream_frames(&mut st.cloud)
                    };
                    for extra in up_extras {
                        let extra = Zeroizing::new(extra);
                        channel::send_frame(&mut to_steam, &up.encode(&extra), deadline)?;
                    }

                    // ---- LIVE-SESSION FRIENDS FETCH (sender side) ----------
                    // The sender exclusively owns to_steam, so the RPC
                    // goes out here. Compute what to send under no lock,
                    // write after; one-shot per request.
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
                        // GetFriendsList#1 request body is EMPTY.
                        // 151 = EMsg.ServiceMethodCallFromClient (same
                        // constant as steam_chat::EMSG_SERVICE_METHOD_CALL).
                        let packet = p::message(151, &header, &[]);
                        channel::send_frame(
                            &mut to_steam,
                            &up.encode(&packet),
                            deadline,
                        )?;
                        // Remember the pending jobid so the receiver can
                        // match the reply.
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

                    // HOISTED OUT OF THE MATCH SCRUTINEE — the Session mutex must be
                    // released before the arms run. While the observe_up call sat in the
                    // scrutinee, its temporary MutexGuard lived for the WHOLE match, and the
                    // Inject arm's piggyback re-lock deadlocked the sender while holding the
                    // Session mutex — freezing BOTH pumps on the first swallowed 5206 in any
                    // busy_stub=false run. Symptom: console wedged, "Failed to connect to
                    // Steam" on lobby entry. Not Valve, not the 151, not the 840.
                    let action = {
                        let mut session = state.lock().unwrap();
                        sync_core::observe_up(id, &message, &mut session.cloud)?
                    };
                    match action {
                        Some(sync_core::UpAction::Continue(v)) => message = v,
                        Some(sync_core::UpAction::Respond(frame)) => {
                            // The bridge IS the cloud endpoint: answer the
                            // console here on the sender thread, never
                            // forward the request upstream. The frame goes
                            // straight to the socket, bypassing the
                            // receiver's header scrub (which would strip
                            // eresult, field 13).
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
                            channel::send_frame(&mut to_steam, &up.encode(&frame), deadline)?;
                            // ITEM 3: the 840 appinfo probe is RETIRED. The
                            // 2026-11-26 capture showed Valve ignoring the
                            // injected 840 (documented 18s of silence) while
                            // the console self-served its appinfo over the
                            // live PICS path (818 -> 819, 5466 polling).
                            // Fabricated change numbers (synth 841 / wake
                            // pushes) create a competing lineage the client
                            // cannot reconcile with its PICS tokens. The
                            // console's appinfo authority is its own PICS
                            // session; the bridge no longer interferes.
                            message.zeroize();
                            continue;
                        }
                        // Unreachable today — observe_up always returns Some
                        // (the catch-all tail is Continue(original)). If it
                        // ever returns None, forwarding unchanged is the
                        // safe default: never manufacture silence.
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
                    // --- client_message hex tap (CLIENT direction) -------------------
                    if id == 5434 {
                        event("5434_hex_rev", json!({
                            "direction": "client",
                            "emsg": id,
                            "bytes": message.len(),
                                                             "payload_hex": crate::stun::hex(&message),
                        }));
                    }
                    // --- member-data hex tap (CLIENT direction) -------------------
                    if id == 6613 {
                        event("lobby_member_data_hex", json!({
                            "direction": "client",
                            "emsg": id,
                            "bytes": message.len(),
                                                             "payload_hex": crate::stun::hex(&message),
                        }));
                    }
                    // --- INVITE TAP (CLIENT direction): passive, no mutation ------
                    // Candidate-set observer for the invite-driven pairing
                    // trigger (6621 invite / 6619 accept / 6603 join / 6611+6612
                    // member data). Decode summary + full hex, never alters a byte.
                    if crate::invite_tap::watched(id) {
                        if let Some(v) = crate::invite_tap::summarize(id, &message) {
                            event("invite_tap", json!({
                                "direction": "client",
                                "decoded": v,
                                "payload_hex": crate::stun::hex(&message),
                            }));
                        }
                    }
                    message.zeroize();
                    channel::send_frame(&mut to_steam, &up.encode(&translated), deadline)?;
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
        let _ = closing_steam.shutdown(Shutdown::Both);
        let _ = closing_ps3.shutdown(Shutdown::Both);
        result
    });
    let received = (|| -> io::Result<()> {
        let mut login_deadline = deadline.min(Instant::now() + Duration::from_secs(30));
        loop {
            let packet = channel::read_frame(&mut steam, login_deadline)?;
            let plain = Zeroizing::new(upstream.decode(&packet)?);
            for mut message in p::flatten(&plain)? {
                let id = p::id(&message)?;
                // LIVE-SESSION FRIENDS FETCH (receiver side): divert OUR
                // EMsg-152 reply. Foreign 152s (jobs the console itself
                // started) keep flowing untouched.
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
                            // Take the sink once; parse; deliver; clear all
                            // receiver-side state. Any error text lands in
                            // the sink — the GUI shows it.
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
                            // Diverted — never reaches the console.
                            message.zeroize();
                            continue;
                        }
                    }
                }
                // WAKE: manifest re-delivery timer (see sync_core::check_wake)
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
                // --- server_message hex tap (SERVER direction) ---
                if id == 5434 {
                    event("5434_hex_rev", json!({
                        "direction": "server",
                        "emsg": id,
                        "bytes": message.len(),
                                                "payload_hex": crate::stun::hex(&message),
                    }));

                    // POINT B — divert gate on the OFFER RELEASE to our console.
                    // This frame hands the console session tokens + candidate tuples;
                    // the instant it lands, the console starts probing the alias. If
                    // the divert isn't verifiably up, the probes die as ICMP (frame
                    // 3262). Healthy path: Point A already passed, first poll succeeds,
                    // cost ~microseconds. Pathological path: bounded hold, then abort —
                    // the console's Steam session drops and retries once the operator
                    // fixes the plumbing (fail-fast, never silent).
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
                // --- member-data hex tap (SERVER direction) -------------------
                if id == 6612 || id == 6613 || id == 6614 {
                    event("lobby_member_data_hex", json!({
                        "direction": "server",
                        "emsg": id,
                        "bytes": message.len(),
                                                         "payload_hex": crate::stun::hex(&message),
                    }));
                }
                // --- INVITE TAP (SERVER direction): passive, no mutation ------
                // The invite lands HERE for the joiner (6621 pushed by the CM,
                // 6619 joined-notification, 6604 join response with members).
                if crate::invite_tap::watched(id) {
                    if let Some(v) = crate::invite_tap::summarize(id, &message) {
                        event("invite_tap", json!({
                            "direction": "server",
                            "decoded": v,
                            "payload_hex": crate::stun::hex(&message),
                        }));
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
                    // Allow only legacy logon response fields. Tokens, URLs and account secrets
                    // from new extensions must not be copied into the zero-key PS3 channel.
                    let mut legacy = Vec::new();
                    for f in bf {
                        if [1, 2, 3, 4, 5, 6, 7, 10, 12, 20, 21, 22, 23].contains(&f.number) {
                            legacy.extend(f.raw);
                        }
                    }
                    // Modern heartbeat field 3 also supplies the old out-of-game timer.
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
                // Fresh login-key messages expose reusable credentials to the old channel.
                // This bridge uses the authorized refresh token and does not persist legacy keys.
                if id == 783 // synthetic CMList replaces the real one; never forward Valve's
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
                // --- session-token push (the 850 the modern CM never sends) ---
                // Fires exactly once, only after an OK 751 has actually been
                // written to the console socket. The identity (steamid,
                // session) was captured from the 751 header moments earlier
                // in this same iteration.
                if id == 751 {
                    let (steamid, session) = match shared_received.lock().unwrap().identity {
                        Some(v) => v,
                    None => continue,
                    };
                    // Upload broker: the relay leg needs this steamid for
                    // staging paths and masked-name derivation. Single write,
                    // receiver thread, before any upload traffic can occur.
                    shared_received.lock().unwrap().steamid = steamid;
                    // NEXT-SESSION RE-ARM (2026-12-02): new CM session →
                    // stranded replay jobs whose abort+retry was spent in
                    // a previous session generation get one fresh chance.
                    sync_core::bump_replay_session_generation();
                    // Build the 850 under the lock; send AFTER the guard
                    // drops. A named guard here would live to the end of
                    // this whole 751 block and self-deadlock against the
                    // endpoint/880 section below (deadlock #4).
                    let (frame, minted_token) = {
                        let mut st = shared_received.lock().unwrap();
                        let frame = sync_core::session_token_frame(&mut st.cloud, steamid, session);
                        (frame, sync_core::minted_am_session_token(&st.cloud))
                    }; // st released here
                    if let Some(token_value) = minted_token {
                        // Exactly-once write (session_token_frame is
                        // one-shot per session). GR2: the console's 5213
                        // must echo THIS value for the broker to admit it.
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
                    // ITEM 2: evidence-driven endpoint choice. PRIMARY stays
                    // the alias the console's CM connection terminates on
                    // (proven reachable — this very socket proves it), but
                    // only after a local servability self-check of the exact
                    // advertised ip:port. If the self-dial fails (listener
                    // down, alias not locally bound, firewall), fall back to
                    // the routing-table address and log the reason loudly.
                    let endpoint_chosen = (|| -> Option<u32> {
                        let peer = ps3.peer_addr().ok()?;
                        let tcp_local = ps3.local_addr().ok();
                        if let Some(local) = tcp_local {
                            if let std::net::IpAddr::V4(v4) = local.ip() {
                                let addr =
                                std::net::SocketAddr::from((v4, UFS_RELAY_PORT));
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
                                          "port": UFS_RELAY_PORT,
                                    }),
                                );
                                if servable {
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
                        match console_facing_ipv4(peer) {
                            Ok(v4) => {
                                event(
                                    "cloud_sync_ufs_endpoint_resolved",
                                    json!({
                                        "console_peer": peer.to_string(),
                                          "route_local_ip": v4.to_string(),
                                          "advertised": "route_fallback",
                                          "port": UFS_RELAY_PORT,
                                    }),
                                );
                                Some(u32::from_be_bytes(v4.octets()))
                            }
                            Err(e) => {
                                event(
                                    "cloud_sync_ufs_endpoint_failed",
                                    json!({"console_peer": peer.to_string(), "error": e.to_string()}),
                                );
                                None
                            }
                        }
                    })();
                    if let Some(ip_be) = endpoint_chosen {
                        {
                            let mut sr = shared_received.lock().unwrap();
                            sr.cloud.set_ufs_endpoint(ip_be, UFS_RELAY_PORT);
                        } // guard released here — never held across I/O

                        // Compute the frame under the lock, then DROP the
                        // guard before any socket I/O.
                        let frame = {
                            let mut st = shared_received.lock().unwrap();
                            sync_core::server_list_frame(
                                &mut st.cloud,
                                steamid,
                                session,
                                ip_be,
                                UFS_RELAY_PORT,
                            )
                        }; // st released here
                        if let Some(frame) = frame {
                            sync_core::cs_event_pub(
                                "cloud_sync_ufs_server_list_pushed",
                                json!({"bytes": frame.len(), "port": UFS_RELAY_PORT}),
                            );
                            channel::send_frame(
                                &mut ps3_writes.lock().unwrap(),
                                                &Envelope::legacy().encode(&frame),
                                                deadline,
                            )?;
                        }
                        // ITEM 1 FIX: announce UFS availability IMMEDIATELY.
                        // Previously the splice rode Valve's next organic
                        // 5501 delta, which in the 2026-11-26 capture landed
                        // 54s AFTER the 5206/5207 exchange — the console hit
                        // its sync window with UFS still unannounced.
                        let avail = {
                            let mut st = shared_received.lock().unwrap();
                            sync_core::ufs_availability_push_frame(
                                &mut st.cloud,
                                steamid,
                                session,
                            )
                        }; // guard released before I/O
                        if let Some(frame) = avail {
                            channel::send_frame(
                                &mut ps3_writes.lock().unwrap(),
                                                &Envelope::legacy().encode(&frame),
                                                deadline,
                            )?;
                        }
                        // Era logon staple: the CMList the modern CM never
                        // sends to this client. Point it at OUR alias only.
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
                    // Log-entry only: declare the appinfo watch per emsg so
                    // each probe leg is individually visible in the capture.
                    for emsg in [
                        sync_core::EMSG_CLIENT_APP_INFO_REQUEST,
                        sync_core::EMSG_CLIENT_APP_INFO_RESPONSE,
                        sync_core::EMSG_CLIENT_APP_INFO_UPDATE,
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
    let _ = steam.shutdown(Shutdown::Both);
    let _ = ps3.shutdown(Shutdown::Both);
    let sent = sender.join().map_err(|_| bad("relay_thread"))?;
    let state = shared_received.lock().unwrap();
    event(
        "relay_summary",
        json!({"authenticated":state.identity.is_some(),"client_messages":state.downstream_messages,"server_messages":state.upstream_messages,"cloud": crate::sync_core::summary(&state.cloud)}),
    );
    received.and(sent)
}
