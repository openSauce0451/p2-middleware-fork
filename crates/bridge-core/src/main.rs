use crate::ps3_tunnel::StunCfg;
use p2_bridge_core::{
    bad, channel,
    gateway::{self, event, Authorization},
    lobby_advertisement::AdvertisePlatform,
    lobby_diagnostics::{SearchDistance, SearchPlatform},
    ps3_tunnel::{self, TunnelConfig},
    sync_core::CloudSyncPolicy,
    udp_relay::{self, UdpRelayConfig},
};
use serde_json::json;
use std::{
    env,
    io::{self, BufRead, Read},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    thread,
    time::{Duration, Instant},
};
#[cfg(feature = "web-auth")]
use std::{
    io::{IsTerminal, Write},
    path::PathBuf,
};
use zeroize::{Zeroize, Zeroizing};

fn serve(args: &[String]) -> io::Result<()> {
    let mut bind = "127.0.0.1:27017".parse::<SocketAddr>().unwrap();
    let mut peer = Ipv4Addr::LOCALHOST;
    let mut native_cm = false;

    let mut sync_engine = false;
    let mut seconds = 600u64;
    let mut sessions = 3;
    let mut search_platform = SearchPlatform::default();
    let mut search_distance = SearchDistance::default();
    let mut advertise_platform = AdvertisePlatform::default();

    let mut gameserver_port = p2_bridge_core::gameserver_proxy::DEFAULT_GAMESERVER_PROXY_PORT;
    let mut udp_upstream: Option<SocketAddr> = None;
    let mut udp_ports: Option<Vec<u16>> = None;

    let mut tunnel_ps3: Option<Ipv4Addr> = None;
    let mut tunnel_band: Option<(u16, u16)> = None;
    let mut tunnel_port: Option<u16> = None;
    let mut tunnel_wire: Option<u16> = None;
    let mut tunnel_peer: Option<SocketAddr> = None;
    let mut tunnel_key: Option<String> = None;
    let mut advertised_port: Option<u16> = None;
    let mut tunnel_mode: Option<p2_bridge_core::ps3_tunnel::TunnelMode> = None;
    let mut tunnel_stun_advertise: Option<SocketAddr> = None;
    let mut tunnel_stun_relay = true;
    for pair in args.chunks(2) {
        if pair.len() != 2 {
            return Err(bad("missing_option_value"));
        }
        match pair[0].as_str() {
            "--bind" => bind = pair[1].parse().map_err(|_| bad("bind"))?,
            "--native-cm" => native_cm = pair[1].parse().map_err(|_| bad("native_cm"))?,
            "--peer" => peer = pair[1].parse().map_err(|_| bad("peer"))?,
            "--seconds" => seconds = pair[1].parse().map_err(|_| bad("seconds"))?,
            "--sessions" => sessions = pair[1].parse().map_err(|_| bad("sessions"))?,
            "--search-platform" => search_platform = SearchPlatform::parse(&pair[1])?,
            "--search-distance" => search_distance = SearchDistance::parse(&pair[1])?,
            "--advertise-platform" => advertise_platform = AdvertisePlatform::parse(&pair[1])?,
            "--gameserver-port" => {

                gameserver_port = pair[1].parse().map_err(|_| bad("gameserver_port"))?;
                if gameserver_port == 0 {
                    return Err(bad("gameserver_port"));
                }
            }
            "--udp-upstream" => {
                udp_upstream = Some(pair[1].parse().map_err(|_| bad("udp_upstream"))?)
            }
            "--udp-ports" => {
                let mut ports = Vec::new();
                for part in pair[1].split(',') {
                    let port = part.parse::<u16>().map_err(|_| bad("udp_ports"))?;
                    if port == 0 {
                        return Err(bad("udp_ports"));
                    }
                    if !ports.contains(&port) {
                        ports.push(port);
                    }
                    if ports.len() > 8 {
                        return Err(bad("udp_ports"));
                    }
                }
                udp_ports = Some(ports);
            }
            "--tunnel-ps3" => tunnel_ps3 = Some(pair[1].parse().map_err(|_| bad("tunnel_ps3"))?),
            "--tunnel-band" => {

                let (a, b) = pair[1].split_once('-').ok_or_else(|| bad("tunnel_band"))?;
                let first: u16 = a.trim().parse().map_err(|_| bad("tunnel_band"))?;
                let last: u16 = b.trim().parse().map_err(|_| bad("tunnel_band"))?;
                if first < 1024 || last < first || u32::from(last) - u32::from(first) + 1 > 512 {
                    return Err(bad("tunnel_band"));
                }
                tunnel_band = Some((first, last));
            }
            "--tunnel-advertised-port" => {
                advertised_port = Some(pair[1].parse().map_err(|_| bad("tunnel_advertised_port"))?)
            }
            "--tunnel-stun-advertise" => {

                tunnel_stun_advertise =
                    Some(pair[1].parse().map_err(|_| bad("tunnel_stun_advertise"))?)
            }
            "--tunnel-stun-relay" => {
                tunnel_stun_relay = pair[1].parse().map_err(|_| bad("tunnel_stun_relay"))?
            }
            "--tunnel-port" => tunnel_port = Some(pair[1].parse().map_err(|_| bad("tunnel_port"))?),
            "--tunnel-wire" => tunnel_wire = Some(pair[1].parse().map_err(|_| bad("tunnel_wire"))?),
            "--tunnel-peer" => tunnel_peer = Some(pair[1].parse().map_err(|_| bad("tunnel_peer"))?),
            "--tunnel-key" => tunnel_key = Some(pair[1].to_string()),
            "--tunnel-mode" => {

                tunnel_mode = Some(match pair[1].as_str() {
                    "console-internet" => p2_bridge_core::ps3_tunnel::TunnelMode::ConsoleInternet,
                    "console-lan" => p2_bridge_core::ps3_tunnel::TunnelMode::ConsoleLan,
                    "pc-internet" => p2_bridge_core::ps3_tunnel::TunnelMode::PcInternet,
                    _ => return Err(bad("tunnel_mode")),
                });
            }
            "--sync-engine" => sync_engine = pair[1].parse().map_err(|_| bad("sync_engine"))?,
            _ => return Err(bad("unknown_option")),
        }
    }

    let mut line = Zeroizing::new(Vec::new());
    io::stdin()
        .lock()
        .take(16385)
        .read_until(b'\n', &mut line)?;
    if line.len() > 16384 || !line.ends_with(b"\n") {
        return Err(bad("authorization_input_limit"));
    }
    let auth: Authorization =
        serde_json::from_slice(&line).map_err(|_| bad("authorization_json"))?;
    drop(line);
    auth.validate()?;
    if native_cm
        && matches!(auth.cm.ip(), std::net::IpAddr::V4(ip) if p2_bridge_core::legacy_cm::LEGACY_CM.contains(&ip))
    {
        return Err(bad("upstream_overlaps_native_addresses"));
    }
    if let Some(key) = auth.tunnel_key.clone() {
        tunnel_key = Some(key);
    }
    let tunnel_flags = [
        tunnel_ps3.is_some(),
        tunnel_port.is_some(),
        tunnel_wire.is_some(),
        tunnel_peer.is_some(),
        tunnel_key.is_some(),
    ];
    let tunnel_enabled = tunnel_flags[0];
    if !tunnel_flags
        .iter()
        .all(|present| *present == tunnel_enabled)
    {
        return Err(bad("tunnel_config_partial"));
    }

    fn same_lan(a: Ipv4Addr, b: Ipv4Addr) -> bool {
        let (a, b) = (a.octets(), b.octets());
        (a[0] == 192 && a[1] == 168 && b[0] == 192 && b[1] == 168
            || a[0] == 172 && (16..=31).contains(&a[1]) && b[0] == 172 && b[1] == a[1]
            || a[0] == 10 && b[0] == 10)
            && a[2] == b[2]
    }
    let lan_direct_pair = tunnel_enabled
        && tunnel_ps3.is_some_and(|remote| same_lan(remote, peer));
    let tunnel_armed = tunnel_enabled && !lan_direct_pair;
    if lan_direct_pair {
        event(
            "lan_direct_mode",
            json!({
                "local_ps3": peer.to_string(),
                "remote_ps3": tunnel_ps3.unwrap().to_string(),
                "tunnel_suppressed": true,
                "gameserver_proxy_suppressed": true,
                "reason": "consoles share a LAN; direct console-to-console UDP is the winning path",
            }),
        );
    }

    if tunnel_mode.is_some() && !tunnel_enabled {
        return Err(bad("tunnel_config_partial"));
    }

    let gameserver_port = {
        let explicit = gameserver_port
            != p2_bridge_core::gameserver_proxy::DEFAULT_GAMESERVER_PROXY_PORT;
        if tunnel_enabled
            && tunnel_wire == Some(gameserver_port)
        {
            if explicit {
                return Err(bad("gameserver_port_collides_with_tunnel"));
            }
            event(
                "gameserver_port_moved_off_tunnel_wire",
                json!({
                    "was": gameserver_port,
                    "now": 27016,
                    "reason": "tunnel owns the wire port; proxy takes 27016",
                }),
            );
            27016
        } else {
            gameserver_port
        }
    };

    if native_cm && lan_direct_pair {
        event(
            "gameserver_proxy_lan_direct_skipped",
            json!({
                "reason": "consoles share a LAN; the private gameserver advertisement is directly routable and must be preserved",
            }),
        );
    }
    let private = |ip: Ipv4Addr| ip.is_private() || ip.is_loopback();
    if !(matches!(bind.ip(), std::net::IpAddr::V4(ip) if private(ip))
        || (native_cm

            && bind.ip().is_unspecified()
            && p2_bridge_core::legacy_cm::is_bridge_port(bind.port()))
        || (native_cm && bind == "0.0.0.0:27017".parse::<SocketAddr>().unwrap()))
        || (native_cm

            && (!peer.is_private()
                || !p2_bridge_core::legacy_cm::is_bridge_port(bind.port())))
        || !private(peer)
        || seconds == 0
        || seconds > 86400
        || !(1..=1000).contains(&sessions)
        || udp_upstream.is_some_and(|u| {
            !u.is_ipv4()
            || u.ip().is_loopback()
            || u.ip().is_unspecified()
            || u.port() == 0
            || matches!(u.ip(),
                        std::net::IpAddr::V4(ip) if p2_bridge_core::legacy_cm::LEGACY_CM.contains(&ip))
        })

        || tunnel_ps3.is_some_and(|ip| !ip.is_private() || ip == peer)
        || tunnel_port.is_some_and(|p| p == 0)
        || tunnel_wire.is_some_and(|p| !(1024..=65535).contains(&p))
        || tunnel_peer.is_some_and(|p| {
            p.port() == 0
            || p.ip().is_loopback()
            || p.ip().is_unspecified()
            || !p.is_ipv4()

            || matches!(p.ip(),
                        std::net::IpAddr::V4(ip)
                            if ip.is_private()
                                && tunnel_mode
                                    != Some(p2_bridge_core::ps3_tunnel::TunnelMode::ConsoleLan))
            || matches!(p.ip(),
                        std::net::IpAddr::V4(ip) if p2_bridge_core::legacy_cm::LEGACY_CM.contains(&ip))
        })
        || tunnel_key.as_deref().is_some_and(|k| {
            k.is_empty() || k.len() > 88
        })
        || tunnel_stun_advertise.is_some_and(|sa| {
            sa.port() == 0 || !sa.is_ipv4()
            || matches!(sa.ip(), std::net::IpAddr::V4(ip) if ip.is_loopback() || ip.is_unspecified())
        })
        {
            return Err(bad("configuration_bounds"));
        }
    let listener = match TcpListener::bind(bind) {
        Ok(l) => l,
        Err(e) => {

            let mut last = e;
            let mut bound = None;
            for _ in 0..20 {
                let dem_ok = match p2_bridge_core::peer_registry::demand_path() {
                    Some(p) => {
                        let _ = std::fs::write(&p, b"demand");
                        p.exists()
                    }
                    None => false,
                };
                thread::sleep(Duration::from_millis(500));
                if dem_ok {
                    match TcpListener::bind(bind) {
                        Ok(l) => {
                            bound = Some(l);
                            break;
                        }
                        Err(e2) => last = e2,
                    }
                }
            }
            match bound {
                Some(l) => {
                    if let Some(p) = p2_bridge_core::peer_registry::demand_path() {
                        let _ = std::fs::remove_file(p);
                    }
                    l
                }
                None => return Err(last),
            }
        }
    };
    listener.set_nonblocking(true)?;

    let instance_slot: u8 = std::env::var("P2_INSTANCE_SLOT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if let Err(e) = p2_bridge_core::peer_registry::register(instance_slot, peer, bind.port()) {
        event(
            "peer_registry_register_failed",
            json!({"error": e.to_string()}),
        );
    }

    if instance_slot != 0 {
        p2_bridge_core::peer_registry::spawn_fallback(bind.port());
    }

    let mut udp = if native_cm {
        let config = UdpRelayConfig {
            peer,
            upstream: udp_upstream.unwrap_or(auth.cm),
            ports: udp_ports.unwrap_or_else(|| vec![27017]),
            stun_ports: vec![3478, 4379, 4380],
            stun_wildcard: true,
            seconds,
            max_flows: sessions,
            hooks: Default::default(),
        };
        Some(udp_relay::UdpRelay::spawn(config)?)
    } else {
        None
    };

    let mut tunnel = if tunnel_armed {
        use base64::Engine;
        let material = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(tunnel_key.as_deref().unwrap())
                .map_err(|_| bad("tunnel_key"))?,
        );
        if material.len() != 32 {
            return Err(bad("tunnel_key"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&material);
        let peer_addr = tunnel_peer.ok_or_else(|| bad("tunnel_peer"))?;
        let remote_pc = match peer_addr.ip() {
            std::net::IpAddr::V4(ip) => ip,
            std::net::IpAddr::V6(_) => return Err(bad("tunnel_peer")),
        };
        let config = TunnelConfig {
            local_ps3: peer,
            remote_pc,
            remote_ps3: tunnel_ps3.unwrap(),
            remote_port: tunnel_port.unwrap(),
            wire_bind: SocketAddr::new(
                std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                tunnel_wire.unwrap(),
            ),
            wire_peer: peer_addr,
            key,
            seconds,
            stun: StunCfg {
                relay_allocations: tunnel_stun_relay,
                ..StunCfg::default()
            },
            port_band: tunnel_band,
            catch_all_port: Some(27051),
            advertised_port,
            stun_advertise: tunnel_stun_advertise,
            mode: tunnel_mode,
            auth_stage: p2_bridge_core::ps3_tunnel::AuthStage::Preshared,
            rekey_hook: None,
        };
        let spawned = ps3_tunnel::Ps3Tunnel::spawn(config);
        key.zeroize();
        match spawned {
            Ok(t) => Some(t),
            Err(e) => {
                event("tunnel_spawn_failed", json!({ "error": e.to_string() }));
                None
            }
        }
    } else {
        None
    };

    if let (Some(u), Some(t)) = (&udp, &tunnel) {
        u.set_hooks(t.relay_hooks());
        event(
            "udp_relay_hooks_wired",
            json!({
                "relay_allocations": t.relay_hooks().relay_allocations,
            })
        );
    }

    let gameserver_proxy_handle = if native_cm && !lan_direct_pair {
        match p2_bridge_core::gameserver_proxy::spawn(
            SocketAddr::new(std::net::IpAddr::V4(peer), 27015),
            gameserver_port,
        ) {
            Some(proxy) => {
                let endpoint = proxy.endpoint();
                event(
                    "gameserver_proxy_enabled",
                    json!({
                        "advertised_endpoint": endpoint,
                        "console_server": format!("{peer}:27015"),
                    }),
                );
                endpoint
                    .map(|ep| (ep, proxy))
            }
            None => {
                event(
                    "gameserver_proxy_unavailable",
                    json!({"action": "6613 gameserver rewrite stays off"}),
                );
                None
            }
        }
    } else {
        None
    };
    let gameserver_rewrite = gameserver_proxy_handle.as_ref().map(|(ep, _)| ep.clone());

    event(
        "build_identity",
        json!({
            "revision": p2_bridge_core::BUILD_REVISION,
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        }),
    );

    event(
        "listening",
        json!({"bind":bind.to_string(),"peer":peer.to_string(),"seconds":seconds,"sessions":sessions,"central_service":false,"search_platform":search_platform.name(),"search_distance":search_distance.name(),"advertise_platform":advertise_platform.name(),"udp_relay":native_cm,"tunnel":tunnel_armed}),
    );
    if sync_engine {

        p2_bridge_core::sync_core::boot(Duration::from_secs(seconds));
    }
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut count = 0;
    let mut rejected = 0;
    while Instant::now() < deadline && count < sessions && rejected < 32 {
        match listener.accept() {
            Ok((s, addr)) => {

                let dispatched_from_sibling = instance_slot != 0
                    && matches!(addr.ip(), std::net::IpAddr::V4(ip) if ip.is_loopback());
                if dispatched_from_sibling {

                    event(
                        "dispatched_console_accepted",
                        json!({"source": addr.to_string()}),
                    );
                }
                if !dispatched_from_sibling && addr.ip() != std::net::IpAddr::V4(peer) {

                    if let Some(target) = match addr.ip() {
                        std::net::IpAddr::V4(src) => {
                            p2_bridge_core::peer_registry::lookup(src)
                        }
                        std::net::IpAddr::V6(_) => None,
                    } {
                        let spliced = p2_bridge_core::peer_registry::dispatch(s, target);
                        event(
                            "console_dispatched_to_sibling",
                            json!({
                                "source": addr.to_string(),
                                "target": target.to_string(),
                                "spliced": spliced,
                            }),
                        );
                        continue;
                    }

                    event(
                        "console_dispatch_lookup_miss",
                        json!({"source": addr.to_string(), "via": "primary_27017"}),
                    );
                    drop(s);
                    continue;
                }
                if native_cm
                    && !dispatched_from_sibling
                    && !p2_bridge_core::legacy_cm::accepts(s.local_addr()?, addr, peer)
                {
                    rejected += 1;
                    drop(s);
                    continue;
                }
                count += 1;
                event("ps3_connected", json!({"session":count}));

                let session_auth = auth.duplicate_hardened();

                let session_gameserver_rewrite = gameserver_rewrite.clone();
                thread::spawn(move || {
                    if let Err(e) = gateway::relay_with_lobby_policies(
                        s,
                        &session_auth,
                        deadline,
                        gateway::LobbyPolicies {
                            search_platform,
                            search_distance,
                            advertise_platform,

                            gameserver_rewrite: session_gameserver_rewrite,

                            cloud: CloudSyncPolicy {
                                armed: sync_engine,
                                empty_manifest_guard: true,
                                synthesize_on_silence: sync_engine,
                                busy_stub: !sync_engine,
                                appinfo_probe: false,
                                synth_appinfo: true,

                                wake_push: false,
                                upload_probe: false,
                                upload_broker: sync_engine,

                                ok_empty_manifest: true,
                                harvest_upload: false,
                                mint_session_token: true,
                            },
                            #[cfg(target_os = "linux")]
                            tunnel_net: if tunnel_armed {
                                Some((tunnel_ps3.unwrap(), 27051))
                            } else {
                                None
                            },
                        },
                    ) {
                        event(
                            "session_end",
                            json!({"reason":e.to_string(),"kind":format!("{:?}",e.kind())}),
                        );
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(e) => return Err(e),
        }
    }

    p2_bridge_core::peer_registry::unregister(instance_slot);
    if let Some(mut t) = tunnel.take() {
        t.stop();
    }
    if let Some(mut u) = udp.take() {
        u.stop();
    }
    event(
        "stopped",
        json!({"sessions":count,"rejected_peers":rejected}),
    );
    Ok(())
}
fn probe(address: SocketAddr) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    if let Ok(hosts) = p2_bridge_core::auth::directory_ws() {
        for host in hosts.iter().take(4) {
            match p2_bridge_core::steam_ws::WsChannel::connect(
                host,
                443,
                Instant::now() + Duration::from_secs(8),
            ) {
                Ok(ch) => {
                    event(
                        "official_handshake_pass",
                        json!({"endpoint":format!("wss://{host}/cmsocket/"),"transport":"ws","result":1,"application_login_sent":false}),
                    );
                    drop(ch);
                    return Ok(());
                }
                Err(e) => {
                    event(
                        "ws_probe_attempt_failed",
                        json!({"host": host, "error": e.to_string()}),
                    );
                }
            }
        }
    }
    let (socket, _) = channel::connect(address, deadline)?;
    drop(socket);
    event(
        "official_handshake_pass",
        json!({"endpoint":address.to_string(),"transport":"tcp","result":1,"application_login_sent":false}),
    );
    Ok(())
}

fn probe_ws(host: &str) -> io::Result<()> {
    use p2_bridge_core::protocol as p;
    let deadline = Instant::now() + Duration::from_secs(20);
    let ch = p2_bridge_core::steam_ws::WsChannel::connect(host, 443, deadline)?;
    let io = std::cell::RefCell::new(ch);

    let mut body = Vec::new();
    p::vi(1, p::MODERN_PROTOCOL, &mut body);
    io.borrow_mut().send(&p::message(9805, &[], &body))?;

    let mut header = Vec::new();
    p::fixed64(1, 0x01a0_0000_0000_0000, &mut header);
    p::vi(2, 0, &mut header);
    let mut body = Vec::new();
    p::vi(1, p::MODERN_PROTOCOL, &mut body);
    p::vi(7, 20, &mut body);
    p::bin(6, b"english", &mut body);
    io.borrow_mut().send(&p::message(5514, &header, &body))?;

    for _ in 0..16 {
        let frame = io.borrow_mut().recv(deadline)?;
        let inner = p2_bridge_core::steam_ws::unwrap_envelope(&frame);
        let wrapped = p2_bridge_core::protocol::id(&frame).ok() == Some(1);
        for m in &inner {
            if m.emsg == 751 {
                let mut res = 0u64;
                let mut i = 0;
                while i < m.body.len() {
                    let (tag, adv) = (m.body[i] as u64, 1usize);
                    i += adv;
                    let field = (tag >> 3) as u32;
                    let wire = (tag & 7) as u8;
                    if wire == 0 {
                        let mut v = 0u64;
                        let mut shift = 0;
                        while i < m.body.len() {
                            let b = m.body[i];
                            v |= ((b & 0x7f) as u64) << shift;
                            i += 1;
                            if b & 0x80 == 0 {
                                break;
                            }
                            shift += 7;
                        }
                        if field == 1 {
                            res = v;
                        }
                    } else if wire == 2 {
                        let mut ln = 0u64;
                        let mut shift = 0;
                        while i < m.body.len() {
                            let b = m.body[i];
                            ln |= ((b & 0x7f) as u64) << shift;
                            i += 1;
                            if b & 0x80 == 0 {
                                break;
                            }
                            shift += 7;
                        }
                        i += ln as usize;
                    } else if wire == 1 {
                        i += 8;
                    } else if wire == 5 {
                        i += 4;
                    } else {
                        break;
                    }
                }
                event(
                    "official_encrypted_probe",
                    json!({
                        "anonymous": true,
                        "transport": "ws",
                        "host": host,
                        "emsg_1_multi_envelope": wrapped,
                        "inner_messages": inner.len(),
                        "eresult": res,
                        "player_credentials_sent": false,
                        "ps3_connected": false,
                    }),
                );
                return Ok(());
            }
        }
    }
    Err(bad("probe_no_logon_response"))
}
fn probe_encrypted(address: SocketAddr) -> io::Result<()> {
    use p2_bridge_core::protocol as p;
    let deadline = Instant::now() + Duration::from_secs(20);
    let (mut socket, crypto) = channel::connect(address, deadline)?;
    let mut body = Vec::new();
    p::vi(1, p::MODERN_PROTOCOL, &mut body);
    channel::send_frame(
        &mut socket,
        &crypto.encode(&p::message(9805, &[], &body)),
        deadline,
    )?;
    p::vi(7, 20, &mut body);
    p::bin(6, b"english", &mut body);
    let mut header = Vec::new();
    p::fixed64(1, 0x01a0_0000_0000_0000, &mut header);
    p::vi(2, 0, &mut header);
    channel::send_frame(
        &mut socket,
        &crypto.encode(&p::message(5514, &header, &body)),
        deadline,
    )?;
    for _ in 0..16 {
        let frame = channel::read_frame(&mut socket, deadline)?;
        let plain = Zeroizing::new(crypto.decode(&frame)?);
        for message in p::flatten(&plain)? {
            if p::id(&message)? == 751 {
                let (_, h, b) = p::proto(&message)?;
                let result = p::uint(&p::fields(b)?, 1)?.unwrap_or(2);
                event(
                    "official_encrypted_probe",
                    json!({"anonymous":true,"eresult":result,"hmac_verified":true,"player_credentials_sent":false,"ps3_connected":false}),
                );
                channel::send_frame(
                    &mut socket,
                    &crypto.encode(&p::message(706, h, &[])),
                    deadline,
                )?;
                return Ok(());
            }
        }
    }
    Err(bad("probe_no_logon_response"))
}
fn run() -> io::Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("probe") if args.len() == 2 => probe(args[1].parse().map_err(|_| bad("endpoint"))?),
        Some("probe-ws") if args.len() == 2 => probe_ws(&args[1]),
        Some("probe-encrypted") if args.len() == 2 => {
            probe_encrypted(args[1].parse().map_err(|_| bad("endpoint"))?)
        }
        #[cfg(feature = "web-auth")]
        Some("directory") if args.len() == 1 => {
            println!(
                "{}",
                json!(p2_bridge_core::auth::directory()?
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>())
            );
            Ok(())
        }
        #[cfg(feature = "web-auth")]
        Some("directory-ws") if args.len() == 1 => {
            println!("{}", json!(p2_bridge_core::auth::directory_ws()?));
            Ok(())
        }
        #[cfg(feature = "web-auth")]
        Some("authorize") if args.len() == 4 && args[1] == "--qr" => {
            if io::stdout().is_terminal() {
                return Err(bad("authorization_requires_private_output_pipe"));
            }
            let cm = args[3].parse::<SocketAddr>().map_err(|_| bad("cm"))?;
            let auth = p2_bridge_core::auth::authorize(&PathBuf::from(&args[2]), cm)?;

            let out = Zeroizing::new(serde_json::to_vec(&json!({"account_name":auth.account_name,"refresh_token":auth.refresh_token,"cm":auth.cm.to_string()})).map_err(|_| bad("auth_serialize"))?);
            io::stdout().lock().write_all(&out)?;
            io::stdout().lock().write_all(b"\n")?;
            Ok(())
        }
        _ => {
            eprintln!("portal2-gateway directory | directory-ws | probe <CM-IP:port> | probe-ws <ws-host> | authorize --qr <local.svg> <CM-IP:port> | serve [--bind private-IP:port --peer PS3-IP --seconds 600 --sessions 3 (max 86400 / 1000) --search-platform preserve|any --search-distance preserve|worldwide --advertise-platform preserve|default --sync-engine true|false --udp-ports 27017 --udp-upstream <CM-IP:port> --tunnel-ps3 <REMOTE-PS3-IP> --tunnel-port <REMOTE-PS3-PORT> --tunnel-wire <OWN-PORT> --tunnel-peer <PUBLIC-IP:PORT> --tunnel-key <BASE64> (legacy manual path — the GUI pipes the key via stdin auth.tunnel_key; stdin wins) [--tunnel-band FIRST-LAST] [--tunnel-mode console-internet|console-lan|pc-internet]] [--tunnel-stun-advertise IP:PORT]\nAuthorize stdout contains credentials: connect it directly to serve stdin over a local pipe or SSH. Tunnel flags are all-or-nothing. --gameserver-port: public-lobby proxy serving port, default 27050 (top of Valve's published client range); auto-moves to 27016 when the tunnel owns 27050 in the same run.");
            Err(bad("usage"))
        }
    }
}
fn main() {
    if let Err(e) = run() {
        event(
            "fatal",
            json!({"reason":e.to_string(),"kind":format!("{:?}",e.kind())}),
        );
        std::process::exit(1);
    }
}
