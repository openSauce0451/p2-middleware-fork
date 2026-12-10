use std::{
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, Shutdown},
    path::PathBuf,
    thread,
    time::Duration,
};
use serde_json::json;

pub fn dir() -> Option<PathBuf> {
    std::env::var_os("P2_PEER_REGISTRY").map(PathBuf::from)
}

pub fn register(slot: u8, peer: Ipv4Addr, listen_port: u16) -> io::Result<()> {
    let dir = dir().ok_or_else(|| io::Error::other("peer_registry_disabled"))?;
    fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!("peer-{slot}.next"));
    let fin = dir.join(format!("peer-{slot}"));
    fs::write(&tmp, format!("{peer} {listen_port}\n"))?;
    fs::rename(&tmp, &fin)
}

pub fn unregister(slot: u8) {
    if let Some(dir) = dir() {
        let _ = fs::remove_file(dir.join(format!("peer-{slot}")));
        let _ = fs::remove_file(dir.join(format!("peer-{slot}.next")));
    }
}

pub fn lookup(console_ip: Ipv4Addr) -> Option<SocketAddr> {
    let dir = dir()?;
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with("peer-")
            || entry.file_name().to_string_lossy().ends_with(".next")
        {
            continue;
        }
        let Ok(mut file) = fs::File::open(entry.path()) else {
            continue;
        };
        let mut text = String::new();

        if std::io::Read::by_ref(&mut file)
            .take(256)
            .read_to_string(&mut text)
            .is_err()
        {
            continue;
        }
        let mut parts = text.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some(ip), Some(port))
                if ip == console_ip.to_string()
                    && matches!(port.parse::<u16>(), Ok(p) if p != 0) =>
            {

                return Some(SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    port.parse().unwrap(),
                ));
            }
            _ => continue,
        }
    }
    None
}

pub fn dispatch(mut console: TcpStream, target: SocketAddr) -> bool {
    let Ok(mut sibling) = TcpStream::connect_timeout(&target, Duration::from_secs(5)) else {
        return false;
    };
    let _ = console.set_nodelay(true);
    let _ = sibling.set_nodelay(true);

    let Ok(mut console_write) = console.try_clone() else { return false };
    let Ok(mut sibling_read) = sibling.try_clone() else { return false };

    thread::spawn(move || {
        let result = pump(&mut console, &mut sibling);
        crate::gateway::event(
            "splice_pump_end",
            json!({
                "direction": "console_to_sibling",
                "result": match &result {
                    Ok(()) => "eof".to_string(),
                    Err(e) => e.to_string(),
                },
            }),
        );
        let _ = console.shutdown(Shutdown::Both);
        let _ = sibling.shutdown(Shutdown::Both);
    });

    thread::spawn(move || {
        let result = pump(&mut sibling_read, &mut console_write);
        crate::gateway::event(
            "splice_pump_end",
            json!({
                "direction": "sibling_to_console",
                "result": match &result {
                    Ok(()) => "eof".to_string(),
                    Err(e) => e.to_string(),
                },
            }),
        );
        let _ = console_write.shutdown(Shutdown::Both);
        let _ = sibling_read.shutdown(Shutdown::Both);
    });
    true
}

fn pump(from: &mut TcpStream, to: &mut TcpStream) -> io::Result<()> {
    let mut buf = [0u8; 16384];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        to.write_all(&buf[..n])?;
    }
}

pub fn demand_path() -> Option<PathBuf> {
    dir().map(|d| d.join("demand-27017"))
}

pub fn spawn_fallback(_own_port: u16) {
    thread::spawn(move || 'outer: loop {
        let listener = match TcpListener::bind(("0.0.0.0", 27017)) {
            Ok(l) => {
                crate::gateway::event(
                    "fallback_27017_armed",
                    json!({"note": "non-primary instance serving the consoles' hard-coded port"}),
                );
                l
            }

            Err(e) => {
                crate::gateway::event(
                    "fallback_27017_not_armed",
                    json!({"error": e.to_string(), "note": "will retry until the port frees"}),
                );

                loop {
                    thread::sleep(Duration::from_secs(2));
                    match TcpListener::bind(("0.0.0.0", 27017)) {
                        Ok(l) => {
                            crate::gateway::event(
                                "fallback_27017_armed",
                                json!({"note": "27017 freed; dispatch-only listener armed"}),
                            );
                            break l;
                        }
                        Err(_) => continue,
                    }
                }
            }
        };
        let _ = listener.set_nonblocking(true);
        loop {

            if let Some(path) = demand_path() {
                if path.exists() {
                    crate::gateway::event(
                        "fallback_27017_releasing",
                        json!({"note": "primary demanded handover; freeing 27017"}),
                    );
                    break;
                }
            }
            match listener.accept() {
                Ok((s, addr)) => {
                    if let std::net::IpAddr::V4(src) = addr.ip() {
                        if let Some(target) = lookup(src) {
                            let spliced = dispatch(s, target);
                            crate::gateway::event(
                                "console_dispatched_to_sibling",
                                json!({
                                    "source": addr.to_string(),
                                    "target": target.to_string(),
                                    "spliced": spliced,
                                    "via": "fallback_27017",
                                }),
                            );
                        } else {

                            crate::gateway::event(
                                "console_dispatch_lookup_miss",
                                json!({
                                    "source": addr.to_string(),
                                    "via": "fallback_27017",
                                }),
                            );
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(200));
                }
                Err(_) => return,
            }
        }

        thread::sleep(Duration::from_secs(3));
        let reclaimed = TcpListener::bind(("0.0.0.0", 27017)).is_err();
        crate::gateway::event(
            "fallback_27017_rearm_check",
            json!({"primary_reclaimed": reclaimed}),
        );
        if reclaimed {
            return;
        }
        continue 'outer;
    });
}
