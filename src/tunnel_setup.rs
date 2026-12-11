use std::{
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

pub const STATE: &str = "/run/p2-middleware-tunnel.alias";

pub const STEAM_STATE: &str = "/run/p2-middleware-steambypass.route";

#[cfg(target_os = "linux")]
pub const TPROXY_STATE: &str = "/run/p2-middleware-tproxy.divert";
#[cfg(target_os = "linux")]
const TPROXY_MARK: &str = "0x1";
#[cfg(target_os = "linux")]
const TPROXY_TABLE: &str = "100";

#[cfg(target_os = "linux")]
pub const STEAM_CM_PREFIX: &str = "162.254.192.0/19";

#[cfg(target_os = "linux")]
pub fn steam_bypass_active() -> bool {
    Command::new("ip")
    .args(["route", "show", "exact", STEAM_CM_PREFIX])
    .output()
    .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
    .unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub fn ensure_steam_bypass(router: &str, iface: &str) -> Result<bool, &'static str> {
    if !privileged() {
        return Err("steam_bypass_requires_root");
    }
    if steam_bypass_active() {
        return Ok(false);
    }
    ip(&["route", "add", STEAM_CM_PREFIX, "via", router, "dev", iface])
    .map_err(|_| "steam_bypass_create")?;

    let mut file = fs::OpenOptions::new()
    .write(true)
    .create(true)
    .truncate(true)
    .open(STEAM_STATE)
    .map_err(|_| "steam_bypass_journal")?;
    writeln!(file, "{router} {iface}").map_err(|_| "steam_bypass_journal")?;
    Ok(true)
}

#[cfg(target_os = "linux")]
pub fn remove_steam_bypass() {
    let Ok(line) = fs::read_to_string(STEAM_STATE) else {
        return;
    };
    let _ = fs::remove_file(STEAM_STATE);
    let mut parts = line.split_whitespace();
    let (Some(router), Some(iface)) = (parts.next(), parts.next()) else {
        return;
    };

    let _ = ip(&["route", "del", STEAM_CM_PREFIX, "via", router, "dev", iface]);
}

#[cfg(target_os = "linux")]
pub const UFS_REDIRECT_STATE: &str = "/run/p2-middleware-ufsredirect.rule";

#[cfg(target_os = "linux")]
fn ufs_redirect_rule_exists() -> bool {
    let out = Command::new("iptables")
    .args(["-t", "nat", "-S", "PREROUTING"])
    .output()
    .map(|o| {
        String::from_utf8_lossy(&o.stdout)
        .lines()
        .any(|l| l.contains("REDIRECT") && l.contains("--dport 27056"))
    })
    .unwrap_or(false);
    out
}

#[cfg(target_os = "linux")]
pub fn ensure_ufs_redirect() -> Result<bool, &'static str> {
    if !privileged() {
        return Err("ufs_redirect_requires_root");
    }
    if ufs_redirect_rule_exists() {
        return Ok(false);
    }
    iptables(&[
        "-t", "nat", "-A", "PREROUTING",
        "-p", "tcp",
        "--dport", "27056",
        "-j", "REDIRECT", "--to-ports", "27056",
    ])
    .map_err(|_| "ufs_redirect_create")?;
    let mut file = fs::OpenOptions::new()
    .write(true)
    .create(true)
    .truncate(true)
    .open(UFS_REDIRECT_STATE)
    .map_err(|_| "ufs_redirect_journal")?;
    writeln!(file, "dport 27056").map_err(|_| "ufs_redirect_journal")?;
    Ok(true)
}

#[cfg(target_os = "linux")]
pub fn remove_ufs_redirect() {
    let Ok(_line) = fs::read_to_string(UFS_REDIRECT_STATE) else {
        return;
    };
    let _ = fs::remove_file(UFS_REDIRECT_STATE);
    let _ = iptables(&[
        "-t", "nat", "-D", "PREROUTING",
        "-p", "tcp",
        "--dport", "27056",
        "-j", "REDIRECT", "--to-ports", "27056",
    ]);
}

#[cfg(target_os = "linux")]
pub fn ufs_redirect_active() -> bool {
    ufs_redirect_rule_exists()
}

fn privileged() -> bool {
    fs::read_to_string("/proc/self/status").ok().and_then(|s| {
        s.lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|r| r.parse::<u32>().ok())
    }) == Some(0)
}

fn ip(args: &[&str]) -> io::Result<()> {
    let out = Command::new("ip").args(args).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "ip {}: {}",
            args.join(" "),
                                     String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(target_os = "linux")]
fn iptables(args: &[&str]) -> io::Result<()> {
    let out = Command::new("iptables").args(args).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "iptables {}: {}",
            args.join(" "),
                                     String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(target_os = "linux")]
fn tproxy_rule_exists(rule: &[&str]) -> bool {
    let mut args: Vec<&str> = vec!["-t", "mangle", "-C", "PREROUTING"];
    args.extend_from_slice(rule);
    Command::new("iptables")
    .args(&args)
    .output()
    .map(|o| o.status.success())
    .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn tproxy_iprule_exists() -> bool {
    Command::new("ip")
    .args(["rule", "show"])
    .output()
    .map(|o| {
        String::from_utf8_lossy(&o.stdout)
        .lines()
        .any(|l| l.contains("fwmark") && l.contains(TPROXY_MARK) && l.contains("lookup")
        && l.contains(TPROXY_TABLE))
    })
    .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn tproxy_route_exists() -> bool {
    Command::new("ip")
    .args(["route", "show", "table", TPROXY_TABLE])
    .output()
    .map(|o| {
        let stdout = String::from_utf8_lossy(&o.stdout);
        stdout.contains("local default") || stdout.contains("local 0.0.0.0/0")
    })
    .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn iface_holds_alias(alias: Ipv4Addr, iface: Option<&str>) -> bool {
    let mut args: Vec<String> = vec!["addr".into(), "show".into()];
    if let Some(dev) = iface {
        args.push(dev.to_string());
    }
    let out = Command::new("ip").args(&args).output().ok();
    match out {
        Some(o) if o.status.success() => {
            let needle = format!("{alias}/32");
            String::from_utf8_lossy(&o.stdout)
            .lines()
            .any(|l| l.trim().contains(&needle))
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
pub fn ensure_tproxy_divert(
    alias: Ipv4Addr,
    iface: &str,
    port: u16,
) -> Result<(), &'static str> {
    use p2_bridge_core::gateway::event;
    use serde_json::json;

    if !privileged() {
        return Err("tproxy_requires_root");
    }

    if !iface_holds_alias(alias, None) {
        event("tunnel_divert_blocked", json!({
            "reason": "alias_not_assigned",
            "alias": alias.to_string(),
        }));
        return Err("tproxy_alias_not_assigned");
    }

    let dst = alias.to_string();
    let on_port = port.to_string();

    let rule: Vec<&str> = vec![
        "-p", "udp", "-d", &dst,
        "-j", "TPROXY", "--on-port", &on_port, "--tproxy-mark", TPROXY_MARK,
    ];

    if !tproxy_rule_exists(&rule) {
        let mut args: Vec<&str> = vec!["-t", "mangle", "-A", "PREROUTING"];
        args.extend_from_slice(&rule);
        iptables(&args).map_err(|_| "tproxy_rule_create")?;
    }

    let stale: Vec<String> = ["-i".to_string(), iface.to_string()]
    .into_iter()
    .chain(rule.iter().map(|s| s.to_string()))
    .collect();
    let mut del: Vec<String> =
    vec!["-t".into(), "mangle".into(), "-D".into(), "PREROUTING".into()];
    del.extend(stale);
    let refs: Vec<&str> = del.iter().map(|s| s.as_str()).collect();
    if iptables(&refs).is_ok() {
        event("tunnel_divert_fossil_swept", json!({
            "iface": iface,
            "alias": alias.to_string(),
        }));
    }

    if !tproxy_iprule_exists() {
        ip(&["rule", "add", "fwmark", TPROXY_MARK, "lookup", TPROXY_TABLE,
           "priority", "100"])
        .map_err(|_| "tproxy_rule_route_create")?;
    }

    if !tproxy_route_exists() {
        ip(&["route", "replace", "local", "0.0.0.0/0", "dev", "lo",
           "table", TPROXY_TABLE])
        .map_err(|_| "tproxy_local_route_create")?;
    }

    let live = Command::new("iptables")
    .args(["-t", "mangle", "-S", "PREROUTING"])
    .output()
    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    .unwrap_or_default();
    event("tunnel_divert_ready", json!({
        "alias": alias.to_string(),
                                       "catch_all_port": port,
                                       "rules": live.lines()
                                       .filter(|l| l.contains("TPROXY"))
                                       .collect::<Vec<_>>(),
                                       "alias_assigned": true,
    }));

    let mut file = fs::OpenOptions::new()
    .write(true)
    .create(true)
    .truncate(true)
    .open(TPROXY_STATE)
    .map_err(|_| "tproxy_journal")?;
    writeln!(file, "{alias} {iface} {port}").map_err(|_| "tproxy_journal")?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn remove_journalled_tproxy() {
    let Ok(line) = fs::read_to_string(TPROXY_STATE) else {
        return;
    };
    let _ = fs::remove_file(TPROXY_STATE);
    let mut parts = line.split_whitespace();
    let (Some(alias), Some(iface), Some(port)) =
    (parts.next(), parts.next(), parts.next())
    else {
        return;
    };
    let Ok(alias_ip) = alias.parse::<Ipv4Addr>() else {
        return;
    };
    let _dst = alias_ip.to_string();

    let base: Vec<String> = vec![
        "-p".into(), "udp".into(), "-d".into(), alias.into(),
        "-j".into(), "TPROXY".into(),
        "--on-port".into(), port.into(),
        "--tproxy-mark".into(), TPROXY_MARK.into(),
    ];
    let with_i = {
        let mut r = vec!["-i".to_string(), iface.to_string()];
        r.extend(base.iter().cloned());
        r
    };
    for rule in [with_i, base] {
        let mut args: Vec<String> = vec![
            "-t".into(), "mangle".into(), "-D".into(), "PREROUTING".into(),
        ];
        args.extend(rule);
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let _ = iptables(&refs);
    }
    let _ = ip(&["rule", "del", "fwmark", TPROXY_MARK, "lookup", TPROXY_TABLE]);
    let _ = ip(&["route", "del", "local", "0.0.0.0/0", "dev", "lo",
               "table", TPROXY_TABLE]);
}

#[cfg(target_os = "linux")]
pub fn tproxy_divert_active() -> bool {
    let args: Vec<&str> = vec!["-t", "mangle", "-S", "PREROUTING"];
    let listing = Command::new("iptables")
    .args(&args)
    .output()
    .ok()
    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    .unwrap_or_default();
    listing.contains("TPROXY") && tproxy_iprule_exists() && tproxy_route_exists()
}

pub fn ensure_alias(remote: Ipv4Addr, iface: &str) -> Result<(), &'static str> {
    if !privileged() {
        return Err("tunnel_alias_requires_root");
    }
    let cidr = format!("{remote}/32");
    ip(&["addr", "replace", &cidr, "dev", iface]).map_err(|_| "tunnel_alias_create")?;
    let mut file = fs::OpenOptions::new()
    .write(true)
    .create(true)
    .truncate(true)
    .open(STATE)
    .map_err(|_| "tunnel_alias_journal")?;
    writeln!(file, "{remote} {iface}").map_err(|_| "tunnel_alias_journal")?;
    Ok(())
}

pub fn remove_journalled() {
    let Ok(line) = fs::read_to_string(STATE) else {
        return;
    };
    let _ = fs::remove_file(STATE);
    let mut parts = line.split_whitespace();
    let (Some(remote), Some(iface)) = (parts.next(), parts.next()) else {
        return;
    };
    let Ok(remote) = remote.parse::<Ipv4Addr>() else {
        return;
    };

    let _ = ip(&["addr", "del", &format!("{remote}/32"), "dev", iface]);
}

#[allow(dead_code)]
pub fn journalled_age() -> Option<u64> {
    let meta = fs::metadata(STATE).ok()?;
    let modified = meta.modified().ok()?;
    Some(modified.duration_since(UNIX_EPOCH).ok()?.as_secs())
}

#[allow(dead_code)]
pub fn debug_stamp() -> u64 {
    SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}
