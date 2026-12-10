use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use std::{io, net::Ipv4Addr, path::PathBuf};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub ps3_ip: String,
    pub pc_ip: String,
    pub router_ip: String,
    pub prefix_len: u8,
    pub crossplay: bool,

    #[serde(skip_serializing)]
    pub sync_engine: bool,
    pub tunnel: Option<TunnelSettings>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            ps3_ip: String::new(),
            pc_ip: String::new(),
            router_ip: String::new(),
            prefix_len: 24,
            crossplay: true,
            sync_engine: false,
            tunnel: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortBand {

    pub first: u16,

    pub last: u16,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunnelSettings {

    pub remote_ps3: String,

    pub remote_port: u16,

    pub wire_port: u16,

    pub wire_peer: String,

    pub key: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_band: Option<PortBand>,
    #[serde(default)]
    pub catch_all_port: Option<u16>,

    #[serde(default)]
    pub advertised_port: Option<u16>,

    #[serde(default)]
    pub stun_advertise: Option<String>,
}
impl Default for TunnelSettings {
    fn default() -> Self {
        Self {
            remote_ps3: String::new(),
            remote_port: 0,
            wire_port: 27050,
            wire_peer: String::new(),
            key: String::new(),
            port_band: None,
            catch_all_port: None,
            advertised_port: None,
            stun_advertise: None,
        }
    }
}

pub struct StunSettings {
    pub enabled: bool,
    pub probe_ports: Vec<u16>,

    pub relay_allocations: bool,
}

pub struct NetworkPlan {
    pub ps3: Ipv4Addr,
    pub pc: Ipv4Addr,
    pub router: Ipv4Addr,
}

pub struct TunnelPlan {
    pub remote_ps3: Ipv4Addr,
    pub remote_port: u16,
    pub wire_port: u16,
    pub wire_peer: std::net::SocketAddr,
    pub key: [u8; 32],

    pub port_band: Option<(u16, u16)>,
    pub catch_all_port: Option<u16>,
    pub advertised_port: Option<u16>,
}
impl Settings {
    pub fn validate(&self) -> Result<NetworkPlan, &'static str> {

        let parse = |s: &str| {
            s.trim()
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| ip.is_private())
        };
        let ps3 = parse(&self.ps3_ip).ok_or("Enter the PS3's private IPv4 address.")?;
        let pc = parse(&self.pc_ip).ok_or("Select this PC's private IPv4 address.")?;
        let router = parse(&self.router_ip).ok_or("Enter your router's private IPv4 address.")?;
        if ps3 == pc || ps3 == router || pc == router {
            return Err("PS3, PC and router must have different addresses.");
        }
        if !(8..=30).contains(&self.prefix_len) {
            return Err("Use a LAN prefix between 8 and 30.");
        }
        let mask = u32::MAX << (32 - self.prefix_len);
        let subnet = u32::from(pc) & mask;
        for ip in [ps3, pc, router] {
            let n = u32::from(ip);
            if n & mask != subnet {
                return Err("PS3, PC and router must be on the same subnet.");
            }
            if n & !mask == 0 || n & !mask == !mask {
                return Err("Use a device address, not the subnet or broadcast address.");
            }
        }
        Ok(NetworkPlan { ps3, pc, router })
    }

    pub fn tunnel_plan(&self) -> Result<TunnelPlan, &'static str> {
        let t = self.tunnel.as_ref().ok_or("No tunnel settings.")?;
        let remote_ps3 = t
            .remote_ps3
            .trim()
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| ip.is_private())
            .ok_or("Enter the other PS3's private IPv4 address.")?;
        if !(1..=65535).contains(&t.remote_port) {
            return Err("Enter the other PS3's game port.");
        }
        let wire_port = if t.wire_port == 0 { 27050 } else { t.wire_port };
        if !(1024..=65535).contains(&wire_port) {
            return Err("Use a tunnel port between 1024 and 65535.");
        }

        let wire_peer = t
            .wire_peer
            .trim()
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "Enter the other PC's public address as ip:port.")?;
        match wire_peer.ip() {
            std::net::IpAddr::V4(ip)
                if !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() => {}
            _ => return Err("The tunnel peer must be the other PC's public IPv4."),
        }
        if wire_peer.port() == 0 {
            return Err("The tunnel peer needs a port.");
        }

        let mask = u32::MAX << (32 - self.prefix_len.min(31));
        let own_net = self
            .pc_ip
            .trim()
            .parse::<Ipv4Addr>()
            .map(|ip| u32::from(ip) & mask)
            .unwrap_or(0);
        if u32::from(remote_ps3) & mask == own_net {
            return Err("The remote PS3 address is on this LAN; check which PS3 is which.");
        }
        let key = STANDARD
            .decode(t.key.trim())
            .map_err(|_| "The tunnel key must be base64.")?;
        if key.len() != 32 {
            return Err("The tunnel key must be 32 bytes of base64.");
        }
        let mut material = [0u8; 32];
        material.copy_from_slice(&key);

        let port_band = match &t.port_band {
            None => None,
            Some(band) => {
                let (first, last) = (band.first, band.last);
                if first == 0 || last == 0 {
                    return Err("Port band endpoints must be between 1 and 65535.");
                }
                if first > last {
                    return Err("Port band: first must not exceed last.");
                }
                let span = u32::from(last) - u32::from(first) + 1;
                if span > 512 {
                    return Err("Port band may span at most 512 ports.");
                }

                if first < 1024 {
                    return Err("Port band ports must be 1024 or higher.");
                }
                Some((first, last))
            }
        };
        let catch_all_port = t.catch_all_port.or(Some(27051));
        let advertised_port = t.advertised_port.filter(|p| (1..=65535).contains(p));

        Ok(TunnelPlan {
            remote_ps3,
            remote_port: t.remote_port,
            wire_port,
            wire_peer,
            key: material,
            port_band,
            catch_all_port,
            advertised_port,
        })
    }

    #[cfg(windows)]
    pub fn path() -> io::Result<PathBuf> {

        if let Some(p) = std::env::var_os("P2_MIDDLEWARE_SETTINGS") {
            if !p.is_empty() {
                return Ok(PathBuf::from(p));
            }
        }
        std::env::var_os("LOCALAPPDATA")
            .map(|p| PathBuf::from(p).join("P2Middleware/settings.toml"))
            .ok_or_else(|| io::Error::other("Windows local application folder is unavailable"))
    }
    #[cfg(not(windows))]
    pub fn path() -> io::Result<PathBuf> {

        if let Some(p) = std::env::var_os("P2_MIDDLEWARE_SETTINGS") {
            if !p.is_empty() {
                return Ok(PathBuf::from(p));
            }
        }
        let home: PathBuf = {
            let sudo_home = || {
                if nix::unistd::Uid::effective().is_root() {
                    std::env::var_os("SUDO_USER").and_then(|u| {

                        let p = PathBuf::from("/home").join(&u).join(".config");
                        p.exists().then_some(p)
                    })
                } else {
                    None
                }
            };
            match std::env::var_os("XDG_CONFIG_HOME") {
                Some(x) => PathBuf::from(x),
                None => sudo_home()
                    .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
                    .ok_or_else(|| {
                        io::Error::other("Could not locate a configuration directory")
                    })?,
            }
        };
        Ok(home.join("p2-middleware/settings.toml"))
    }
    pub fn load() -> io::Result<Self> {
        let p = Self::path()?;
        let loaded = match std::fs::read_to_string(p) {
            Ok(text) if text.len() <= 8192 => toml::from_str::<Self>(&text).map_err(|_| {
                io::Error::other("Saved settings are invalid. Review and save new settings.")
            }),
            Ok(_) => Err(io::Error::other("Saved settings are too large.")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(_) => Err(io::Error::other("Could not read saved settings.")),
        }?;

        let mut s = loaded;
        s.sync_engine = false;
        Ok(s)
    }
    pub fn save(&self) -> io::Result<()> {
        self.validate().map_err(io::Error::other)?;

        if self.tunnel.is_some() {
            self.tunnel_plan().map_err(io::Error::other)?;
        }
        let path = Self::path()?;
        std::fs::create_dir_all(path.parent().unwrap())?;
        let text = toml::to_string_pretty(self)
            .map_err(|_| io::Error::other("Could not encode settings"))?;
        write_settings_resilient(&path, &text)?;

        crate::pairing_app::publish_current_settings(self.clone());
        Ok(())
    }

    pub fn save_ignoring_invalid_tunnel(&self) -> io::Result<()> {
        self.validate().map_err(io::Error::other)?;
        if let Err(e) = self.tunnel_plan() {

            if self.tunnel.is_some() {
                eprintln!(
                    "[settings] WARNING: existing [tunnel] section is invalid ({e}) — \
                     kept unchanged; pair again to replace it."
                );
            }
        }
        let path = Self::path()?;
        std::fs::create_dir_all(path.parent().unwrap())?;
        let text = toml::to_string_pretty(self)
            .map_err(|_| io::Error::other("Could not encode settings"))?;
        write_settings_resilient(&path, &text)?;

        crate::pairing_app::publish_current_settings(self.clone());
        Ok(())
    }
}

pub(crate) fn write_settings_resilient(path: &std::path::Path, text: &str) -> io::Result<()> {
    match std::fs::write(path, text) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            let tmp = path.with_extension("toml.new");
            std::fs::write(&tmp, text)?;
            std::fs::rename(&tmp, path).map_err(|e2| {
                io::Error::other(format!(
                    "{e}; replacing the old (possibly root-owned) file failed: {e2}"
                ))
            })
        }
        Err(e) => Err(e),
    }
}
