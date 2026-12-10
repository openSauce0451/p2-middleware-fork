use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::io;
use std::net::Ipv4Addr;

pub enum StunKind {
    BindingRequest,

    Other(u16),
    NotStun,
}

pub const ATTR_MAPPED: u16 = 0x0001;
pub const ATTR_XOR_MAPPED: u16 = 0x0020;
pub const ATTR_RELAYED: u16 = 0x0016;
pub const ATTR_LIFETIME: u16 = 0x000D;

pub const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

pub(crate) fn stun_attr(data: &[u8], want: u16) -> Option<(usize, usize)> {
    if data.len() < 20 { return None; }
    let mut off = 20;
    while off + 4 <= data.len() {
        let at = u16::from_be_bytes([data[off], data[off + 1]]);
        let alen = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        if off + 4 + alen > data.len() { return None; }
        if at == want { return Some((off, 4 + alen)); }
        off += 4 + ((alen + 3) & !3);
    }
    None
}

fn push_attr(m: &mut Vec<u8>, ty: u16, val: &[u8]) {
    m.extend_from_slice(&ty.to_be_bytes());
    m.extend_from_slice(&(val.len() as u16).to_be_bytes());
    m.extend_from_slice(val);
    while m.len() % 4 != 0 { m.push(0); }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn plain_addr(addr: &SocketAddrV4) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[1] = 0x01;
    out[2..4].copy_from_slice(&addr.port().to_be_bytes());
    out[4..8].copy_from_slice(&addr.ip().octets());
    out
}

fn find_attr<'a>(req: &'a [u8], want: u16) -> Option<&'a [u8]> {
    let mut i = 20usize;
    while i + 4 <= req.len() {
        let ty = u16::from_be_bytes([req[i], req[i + 1]]);
        let alen = u16::from_be_bytes([req[i + 2], req[i + 3]]) as usize;
        let v0 = i + 4;
        if alen > req.len().saturating_sub(v0) {
            return None;
        }
        if ty == want {
            return Some(&req[v0..v0 + alen]);
        }
        i = v0 + alen;

    }
    None
}

pub fn build_allocate_success(
    req: &[u8],
    mapped: SocketAddrV4,
    relayed: SocketAddrV4,
) -> Option<Vec<u8>> {
    if req.len() < 36 { return None; }
    let mut txid = [0u8; 16];
    txid.copy_from_slice(&req[4..20]);

    let username = find_attr(req, 0x0006);

    let mut m = Vec::with_capacity(96);
    m.extend_from_slice(&0x0103u16.to_be_bytes());
    m.extend_from_slice(&[0, 0]);
    m.extend_from_slice(&txid);
    push_attr(&mut m, 0x0012, &plain_addr(&relayed));
    push_attr(&mut m, 0x0001, &plain_addr(&mapped));
    push_attr(&mut m, 0x000D, &3600u32.to_be_bytes());
    if let Some(user) = username {
        push_attr(&mut m, 0x0006, user);
    }
    push_attr(&mut m, 0x000F, &[0x72, 0xc6, 0x4b, 0xc6]);

    let len = (m.len() - 20) as u16;
    m[2..4].copy_from_slice(&len.to_be_bytes());
    Some(m)
}

pub fn stun_classify(buf: &[u8]) -> StunKind {
    if buf.len() < 20 {
        return StunKind::NotStun;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;

    if msg_type & 0xC000 != 0 {
        return StunKind::NotStun;
    }

    if 20 + msg_len != buf.len() {
        return StunKind::NotStun;
    }
    if msg_type == 0x0001 {
        StunKind::BindingRequest
    } else {

        StunKind::Other(msg_type)
    }
}

pub fn build_modern_binding_request() -> (Vec<u8>, [u8; 12]) {
    let mut txid = [0u8; 12];
    for b in txid.iter_mut() {

        *b ^= (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u8)
            .unwrap_or(0))
            ^ (*b as u8);
    }
    let mut req = Vec::with_capacity(20);
    req.extend_from_slice(&0x0001u16.to_be_bytes());
    req.extend_from_slice(&0u16.to_be_bytes());
    req.extend_from_slice(&STUN_MAGIC_COOKIE);
    req.extend_from_slice(&txid);
    (req, txid)
}

pub fn parse_modern_binding_success(payload: &[u8]) -> Option<SocketAddr> {
    if payload.len() < 20 || payload[0..2] != 0x0101u16.to_be_bytes() {
        return None;
    }
    if payload[4..8] != STUN_MAGIC_COOKIE {
        return None;
    }
    let (off, alen) = stun_attr(payload, ATTR_XOR_MAPPED)?;
    if alen < 8 {
        return None;
    }

    if payload[off + 5] != 0x01 {
        return None;
    }
    let xport = u16::from_be_bytes([payload[off + 6], payload[off + 7]]);
    let port = xport ^ 0x2112;
    let mut ip = [0u8; 4];
    for i in 0..4 {
        ip[i] = payload[off + 8 + i] ^ STUN_MAGIC_COOKIE[i];
    }
    Some(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(ip),
        port,
    )))
}

pub fn send_stun_response_advertised(
    socket: &UdpSocket,
    from: SocketAddr,
    req: &[u8],
    advertise: SocketAddr,
) -> io::Result<Vec<u8>> {
    let resp = build_stun_response(req, advertise)?;
    socket.send_to(&resp, from)?;
    Ok(resp)
}

fn build_stun_response(
    req: &[u8],
    advertise: SocketAddr,
) -> io::Result<Vec<u8>> {
    let rfc5389 = req[4..8] == STUN_MAGIC_COOKIE;
    let mut resp: Vec<u8> = Vec::with_capacity(56);

    resp.extend_from_slice(&0x0101u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    if rfc5389 {
        resp.extend_from_slice(&STUN_MAGIC_COOKIE);
        resp.extend_from_slice(&req[4..20]);
    } else {
        resp.extend_from_slice(&req[4..20]);
    }

    let (attr_type, xor): (u16, bool) = if rfc5389 {
        (ATTR_XOR_MAPPED, true)
    } else {
        (ATTR_MAPPED, false)
    };
    resp.extend_from_slice(&attr_type.to_be_bytes());
    resp.extend_from_slice(&8u16.to_be_bytes());
    resp.push(0);
    resp.push(0x01);
    let port = advertise.port();
    resp.extend_from_slice(&(if xor { port ^ 0x2112 } else { port }).to_be_bytes());
    match advertise.ip() {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            if xor {
                for i in 0..4 { resp.push(o[i] ^ STUN_MAGIC_COOKIE[i]); }
            } else {
                resp.extend_from_slice(&o);
            }
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "stun_v6_unsupported")),
    }

    let attr_bytes = resp.len() - 20;
    resp[2] = (attr_bytes >> 8) as u8;
    resp[3] = attr_bytes as u8;
    Ok(resp)
}
