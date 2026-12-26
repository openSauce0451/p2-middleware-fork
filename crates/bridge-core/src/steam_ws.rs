use crate::bad;
use rand::RngCore;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

fn ws_tap_enabled() -> bool {
    matches!(
        std::env::var("P2M_WS_TAP").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("on") | Ok("ON")
    )
}

fn ws_tap_emit(name: &str, mut fields: serde_json::Map<String, serde_json::Value>) {
    fields.insert("event".into(), serde_json::json!(name));
    fields.remove("event");
    crate::gateway::event(name, serde_json::Value::Object(fields));
}

fn ws_tap_payload_fields(payload: &[u8], limit: usize) -> serde_json::Map<String, serde_json::Value> {
    let head: String = crate::stun::hex(&payload[..payload.len().min(16)]);
    let tail: String = payload
        .len()
        .checked_sub(16)
        .map(|s| crate::stun::hex(&payload[s..]))
        .unwrap_or_default();
    let full = std::env::var_os("P2_FULL_HEX").is_some();
    let mut m = serde_json::Map::new();
    m.insert("bytes".into(), serde_json::json!(payload.len()));
    m.insert("head16_hex".into(), serde_json::json!(head));
    m.insert("tail16_hex".into(), serde_json::json!(tail));
    if full {
        m.insert(
            "payload_hex".into(),
            serde_json::json!(crate::stun::hex(&payload[..payload.len().min(limit)])),
        );
        m.insert("payload_truncated".into(), serde_json::json!(payload.len() > limit));
    }
    m
}

fn ws_tap_frame(direction: &str, payload: &[u8], unwrapped: Option<(bool, usize)>) {
    if !ws_tap_enabled() {
        return;
    }
    let mut m = ws_tap_payload_fields(payload, 4096);
    m.insert("direction".into(), serde_json::json!(direction));
    if let Some((multi, inner)) = unwrapped {
        m.insert("emsg_1_multi".into(), serde_json::json!(multi));
        m.insert("inner_messages".into(), serde_json::json!(inner));
    }
    if let Some(emsg) = frame_emsg(payload) {
        m.insert("emsg".into(), serde_json::json!(emsg));
    }
    ws_tap_emit("ws_tap_frame", m);
}

fn ws_tap_inner(msg: &InnerMessage) {
    if !ws_tap_enabled() {
        return;
    }
    let mut m = serde_json::Map::new();
    m.insert("emsg".into(), serde_json::json!(msg.emsg));
    m.insert("header_len".into(), serde_json::json!(msg.header.len()));
    m.insert("body_len".into(), serde_json::json!(msg.body.len()));
    let full = std::env::var_os("P2_FULL_HEX").is_some();
    if full {
        m.insert("header_hex".into(), serde_json::json!(crate::stun::hex(&msg.header)));
        m.insert("body_hex".into(), serde_json::json!(crate::stun::hex(&msg.body)));
    }
    ws_tap_emit("ws_tap_inner", m);
}

fn ws_tap_upgrade(status_line: &str) {
    if !ws_tap_enabled() {
        return;
    }
    let mut m = serde_json::Map::new();
    m.insert("status_line".into(), serde_json::json!(status_line));
    ws_tap_emit("ws_tap_upgrade", m);
}


fn ws_tap_control(opcode: u8, payload_len: usize) {
    if !ws_tap_enabled() {
        return;
    }
    let mut m = serde_json::Map::new();
    m.insert("opcode".into(), serde_json::json!(opcode));
    m.insert("payload_len".into(), serde_json::json!(payload_len));
    ws_tap_emit("ws_tap_control", m);
}

fn frame_emsg(payload: &[u8]) -> Option<u32> {
    if payload.len() < 4 {
        return None;
    }
    let raw = u32::from_le_bytes(payload[0..4].try_into().ok()?);
    Some(raw & 0x7fff_ffff)
}

pub struct WsChannel {
    stream: native_tls::TlsStream<TcpStream>,
    read_buf: Vec<u8>,
    read_pos: usize,
    last_send: Instant,
}

impl WsChannel {
    pub fn connect(host: &str, port: u16, deadline: Instant) -> io::Result<Self> {
        let addr = resolve(host, port)?;
        let tcp = TcpStream::connect_timeout(&addr, remaining(deadline)?)?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(10)))?;

        let connector = native_tls::TlsConnector::new()
            .map_err(|e| io::Error::other(format!("tls_init: {e}")))?;
        let tls = connector
            .connect(host, tcp)
            .map_err(|e| io::Error::other(format!("tls_connect: {e}")))?;

        let mut ch = WsChannel {
            stream: tls,
            read_buf: Vec::new(),
            read_pos: 0,
            last_send: Instant::now(),
        };
        ch.upgrade(host, port, deadline)?;
        ch.set_short_read_timeout()?;
        Ok(ch)
    }

    fn set_short_read_timeout(&mut self) -> io::Result<()> {
        self.stream
            .get_mut()
            .set_read_timeout(Some(Duration::from_millis(50)))
    }

    fn upgrade(&mut self, host: &str, port: u16, deadline: Instant) -> io::Result<()> {
        let mut key_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut key_bytes);
        let key = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(&key_bytes)
        };

        let host_header = if port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let req = format!(
            "GET /cmsocket/ HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             User-Agent: Valve/Steam HTTP Client 1.0\r\n\r\n"
        );
        self.stream
            .write_all(req.as_bytes())
            .map_err(|e| bad_io("ws_http_write", e))?;
        self.stream.flush().map_err(|e| bad_io("ws_http_flush", e))?;

        let mut hdr = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if Instant::now() >= deadline {
                return Err(bad("ws_upgrade_timeout"));
            }
            match self.stream.read(&mut byte) {
                Ok(0) => return Err(bad("ws_upgrade_eof")),
                Ok(_) => hdr.push(byte[0]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(bad_io("ws_upgrade_read", e)),
            }
            if hdr.ends_with(b"\r\n\r\n") {
                break;
            }
            if hdr.len() > 8192 {
                return Err(bad("ws_upgrade_header_too_long"));
            }
        }
        let text = String::from_utf8_lossy(&hdr);
        let first = text.lines().next().unwrap_or("");
        ws_tap_upgrade(first);
        if !first.contains(" 101 ") {
            return Err(io::Error::other(format!("ws_upgrade_rejected: {first}")));
        }
        Ok(())
    }

    pub fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        ws_tap_frame("ws_out", packet, None);
        let n = packet.len();
        let mut frame = Vec::with_capacity(n + 14);
        frame.push(0x82);
        if n < 126 {
            frame.push(0x80 | n as u8);
        } else if n < 65536 {
            frame.push(0x80 | 126);
            frame.extend((n as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend((n as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut mask);
        frame.extend_from_slice(&mask);
        for (i, b) in packet.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream
            .write_all(&frame)
            .map_err(|e| bad_io("ws_send", e))?;
        self.stream.flush().map_err(|e| bad_io("ws_flush", e))?;
        self.last_send = Instant::now();
        Ok(())
    }

    pub fn idle_secs(&self) -> u64 {
        self.last_send.elapsed().as_secs()
    }

    pub fn send_keepalive(&mut self) -> io::Result<()> {
        self.send_control(0x9, &[])?;
        self.last_send = Instant::now();
        Ok(())
    }

    pub fn recv(&mut self, deadline: Instant) -> io::Result<Vec<u8>> {
        loop {
            if let Some(out) = self.recv_slice(deadline)? {
                return Ok(out);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "ws_frame_timeout"));
            }
        }
    }

    pub fn recv_slice(&mut self, deadline: Instant) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some((opcode, data)) = self.try_take_frame()? {
                match opcode {
                    0x2 => {
                        ws_tap_frame("ws_in", &data, None);
                        return Ok(Some(data));
                    }
                    0x9 => {
                        ws_tap_control(0x9, data.len());
                        self.send_control(0xA, &data)?;
                        continue;
                    }
                    0xA => {
                        ws_tap_control(0xA, data.len());
                        continue;
                    }
                    0x8 => {
                        ws_tap_control(0x8, data.len());
                        return Err(bad("ws_closed"));
                    }
                    _ => continue,
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            self.fill_read_buf()?;
        }
    }

    fn try_take_frame(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        let buf = &self.read_buf[self.read_pos..];
        let Some((consumed, opcode, data)) = parse_frame(buf)? else {
            return Ok(None);
        };
        self.read_pos += consumed;
        if self.read_pos == self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos > 64 * 1024 {
            self.read_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
        Ok(Some((opcode, data)))
    }

    fn fill_read_buf(&mut self) -> io::Result<()> {
        let mut chunk = [0u8; 4096];
        match self.stream.read(&mut chunk) {
            Ok(0) => Err(bad("ws_eof")),
            Ok(k) => {
                self.read_buf.extend_from_slice(&chunk[..k]);
                Ok(())
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(bad_io("ws_recv", e)),
        }
    }

    fn send_control(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        ws_tap_control(opcode, payload.len());
        let mut frame = Vec::with_capacity(payload.len() + 8);
        frame.push(0x80 | opcode);
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else {
            frame.push(0x80 | 126);
            frame.extend((payload.len() as u16).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut mask);
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream
            .write_all(&frame)
            .map_err(|e| bad_io("ws_pong", e))?;
        Ok(())
    }

    pub fn shutdown(&mut self) {
        let _ = self.send_control(0x8, &[]);
        let _ = self.stream.shutdown();
    }
}

fn resolve(host: &str, port: u16) -> io::Result<SocketAddr> {
    use std::net::ToSocketAddrs;
    (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| bad("ws_dns_empty"))
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        Err(io::Error::new(io::ErrorKind::TimedOut, "ws_deadline"))
    } else {
        Ok(deadline - now)
    }
}

fn bad_io(ctx: &'static str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{ctx}: {e}"))
}

pub struct InnerMessage {
    pub emsg: u32,
    pub header: Vec<u8>,
    pub body: Vec<u8>,
}

pub fn unwrap_envelope(frame: &[u8]) -> Vec<InnerMessage> {
    let out = unwrap_envelope_impl(frame);
    if ws_tap_enabled() {
        let is_multi = frame.len() >= 4
            && u32::from_le_bytes(frame[0..4].try_into().unwrap()) & 0x7fff_ffff == 1;
        ws_tap_frame("ws_in", frame, Some((is_multi, out.len())));
        for m in &out {
            ws_tap_inner(m);
        }
    }
    out
}

fn unwrap_envelope_impl(frame: &[u8]) -> Vec<InnerMessage> {
    let mut out = Vec::new();
    if frame.len() < 8 {
        return out;
    }
    let emsg = u32::from_le_bytes(frame[0..4].try_into().unwrap()) & 0x7fff_ffff;
    if emsg != 1 {
        if let Some(m) = parse_inner(frame) {
            out.push(m);
        }
        return out;
    }
    let hdrlen = u32::from_le_bytes(frame[4..8].try_into().unwrap()) as usize;
    if 8 + hdrlen > frame.len() {
        return out;
    }
    let body = &frame[8 + hdrlen..];

    let mut gzip_blob: Option<&[u8]> = None;
    let mut size_unzipped: u64 = 0;
    let mut i = 0;
    while i < body.len() {
        let (tag, adv) = read_varint(&body[i..]);
        i += adv;
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        if wire == 0 {
            let (v, adv) = read_varint(&body[i..]);
            i += adv;
            if field == 1 {
                size_unzipped = v;
            }
        } else if wire == 2 {
            let (ln, adv) = read_varint(&body[i..]);
            i += adv;
            if i + ln as usize > body.len() {
                break;
            }
            let chunk = &body[i..i + ln as usize];
            i += ln as usize;
            if field == 2 {
                gzip_blob = Some(chunk);
            }
        } else if wire == 1 {
            i += 8;
        } else if wire == 5 {
            i += 4;
        } else {
            break;
        }
    }

    let Some(blob) = gzip_blob else {
        return out;
    };
    if size_unzipped == 0 {
        parse_sequence(blob, &mut out);
        return out;
    }
    let mut g = flate2::read::GzDecoder::new(blob);
    let mut dec = Vec::new();
    if g.read_to_end(&mut dec).is_ok() {
        parse_sequence(&dec, &mut out);
    }
    out
}

fn parse_sequence(seq: &[u8], out: &mut Vec<InnerMessage>) {
    let mut j = 0;
    while j + 4 <= seq.len() {
        let total = u32::from_le_bytes(seq[j..j + 4].try_into().unwrap()) as usize;
        j += 4;
        if total < 8 || j + total > seq.len() {
            break;
        }
        if let Some(m) = parse_inner(&seq[j..j + total]) {
            out.push(m);
        }
        j += total;
    }
}

fn read_varint(b: &[u8]) -> (u64, usize) {
    let mut v = 0u64;
    let mut shift = 0;
    for (i, &x) in b.iter().enumerate() {
        v |= ((x & 0x7f) as u64) << shift;
        if x & 0x80 == 0 {
            return (v, i + 1);
        }
        shift += 7;
        if shift >= 64 {
            return (v, i + 1);
        }
    }
    (v, b.len())
}

fn parse_inner(chunk: &[u8]) -> Option<InnerMessage> {
    if chunk.len() < 8 {
        return None;
    }
    let emsg = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
    let proto_bit = emsg & 0x8000_0000 != 0;
    let emsg = emsg & 0x7fff_ffff;
    if !proto_bit {
        return None;
    }
    let hdrlen = u32::from_le_bytes(chunk[4..8].try_into().unwrap()) as usize;
    if 8 + hdrlen > chunk.len() {
        return None;
    }
    Some(InnerMessage {
        emsg,
        header: chunk[8..8 + hdrlen].to_vec(),
        body: chunk[8 + hdrlen..].to_vec(),
    })
}

fn parse_frame(buf: &[u8]) -> io::Result<Option<(usize, u8, Vec<u8>)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let opcode = buf[0] & 0x0f;
    let masked = buf[1] & 0x80 != 0;
    let (len, header_len) = match buf[1] & 0x7f {
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4)
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let mut a = [0u8; 8];
            a.copy_from_slice(&buf[2..10]);
            (u64::from_be_bytes(a) as usize, 10)
        }
        n => (n as usize, 2),
    };
    if len > 16 * 1024 * 1024 {
        return Err(bad("ws_frame_too_big"));
    }
    let mask_len = if masked { 4 } else { 0 };
    let total = header_len + mask_len + len;
    if buf.len() < total {
        return Ok(None);
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        m.copy_from_slice(&buf[header_len..header_len + 4]);
        Some(m)
    } else {
        None
    };
    let payload = &buf[header_len + mask_len..total];
    let mut data = payload.to_vec();
    if let Some(m) = mask {
        for (i, b) in data.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    Ok(Some((total, opcode, data)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.push(0x80 | opcode);
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else {
            frame.push(0x80 | 126);
            frame.extend((payload.len() as u16).to_be_bytes());
        }
        let mask = [0xA1u8, 0xB2, 0xC3, 0xD4];
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        frame
    }

    #[test]
    fn parse_frame_returns_none_until_complete() {
        let f = masked_frame(0x2, b"hello");
        for upto in 0..f.len() {
            assert!(parse_frame(&f[..upto]).unwrap().is_none(), "upto={upto}");
        }
        let (consumed, op, data) = parse_frame(&f).unwrap().unwrap();
        assert_eq!(consumed, f.len());
        assert_eq!(op, 0x2);
        assert_eq!(data, b"hello");
    }

    #[test]
    fn parse_frame_unmasked_payload() {
        let mut f = vec![0x82, 3];
        f.extend_from_slice(b"abc");
        let (consumed, op, data) = parse_frame(&f).unwrap().unwrap();
        assert_eq!((consumed, op), (5, 0x2));
        assert_eq!(data, b"abc");
    }

    #[test]
    fn parse_frame_long_payload() {
        let payload: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let f = masked_frame(0x2, &payload);
        let (consumed, op, data) = parse_frame(&f).unwrap().unwrap();
        assert_eq!(consumed, f.len());
        assert_eq!(op, 0x2);
        assert_eq!(data, payload);
    }

    #[test]
    fn parse_frame_control_pong_zero_len() {
        let f = masked_frame(0xA, &[]);
        let (_, op, data) = parse_frame(&f).unwrap().unwrap();
        assert_eq!(op, 0xA);
        assert!(data.is_empty());
    }

    #[test]
    fn parse_frame_two_frames_consumes_first_only() {
        let mut two = masked_frame(0x2, b"one");
        two.extend(masked_frame(0x2, b"two"));
        let (consumed, _, first) = parse_frame(&two).unwrap().unwrap();
        assert_eq!(first, b"one");
        let (_, _, second) = parse_frame(&two[consumed..]).unwrap().unwrap();
        assert_eq!(second, b"two");
    }

    fn inner(emsg: u32, header: &[u8], body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend((emsg | 0x8000_0000).to_le_bytes());
        v.extend((header.len() as u32).to_le_bytes());
        v.extend(header);
        v.extend(body);
        v
    }

    fn multi(messages: &[Vec<u8>], gzip: bool) -> Vec<u8> {
        let mut seq = Vec::new();
        for m in messages {
            seq.extend((m.len() as u32).to_le_bytes());
            seq.extend(m);
        }
        let body_payload = if gzip { gzip_bytes(&seq) } else { seq.clone() };
        let mut inner_body = Vec::new();
        if gzip {
            inner_body.push(0x08);
            inner_body.extend(encode_varint(seq.len() as u64));
        }
        inner_body.push(0x12);
        inner_body.extend(encode_varint(body_payload.len() as u64));
        inner_body.extend(&body_payload);
        let mut out = Vec::new();
        out.extend(1u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(inner_body);
        out
    }

    fn encode_varint(mut n: u64) -> Vec<u8> {
        let mut v = Vec::new();
        while n >= 128 {
            v.push((n as u8) | 128);
            n >>= 7;
        }
        v.push(n as u8);
        v
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn unwrap_envelope_multi_gzip_yields_inner_messages() {
        let frame = multi(
            &[inner(751, b"hdr751", b"body751"), inner(780, &[], b"b780")],
            true,
        );
        let msgs = unwrap_envelope(&frame);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].emsg, 751);
        assert_eq!(msgs[0].header, b"hdr751");
        assert_eq!(msgs[0].body, b"body751");
        assert_eq!(msgs[1].emsg, 780);
        assert_eq!(msgs[1].body, b"b780");
    }

    #[test]
    fn unwrap_envelope_multi_uncompressed_yields_inner_messages() {
        let frame = multi(&[inner(751, b"h", b"b")], false);
        let msgs = unwrap_envelope(&frame);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].emsg, 751);
    }

    #[test]
    fn unwrap_envelope_plain_message_passes_through() {
        let frame = inner(751, b"hh", b"bb");
        let msgs = unwrap_envelope(&frame);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].emsg, 751);
        assert_eq!(msgs[0].header, b"hh");
        assert_eq!(msgs[0].body, b"bb");
    }
}
