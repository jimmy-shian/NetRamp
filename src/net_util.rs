use std::io::{self, Read};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::windows::io::AsRawSocket;
use std::time::{Duration, Instant};

const MAX_HEAD_BYTES: usize = 64 * 1024;
const SOL_SOCKET: i32 = 0xffff;
const SO_KEEPALIVE: i32 = 0x0008;

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
}

pub struct Target {
    pub host: String,
    pub port: u16,
    pub key: String,
}

pub fn enable_keepalive(stream: &TcpStream) {
    let on: i32 = 1;
    unsafe {
        setsockopt(
            stream.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_KEEPALIVE,
            (&on as *const i32) as *const u8,
            std::mem::size_of::<i32>() as i32,
        );
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn parse_host_port(authority: &str, default_port: u16) -> Result<Target, String> {
    let raw = authority.trim();
    if raw.is_empty() {
        return Err("empty host".to_string());
    }
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "invalid ipv6 authority".to_string())?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "invalid port".to_string())?
        } else {
            return Err("invalid authority suffix".to_string());
        };
        (host, port)
    } else if let Some((h, p)) = raw.rsplit_once(':') {
        if h.contains(':') {
            (raw, default_port)
        } else {
            let port = p.parse::<u16>().map_err(|_| "invalid port".to_string())?;
            (h, port)
        }
    } else {
        (raw, default_port)
    };
    let key = normalize_host(host);
    if key.is_empty() {
        return Err("empty hostname".to_string());
    }
    if port == 0 {
        return Err("port zero".to_string());
    }
    Ok(Target {
        host: host.trim_start_matches('[').trim_end_matches(']').to_string(),
        port,
        key,
    })
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || v6 == Ipv6Addr::LOCALHOST
        }
    }
}

pub fn is_bypass_host(host_key: &str, patterns: &[String]) -> bool {
    if host_key == "localhost" || host_key.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host_key.parse::<IpAddr>() {
        if is_private_ip(ip) {
            return true;
        }
    }
    for raw in patterns {
        let pat = normalize_host(raw);
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if host_key == suffix || host_key.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if let Some(suffix) = pat.strip_prefix('.') {
            if host_key == suffix || host_key.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if host_key == pat {
            return true;
        }
    }
    false
}

pub fn is_self_addr(addr: SocketAddr, listen: SocketAddr) -> bool {
    if addr.port() != listen.port() {
        return false;
    }
    if addr.ip() == listen.ip() {
        return true;
    }
    listen.ip().is_unspecified() && addr.ip().is_loopback()
}

pub fn dial_target(
    target: &Target,
    timeout: Duration,
    listen: SocketAddr,
) -> io::Result<(TcpStream, SocketAddr)> {
    let addrs: Vec<SocketAddr> = (target.host.as_str(), target.port)
        .to_socket_addrs()?
        .collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "dns returned no addresses",
        ));
    }
    for addr in &addrs {
        if is_self_addr(*addr, listen) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing proxy loop to self",
            ));
        }
    }
    let mut last_err = None;
    let per_attempt = if addrs.len() > 1 {
        (timeout / 2).max(Duration::from_millis(2000))
    } else {
        timeout
    };
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, per_attempt) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                enable_keepalive(&stream);
                return Ok((stream, addr));
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::Other, "connect failed")))
}

pub fn read_http_head(stream: &mut TcpStream) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let leftover = buf.split_off(pos);
            return Ok(Some((buf, leftover)));
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http header exceeds limit",
            ));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated http header",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    for i in 0..=buf.len() - 4 {
        if &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
    }
    None
}

pub fn refill_tokens(
    tokens: &mut f64,
    last: &mut Instant,
    now: Instant,
    rate_per_sec: f64,
    burst: f64,
) {
    let dt = now.saturating_duration_since(*last).as_secs_f64();
    *last = now;
    if rate_per_sec <= 0.0 {
        *tokens = burst;
        return;
    }
    *tokens = (*tokens + dt * rate_per_sec).min(burst);
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn format_rate_bps(bytes_per_sec: u64) -> String {
    let kbps = (bytes_per_sec as f64) * 8.0 / 1000.0;
    if kbps >= 1000.0 {
        format!("{:.2} Mbps", kbps / 1000.0)
    } else if kbps >= 10.0 {
        format!("{:.0} kbps", kbps)
    } else {
        format!("{:.1} kbps", kbps)
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
