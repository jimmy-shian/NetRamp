use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::config::Config;
use crate::control;
use crate::env_proxy::EnvProxyManager;
use crate::gate::ConnectionGate;
use crate::limiter::{FlowState, RampLimiter};
use crate::net_util::{
    dial_target, enable_keepalive, is_bypass_host, is_private_ip, parse_host_port, read_http_head,
};
use crate::proc_lookup::{AgentId, AiGroup, ClientIdentity, ProcessClassifier};
use crate::stats::Stats;
use crate::windivert::WinDivertEngine;

const UPLOAD_BUF_BYTES: usize = 32 * 1024;
const DOWNLOAD_BUF_BYTES: usize = 32 * 1024;
const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(30);
const IO_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_POLL_TIMEOUT: Duration = Duration::from_secs(2);
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

struct ConnGuard<'a> {
    stats: &'a Stats,
    group: AiGroup,
    agent: Option<AgentId>,
    target: &'a str,
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.stats
            .on_connection_end_agent(self.group, self.agent, self.target);
    }
}

pub struct ProxyContext {
    pub config: Config,
    pub listen: SocketAddr,
    pub limiter: Arc<RampLimiter>,
    pub gate: Arc<ConnectionGate>,
    pub stats: Arc<Stats>,
    pub env_mgr: Arc<EnvProxyManager>,
    pub classifier: Arc<ProcessClassifier>,
    pub windivert: Option<Arc<WinDivertEngine>>,
    pub shutdown: Arc<AtomicBool>,
}

pub fn handle_client(mut client: TcpStream, peer: SocketAddr, ctx: Arc<ProxyContext>) {
    let _ = client.set_nodelay(true);
    let _ = client.set_write_timeout(Some(IO_WRITE_TIMEOUT));
    enable_keepalive(&client);
    let (head_bytes, leftover) = match read_http_head(&mut client, HEAD_READ_TIMEOUT) {
        Ok(Some(parts)) => parts,
        Ok(None) => return,
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            let _ = write_error(&mut client, "431 Request Header Fields Too Large", "header too large");
            return;
        }
        Err(_) => return,
    };
    let head_text = match std::str::from_utf8(&head_bytes) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_error(&mut client, "400 Bad Request", "invalid utf8 header");
            return;
        }
    };
    if has_invalid_header_bytes(head_text) {
        let _ = write_error(&mut client, "400 Bad Request", "malformed header");
        return;
    }
    let mut lines = head_text.split("\r\n");
    let request_line = match lines.next() {
        Some(l) if !l.is_empty() => l,
        _ => {
            let _ = write_error(&mut client, "400 Bad Request", "missing request line");
            return;
        }
    };
    let mut req_parts = request_line.split_whitespace();
    let method = match req_parts.next() {
        Some(m) => m,
        None => return,
    };
    let target_raw = match req_parts.next() {
        Some(t) => t,
        None => {
            let _ = write_error(&mut client, "400 Bad Request", "missing target");
            return;
        }
    };
    if let Some(version) = req_parts.next() {
        if version != "HTTP/1.0" && version != "HTTP/1.1" {
            let _ = write_error(&mut client, "400 Bad Request", "unsupported http version");
            return;
        }
        if req_parts.next().is_some() {
            let _ = write_error(&mut client, "400 Bad Request", "malformed request line");
            return;
        }
    }
    if target_raw.starts_with("/__ramp/") {
        control::handle_control(&mut client, peer, method, target_raw, head_text, &ctx);
        return;
    }
    if has_conflicting_body_framing(head_text) {
        let _ = write_error(&mut client, "400 Bad Request", "conflicting body length headers");
        return;
    }
    let identity = ctx.classifier.identify(peer, ctx.listen.port());
    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, target_raw, leftover, identity, ctx);
    } else {
        handle_http(client, method, target_raw, head_text, leftover, identity, ctx);
    }
}

fn has_invalid_header_bytes(head_text: &str) -> bool {
    for part in head_text.split("\r\n") {
        if part.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return true;
        }
    }
    false
}

fn has_conflicting_body_framing(head_text: &str) -> bool {
    let mut has_cl = false;
    let mut has_te = false;
    for line in head_text.split("\r\n").skip(1) {
        if let Some((name, _)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
            }
        }
    }
    has_cl && has_te
}

fn lane_key(group: AiGroup, exe_name: &str) -> String {
    match group {
        AiGroup::Other => format!("other:{}", exe_name.to_ascii_lowercase()),
        g => g.key().to_string(),
    }
}

fn format_target_label(host_key: &str, port: u16) -> String {
    if host_key.contains(':') {
        format!("[{host_key}]:{port}")
    } else {
        format!("{host_key}:{port}")
    }
}

fn format_http_label(method: &str, host: &str, path: &str) -> String {
    let mut end = path.len().min(28);
    while !path.is_char_boundary(end) {
        end -= 1;
    }
    format!("{method} {host}{}", &path[..end])
}

fn split_http_target(target_raw: &str) -> Option<(&str, String)> {
    if target_raw.len() < 7 || !target_raw[..7].eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &target_raw[7..];
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let end = no_frag.find(|c| c == '/' || c == '?');
    let (authority, path) = match end {
        Some(idx) if no_frag.as_bytes()[idx] == b'?' => {
            (&no_frag[..idx], format!("/{}", &no_frag[idx..]))
        }
        Some(idx) => (&no_frag[..idx], no_frag[idx..].to_string()),
        None => (no_frag, "/".to_string()),
    };
    if authority.contains('@') {
        return None;
    }
    Some((authority, path))
}

fn handle_connect(
    mut client: TcpStream,
    authority: &str,
    leftover: Vec<u8>,
    identity: ClientIdentity,
    ctx: Arc<ProxyContext>,
) {
    let target = match parse_host_port(authority, 443) {
        Ok(t) => t,
        Err(msg) => {
            let _ = write_error(&mut client, "400 Bad Request", &msg);
            return;
        }
    };
    let mut bypass = is_bypass_host(&target.key, &ctx.config.bypass_hosts) || !identity.monitored;
    let _lease = if bypass {
        None
    } else {
        match ctx.gate.acquire(&target.key) {
            Ok(lease) => Some(lease),
            Err(msg) => {
                ctx.stats.on_rejected();
                let _ = write_error(&mut client, "503 Service Unavailable", msg);
                return;
            }
        }
    };
    let (mut upstream, resolved) =
        match dial_target(&target, ctx.config.connect_timeout, ctx.listen) {
            Ok(res) => res,
            Err(err) => {
                let status = if is_loop_error(&err) {
                    "400 Bad Request"
                } else {
                    "502 Bad Gateway"
                };
                let _ = write_error(&mut client, status, &err.to_string());
                return;
            }
        };
    if is_private_ip(resolved.ip()) {
        bypass = true;
    }
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.set_read_timeout(Some(RELAY_POLL_TIMEOUT));
    let _ = upstream.set_read_timeout(Some(RELAY_POLL_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(IO_WRITE_TIMEOUT));
    let target_label = format_target_label(&target.key, target.port);
    let lane = lane_key(identity.group, &identity.exe_name);
    ctx.stats.on_connection_start_agent(
        identity.group,
        identity.agent,
        &identity.exe_name,
        &target_label,
        bypass,
    );
    let _conn_guard = ConnGuard {
        stats: &ctx.stats,
        group: identity.group,
        agent: identity.agent,
        target: &target_label,
    };
    let mut flow = ctx.limiter.new_flow(&lane);
    if !leftover.is_empty()
        && write_paced(
            &mut upstream,
            &leftover,
            identity.group,
            identity.agent,
            &identity.exe_name,
            &target_label,
            bypass,
            &ctx.limiter,
            &mut flow,
            &ctx.stats,
        )
        .is_err()
    {
        return;
    }
    relay_duplex(
        client,
        upstream,
        identity.group,
        identity.agent,
        identity.exe_name,
        target_label.clone(),
        bypass,
        true,
        flow,
        &ctx,
    );
}

fn handle_http(
    mut client: TcpStream,
    method: &str,
    target_raw: &str,
    head_text: &str,
    leftover: Vec<u8>,
    identity: ClientIdentity,
    ctx: Arc<ProxyContext>,
) {
    let Some((authority, path)) = split_http_target(target_raw) else {
        let _ = write_error(&mut client, "400 Bad Request", "unsupported proxy target");
        return;
    };
    let target = match parse_host_port(authority, 80) {
        Ok(t) => t,
        Err(msg) => {
            let _ = write_error(&mut client, "400 Bad Request", &msg);
            return;
        }
    };
    let mut bypass = is_bypass_host(&target.key, &ctx.config.bypass_hosts) || !identity.monitored;
    let _lease = if bypass {
        None
    } else {
        match ctx.gate.acquire(&target.key) {
            Ok(lease) => Some(lease),
            Err(msg) => {
                ctx.stats.on_rejected();
                let _ = write_error(&mut client, "503 Service Unavailable", msg);
                return;
            }
        }
    };
    let (mut upstream, resolved) =
        match dial_target(&target, ctx.config.connect_timeout, ctx.listen) {
            Ok(res) => res,
            Err(err) => {
                let status = if is_loop_error(&err) {
                    "400 Bad Request"
                } else {
                    "502 Bad Gateway"
                };
                let _ = write_error(&mut client, status, &err.to_string());
                return;
            }
        };
    if is_private_ip(resolved.ip()) {
        bypass = true;
    }
    let rewritten = rewrite_http_request(method, &path, authority, head_text);
    let _ = client.set_read_timeout(Some(RELAY_POLL_TIMEOUT));
    let _ = upstream.set_read_timeout(Some(RELAY_POLL_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(IO_WRITE_TIMEOUT));
    let target_label = format_http_label(method, &target.key, &path);
    let lane = lane_key(identity.group, &identity.exe_name);
    ctx.stats.on_connection_start_agent(
        identity.group,
        identity.agent,
        &identity.exe_name,
        &target_label,
        bypass,
    );
    let _conn_guard = ConnGuard {
        stats: &ctx.stats,
        group: identity.group,
        agent: identity.agent,
        target: &target_label,
    };
    let mut flow = ctx.limiter.new_flow(&lane);
    if write_paced(
        &mut upstream,
        rewritten.as_bytes(),
        identity.group,
        identity.agent,
        &identity.exe_name,
        &target_label,
        bypass,
        &ctx.limiter,
        &mut flow,
        &ctx.stats,
    )
    .is_err()
    {
        return;
    }
    if !leftover.is_empty()
        && write_paced(
            &mut upstream,
            &leftover,
            identity.group,
            identity.agent,
            &identity.exe_name,
            &target_label,
            bypass,
            &ctx.limiter,
            &mut flow,
            &ctx.stats,
        )
        .is_err()
    {
        return;
    }
    relay_duplex(
        client,
        upstream,
        identity.group,
        identity.agent,
        identity.exe_name,
        target_label.clone(),
        bypass,
        false,
        flow,
        &ctx,
    );
}

fn rewrite_http_request(method: &str, path: &str, authority: &str, head_text: &str) -> String {
    let mut extra_hop: Vec<String> = Vec::new();
    let mut has_host = false;
    for line in head_text.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                has_host = true;
            } else if name.eq_ignore_ascii_case("connection") {
                for tok in val.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        extra_hop.push(t);
                    }
                }
            }
        }
    }
    let mut out = String::with_capacity(head_text.len() + 64);
    out.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
    if !has_host {
        out.push_str(&format!("Host: {authority}\r\n"));
    }
    for line in head_text.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "proxy-connection"
                | "proxy-authorization"
                | "connection"
                | "keep-alive"
                | "te"
                | "trailer"
                | "upgrade"
        ) || extra_hop.iter().any(|h| h == &lower)
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

fn is_timeout_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

#[allow(clippy::too_many_arguments)]
fn relay_duplex(
    client: TcpStream,
    upstream: TcpStream,
    group: AiGroup,
    agent: Option<AgentId>,
    exe_name: String,
    target_label: String,
    bypass: bool,
    half_close_mode: bool,
    mut flow: FlowState,
    ctx: &Arc<ProxyContext>,
) {
    let mut client_ul = match client.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut upstream_ul = match upstream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut client_dl = client;
    let mut upstream_dl = upstream;
    let limiter = Arc::clone(&ctx.limiter);
    let stats_ul = Arc::clone(&ctx.stats);
    let shutdown_ul = Arc::clone(&ctx.shutdown);
    let aborted = Arc::new(AtomicBool::new(false));
    let aborted_ul = Arc::clone(&aborted);
    let dl_eof = Arc::new(AtomicBool::new(false));
    let dl_eof_ul = Arc::clone(&dl_eof);
    let exe_ul = exe_name.clone();
    let target_ul = target_label.clone();
    let Ok(ul_handle) = thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            let mut buf = vec![0u8; UPLOAD_BUF_BYTES];
            let mut drain_deadline: Option<std::time::Instant> = None;
            loop {
                if shutdown_ul.load(Ordering::Relaxed) || aborted_ul.load(Ordering::Relaxed) {
                    let _ = upstream_ul.shutdown(Shutdown::Both);
                    let _ = client_ul.shutdown(Shutdown::Both);
                    break;
                }
                if half_close_mode && dl_eof_ul.load(Ordering::Relaxed) {
                    let dl = *drain_deadline
                        .get_or_insert_with(|| std::time::Instant::now() + HALF_CLOSE_DRAIN_TIMEOUT);
                    if std::time::Instant::now() >= dl {
                        let _ = upstream_ul.shutdown(Shutdown::Both);
                        let _ = client_ul.shutdown(Shutdown::Both);
                        break;
                    }
                }
                match client_ul.read(&mut buf) {
                    Ok(0) => {
                        let _ = upstream_ul.shutdown(Shutdown::Write);
                        break;
                    }
                    Ok(n) => {
                        if write_paced(
                            &mut upstream_ul,
                            &buf[..n],
                            group,
                            agent,
                            &exe_ul,
                            &target_ul,
                            bypass,
                            &limiter,
                            &mut flow,
                            &stats_ul,
                        )
                        .is_err()
                        {
                            aborted_ul.store(true, Ordering::Relaxed);
                            let _ = upstream_ul.shutdown(Shutdown::Both);
                            let _ = client_ul.shutdown(Shutdown::Both);
                            break;
                        }
                    }
                    Err(ref err) if is_timeout_err(err) => continue,
                    Err(_) => {
                        aborted_ul.store(true, Ordering::Relaxed);
                        let _ = upstream_ul.shutdown(Shutdown::Both);
                        let _ = client_ul.shutdown(Shutdown::Both);
                        break;
                    }
                }
            }
        })
    else {
        return;
    };
    let mut buf = vec![0u8; DOWNLOAD_BUF_BYTES];
    loop {
        if ctx.shutdown.load(Ordering::Relaxed) || aborted.load(Ordering::Relaxed) {
            let _ = upstream_dl.shutdown(Shutdown::Both);
            let _ = client_dl.shutdown(Shutdown::Both);
            break;
        }
        match upstream_dl.read(&mut buf) {
            Ok(0) => {
                if half_close_mode {
                    dl_eof.store(true, Ordering::Relaxed);
                    let _ = client_dl.shutdown(Shutdown::Write);
                } else {
                    let _ = client_dl.shutdown(Shutdown::Write);
                    let _ = upstream_dl.shutdown(Shutdown::Both);
                    aborted.store(true, Ordering::Relaxed);
                }
                break;
            }
            Ok(n) => {
                if client_dl.write_all(&buf[..n]).is_err() {
                    aborted.store(true, Ordering::Relaxed);
                    let _ = upstream_dl.shutdown(Shutdown::Both);
                    let _ = client_dl.shutdown(Shutdown::Both);
                    break;
                }
                ctx.stats
                    .on_download_agent(group, agent, &exe_name, &target_label, n as u64, bypass);
                if exe_name != "unknown" {
                    ctx.stats.record_app_download_try(&exe_name, n as u64);
                }
            }
            Err(ref err) if is_timeout_err(err) => continue,
            Err(_) => {
                aborted.store(true, Ordering::Relaxed);
                let _ = upstream_dl.shutdown(Shutdown::Both);
                let _ = client_dl.shutdown(Shutdown::Both);
                break;
            }
        }
    }
    let _ = ul_handle.join();
}

#[allow(clippy::too_many_arguments)]
fn write_paced(
    dst: &mut TcpStream,
    mut data: &[u8],
    group: AiGroup,
    agent: Option<AgentId>,
    exe_name: &str,
    target_label: &str,
    bypass: bool,
    limiter: &RampLimiter,
    flow: &mut FlowState,
    stats: &Stats,
) -> io::Result<()> {
    while !data.is_empty() {
        let granted = if bypass {
            data.len()
        } else {
            let g = limiter.acquire(flow, data.len());
            if g == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "limiter shutdown",
                ));
            }
            g
        };
        let end = granted.min(data.len());
        dst.write_all(&data[..end])?;
        stats.on_upload_agent(group, agent, exe_name, target_label, end as u64, bypass);
        if exe_name != "unknown" {
            stats.record_app_upload(exe_name, end as u64);
        }
        data = &data[end..];
    }
    Ok(())
}

fn is_loop_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
}

pub fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())
}

fn write_error(stream: &mut TcpStream, status: &str, message: &str) -> io::Result<()> {
    write_http_response(stream, status, "text/plain; charset=utf-8", message)
}
