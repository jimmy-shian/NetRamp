use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::config::Config;
use crate::control;
use crate::env_proxy::EnvProxyManager;
use crate::gate::ConnectionGate;
use crate::limiter::{FlowState, RampLimiter};
use crate::net_util::{
    dial_target, enable_keepalive, is_bypass_host, is_private_ip, is_self_addr, parse_host_port,
    read_http_head,
};
use crate::proc_lookup::{AiGroup, ClientIdentity, ProcessClassifier};
use crate::stats::Stats;
use crate::windivert::WinDivertEngine;

const UPLOAD_BUF_BYTES: usize = 32 * 1024;
const DOWNLOAD_BUF_BYTES: usize = 32 * 1024;
const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(30);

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
    enable_keepalive(&client);
    let _ = client.set_read_timeout(Some(HEAD_READ_TIMEOUT));
    let (head_bytes, leftover) = match read_http_head(&mut client) {
        Ok(Some(parts)) => parts,
        _ => return,
    };
    let head_text = match std::str::from_utf8(&head_bytes) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_error(&mut client, "400 Bad Request", "invalid utf8 header");
            return;
        }
    };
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
    if target_raw.starts_with("/__ramp/") {
        control::handle_control(&mut client, peer, method, target_raw, head_text, &ctx);
        return;
    }
    let identity = ctx.classifier.identify(peer, ctx.listen.port());
    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, target_raw, leftover, identity, ctx);
    } else {
        handle_http(client, method, target_raw, head_text, leftover, identity, ctx);
    }
}

fn lane_key(group: AiGroup, exe_name: &str) -> String {
    match group {
        AiGroup::Other => format!("other:{}", exe_name.to_ascii_lowercase()),
        g => g.key().to_string(),
    }
}

fn format_http_label(method: &str, host: &str, path: &str) -> String {
    let trimmed = if path.len() > 28 { &path[..28] } else { path };
    format!("{method} {host}{trimmed}")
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
    let mut bypass = is_bypass_host(&target.key, &ctx.config.bypass_hosts);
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
    let _ = client.set_read_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let target_label = format!("{}:{}", target.key, target.port);
    let lane = lane_key(identity.group, &identity.exe_name);
    ctx.stats
        .on_connection_start(identity.group, &identity.exe_name, &target_label, bypass);
    let mut flow = ctx.limiter.new_flow(&lane);
    if !leftover.is_empty()
        && write_paced(
            &mut upstream,
            &leftover,
            identity.group,
            &identity.exe_name,
            &target_label,
            bypass,
            &ctx.limiter,
            &mut flow,
            &ctx.stats,
        )
        .is_err()
    {
        ctx.stats.on_connection_end(identity.group, &target_label);
        return;
    }
    relay_duplex(
        client,
        upstream,
        identity.group,
        identity.exe_name,
        target_label.clone(),
        bypass,
        true,
        flow,
        &ctx,
    );
    ctx.stats.on_connection_end(identity.group, &target_label);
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
    let rest = match target_raw.strip_prefix("http://") {
        Some(r) => r,
        None => {
            let _ = write_error(&mut client, "400 Bad Request", "unsupported proxy target");
            return;
        }
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let target = match parse_host_port(authority, 80) {
        Ok(t) => t,
        Err(msg) => {
            let _ = write_error(&mut client, "400 Bad Request", &msg);
            return;
        }
    };
    let mut bypass = is_bypass_host(&target.key, &ctx.config.bypass_hosts);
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
    if is_self_addr(resolved, ctx.listen) {
        let _ = write_error(&mut client, "400 Bad Request", "refusing proxy loop to self");
        return;
    }
    if is_private_ip(resolved.ip()) {
        bypass = true;
    }
    let rewritten = rewrite_http_request(method, path, head_text);
    let _ = client.set_read_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let target_label = format_http_label(method, &target.key, path);
    let lane = lane_key(identity.group, &identity.exe_name);
    ctx.stats
        .on_connection_start(identity.group, &identity.exe_name, &target_label, bypass);
    let mut flow = ctx.limiter.new_flow(&lane);
    if write_paced(
        &mut upstream,
        rewritten.as_bytes(),
        identity.group,
        &identity.exe_name,
        &target_label,
        bypass,
        &ctx.limiter,
        &mut flow,
        &ctx.stats,
    )
    .is_err()
    {
        ctx.stats.on_connection_end(identity.group, &target_label);
        return;
    }
    if !leftover.is_empty()
        && write_paced(
            &mut upstream,
            &leftover,
            identity.group,
            &identity.exe_name,
            &target_label,
            bypass,
            &ctx.limiter,
            &mut flow,
            &ctx.stats,
        )
        .is_err()
    {
        ctx.stats.on_connection_end(identity.group, &target_label);
        return;
    }
    relay_duplex(
        client,
        upstream,
        identity.group,
        identity.exe_name,
        target_label.clone(),
        bypass,
        false,
        flow,
        &ctx,
    );
    ctx.stats.on_connection_end(identity.group, &target_label);
}

fn rewrite_http_request(method: &str, path: &str, head_text: &str) -> String {
    let mut out = String::with_capacity(head_text.len() + 32);
    out.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
    for line in head_text.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:")
            || lower.starts_with("proxy-authorization:")
            || lower.starts_with("connection:")
            || lower.starts_with("keep-alive:")
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

#[allow(clippy::too_many_arguments)]
fn relay_duplex(
    client: TcpStream,
    upstream: TcpStream,
    group: AiGroup,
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
    let exe_ul = exe_name.clone();
    let target_ul = target_label.clone();
    let ul_handle = thread::spawn(move || {
        let mut buf = vec![0u8; UPLOAD_BUF_BYTES];
        loop {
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
                        &exe_ul,
                        &target_ul,
                        bypass,
                        &limiter,
                        &mut flow,
                        &stats_ul,
                    )
                    .is_err()
                    {
                        let _ = upstream_ul.shutdown(Shutdown::Write);
                        break;
                    }
                }
                Err(_) => {
                    let _ = upstream_ul.shutdown(Shutdown::Write);
                    break;
                }
            }
        }
    });
    let mut buf = vec![0u8; DOWNLOAD_BUF_BYTES];
    loop {
        match upstream_dl.read(&mut buf) {
            Ok(0) => {
                if half_close_mode {
                    let _ = client_dl.shutdown(Shutdown::Write);
                } else {
                    let _ = client_dl.shutdown(Shutdown::Both);
                    let _ = upstream_dl.shutdown(Shutdown::Both);
                }
                break;
            }
            Ok(n) => {
                if client_dl.write_all(&buf[..n]).is_err() {
                    let _ = upstream_dl.shutdown(Shutdown::Both);
                    if !half_close_mode {
                        let _ = client_dl.shutdown(Shutdown::Both);
                    }
                    break;
                }
                ctx.stats
                    .on_download(group, &exe_name, &target_label, n as u64, bypass);
            }
            Err(_) => {
                if half_close_mode {
                    let _ = client_dl.shutdown(Shutdown::Write);
                } else {
                    let _ = client_dl.shutdown(Shutdown::Both);
                    let _ = upstream_dl.shutdown(Shutdown::Both);
                }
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
                    io::ErrorKind::Interrupted,
                    "limiter shutdown",
                ));
            }
            g
        };
        let end = granted.min(data.len());
        dst.write_all(&data[..end])?;
        stats.on_upload(group, exe_name, target_label, end as u64, bypass);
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
