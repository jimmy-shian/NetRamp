use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::proxy::{write_http_response, ProxyContext};
use crate::stats::render_status_json;

const CONTROL_HEADER: &str = "x-netramp";

pub fn handle_control(
    client: &mut TcpStream,
    peer: SocketAddr,
    method: &str,
    target_raw: &str,
    head_text: &str,
    ctx: &ProxyContext,
) {
    if !peer.ip().is_loopback() {
        let _ = write_http_response(
            client,
            "403 Forbidden",
            "application/json",
            "{\"error\":\"loopback only\"}",
        );
        return;
    }
    let (path, query) = match target_raw.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target_raw, ""),
    };
    match (method, path) {
        ("GET", "/__ramp/status") | ("GET", "/__ramp/") => {
            let body = build_status(ctx);
            let _ = write_http_response(client, "200 OK", "application/json", &body);
        }
        ("POST", "/__ramp/set") => {
            if !has_control_header(head_text) {
                let _ = write_http_response(
                    client,
                    "403 Forbidden",
                    "application/json",
                    "{\"error\":\"missing X-NetRamp header\"}",
                );
                return;
            }
            if let Err(msg) = apply_query_settings(query, ctx) {
                let body = format!("{{\"error\":\"{msg}\"}}");
                let _ = write_http_response(client, "400 Bad Request", "application/json", &body);
                return;
            }
            let body = build_status(ctx);
            let _ = write_http_response(client, "200 OK", "application/json", &body);
        }
        ("POST", "/__ramp/pause") => {
            if !has_control_header(head_text) {
                let _ = write_http_response(
                    client,
                    "403 Forbidden",
                    "application/json",
                    "{\"error\":\"missing X-NetRamp header\"}",
                );
                return;
            }
            ctx.limiter.set_paused(true);
            if let Some(wd) = &ctx.windivert {
                wd.set_paused(true);
            }
            let body = build_status(ctx);
            let _ = write_http_response(client, "200 OK", "application/json", &body);
        }
        ("POST", "/__ramp/resume") => {
            if !has_control_header(head_text) {
                let _ = write_http_response(
                    client,
                    "403 Forbidden",
                    "application/json",
                    "{\"error\":\"missing X-NetRamp header\"}",
                );
                return;
            }
            ctx.limiter.set_paused(false);
            if let Some(wd) = &ctx.windivert {
                wd.set_paused(false);
            }
            let body = build_status(ctx);
            let _ = write_http_response(client, "200 OK", "application/json", &body);
        }
        ("POST", "/__ramp/shutdown") => {
            if !has_control_header(head_text) {
                let _ = write_http_response(
                    client,
                    "403 Forbidden",
                    "application/json",
                    "{\"error\":\"missing X-NetRamp header\"}",
                );
                return;
            }
            trigger_shutdown(ctx);
            let _ = write_http_response(
                client,
                "200 OK",
                "application/json",
                "{\"status\":\"stopping\"}",
            );
        }
        _ => {
            let _ = write_http_response(
                client,
                "404 Not Found",
                "application/json",
                "{\"error\":\"not found\"}",
            );
        }
    }
}

pub fn trigger_shutdown(ctx: &ProxyContext) {
    ctx.shutdown.store(true, Ordering::SeqCst);
    if let Some(wd) = &ctx.windivert {
        wd.shutdown();
    }
    ctx.limiter.shutdown();
    ctx.gate.shutdown();
    let wake_ip = match ctx.listen.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let wake_addr = SocketAddr::new(wake_ip, ctx.listen.port());
    let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(500));
}

fn has_control_header(head_text: &str) -> bool {
    for line in head_text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case(CONTROL_HEADER) && value.trim() == "1" {
                return true;
            }
        }
    }
    false
}

fn apply_query_settings(query: &str, ctx: &ProxyContext) -> Result<(), &'static str> {
    if query.is_empty() {
        return Err("empty query");
    }
    let mut updated = false;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').ok_or("invalid query param")?;
        match k {
            "upload_kbps" => {
                let kbps = v.parse::<u64>().map_err(|_| "invalid upload_kbps")?;
                ctx.limiter.set_upload_kbps(kbps);
                if let Some(wd) = &ctx.windivert {
                    wd.set_upload_kbps(kbps);
                }
                updated = true;
            }
            "burst_bytes" => {
                let burst = v.parse::<usize>().map_err(|_| "invalid burst_bytes")?;
                ctx.limiter.set_burst_bytes(burst);
                updated = true;
            }
            "slice_bytes" => {
                let slice = v.parse::<usize>().map_err(|_| "invalid slice_bytes")?;
                ctx.limiter.set_slice_bytes(slice);
                updated = true;
            }
            "connect_per_sec" => {
                let rate = v.parse::<f64>().map_err(|_| "invalid connect_per_sec")?;
                if !rate.is_finite() || rate < 0.0 {
                    return Err("invalid connect_per_sec");
                }
                ctx.gate.set_connect_per_sec(rate);
                updated = true;
            }
            _ => return Err("unknown query param"),
        }
    }
    if !updated {
        return Err("no supported params");
    }
    Ok(())
}

fn build_status(ctx: &ProxyContext) -> String {
    let snap = ctx.stats.snapshot();
    let lim = ctx.limiter.config_snapshot();
    let wd_queued = ctx
        .windivert
        .as_ref()
        .map(|w| w.queued_packets())
        .unwrap_or(0);
    render_status_json(
        &snap,
        lim.upload_kbps,
        lim.burst_bytes,
        lim.slice_bytes,
        ctx.gate.connect_per_sec(),
        lim.paused,
        ctx.env_mgr.is_mounted(),
        lim.queued_waiters + wd_queued,
        ctx.gate.waiting(),
    )
}

pub fn send_control_request(addr: SocketAddr, method: &str, path: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("connect {addr} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nX-NetRamp: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("read failed: {e}"))?;
    let (head, body) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "invalid http response".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        return Err(format!("{status_line}: {body}"));
    }
    Ok(body.to_string())
}
