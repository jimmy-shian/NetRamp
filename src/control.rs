use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::config::{
    MAX_BURST_BYTES, MAX_CONNECT_PER_SEC, MAX_SLICE_BYTES, MAX_UPLOAD_KBPS,
    MIN_POSITIVE_CONNECT_PER_SEC,
};
use crate::net_util::{canonical_ip, json_escape, parse_host_port};
use crate::proxy::{write_http_response, ProxyContext};
use crate::stats::render_status_json;

const CONTROL_HEADER: &str = "x-netramp";
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONTROL_RESP_BYTES: usize = 4 * 1024 * 1024;

pub fn handle_control(
    client: &mut TcpStream,
    peer: SocketAddr,
    method: &str,
    target_raw: &str,
    head_text: &str,
    ctx: &ProxyContext,
) {
    if !canonical_ip(peer.ip()).is_loopback() {
        let _ = write_http_response(
            client,
            "403 Forbidden",
            "application/json",
            "{\"error\":\"loopback only\"}",
        );
        return;
    }
    let _ = client.set_read_timeout(Some(CONTROL_IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(CONTROL_IO_TIMEOUT));
    if !has_loopback_host(head_text) {
        let _ = write_http_response(
            client,
            "403 Forbidden",
            "application/json",
            "{\"error\":\"invalid Host header\"}",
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
                let body = format!("{{\"error\":\"{}\"}}", json_escape(msg));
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
            let _ = write_http_response(
                client,
                "200 OK",
                "application/json",
                "{\"status\":\"stopping\"}",
            );
            let _ = client.flush();
            signal_shutdown(ctx);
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

pub fn signal_shutdown(ctx: &ProxyContext) {
    ctx.shutdown.store(true, Ordering::SeqCst);
    ctx.limiter.shutdown();
    ctx.gate.shutdown();
}

pub fn trigger_shutdown(ctx: &ProxyContext) {
    ctx.shutdown.store(true, Ordering::SeqCst);
    if let Some(wd) = &ctx.windivert {
        wd.shutdown();
    }
    ctx.limiter.shutdown();
    ctx.gate.shutdown();
}

fn has_loopback_host(head_text: &str) -> bool {
    let mut found = None;
    for line in head_text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                if found.is_some() {
                    return false;
                }
                found = Some(value.trim());
            }
        }
    }
    let Some(raw) = found else {
        return true;
    };
    if raw.is_empty() {
        return false;
    }
    let Ok(target) = parse_host_port(raw, 80) else {
        return false;
    };
    target.key == "localhost"
        || target.key == "127.0.0.1"
        || target.key == "::1"
        || target
            .key
            .parse::<std::net::IpAddr>()
            .map(|ip| canonical_ip(ip).is_loopback())
            .unwrap_or(false)
}

fn has_control_header(head_text: &str) -> bool {
    for line in head_text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case(CONTROL_HEADER) && value.trim() == "1" {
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
    let mut upload_kbps: Option<u64> = None;
    let mut burst_bytes: Option<usize> = None;
    let mut slice_bytes: Option<usize> = None;
    let mut connect_per_sec: Option<f64> = None;
    let mut updated = false;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').ok_or("invalid query param")?;
        match k {
            "upload_kbps" => {
                let kbps = v.parse::<u64>().map_err(|_| "invalid upload_kbps")?;
                if kbps > MAX_UPLOAD_KBPS {
                    return Err("upload_kbps out of range");
                }
                upload_kbps = Some(kbps);
                updated = true;
            }
            "burst_bytes" => {
                let burst = v.parse::<usize>().map_err(|_| "invalid burst_bytes")?;
                if burst > MAX_BURST_BYTES {
                    return Err("burst_bytes out of range");
                }
                burst_bytes = Some(burst);
                updated = true;
            }
            "slice_bytes" => {
                let slice = v.parse::<usize>().map_err(|_| "invalid slice_bytes")?;
                if slice > MAX_SLICE_BYTES {
                    return Err("slice_bytes out of range");
                }
                slice_bytes = Some(slice);
                updated = true;
            }
            "connect_per_sec" => {
                let rate = v.parse::<f64>().map_err(|_| "invalid connect_per_sec")?;
                if !rate.is_finite()
                    || rate < 0.0
                    || rate > MAX_CONNECT_PER_SEC
                    || (rate > 0.0 && rate < MIN_POSITIVE_CONNECT_PER_SEC)
                {
                    return Err("invalid connect_per_sec");
                }
                connect_per_sec = Some(if rate == 0.0 { 0.0 } else { rate });
                updated = true;
            }
            _ => return Err("unknown query param"),
        }
    }
    if !updated {
        return Err("no supported params");
    }
    if let Some(burst) = burst_bytes {
        ctx.limiter.set_burst_bytes(burst);
        if let Some(wd) = &ctx.windivert {
            wd.set_burst_bytes(burst);
        }
    }
    if let Some(slice) = slice_bytes {
        ctx.limiter.set_slice_bytes(slice);
    }
    if let Some(kbps) = upload_kbps {
        ctx.limiter.set_upload_kbps(kbps);
        if let Some(wd) = &ctx.windivert {
            wd.set_upload_kbps(kbps);
        }
    }
    if let Some(rate) = connect_per_sec {
        ctx.gate.set_connect_per_sec(rate);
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
    let _ = stream.set_read_timeout(Some(CONTROL_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONTROL_IO_TIMEOUT));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nX-NetRamp: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut buf = Vec::new();
    stream
        .take((MAX_CONTROL_RESP_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if buf.len() > MAX_CONTROL_RESP_BYTES {
        return Err("response too large".to_string());
    }
    let resp = String::from_utf8(buf).map_err(|e| format!("invalid utf8: {e}"))?;
    let (head, body) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "invalid http response".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let ok_proto = parts.next().is_some_and(|p| p.starts_with("HTTP/1."));
    let ok_code = parts.next() == Some("200");
    if !ok_proto || !ok_code {
        return Err(format!("{status_line}: {body}"));
    }
    Ok(body.to_string())
}
