use std::net::SocketAddr;
use std::time::Duration;

pub const MAX_UPLOAD_KBPS: u64 = 10_000_000;
pub const MAX_BURST_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SLICE_BYTES: usize = 1024 * 1024;
pub const MIN_POSITIVE_CONNECT_PER_SEC: f64 = 1e-3;
pub const MAX_CONNECT_PER_SEC: f64 = 1_000_000.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    Proxy,
    WinDivert,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub mode: RunMode,
    pub listen: SocketAddr,
    pub upload_kbps: u64,
    pub burst_bytes: usize,
    pub slice_bytes: usize,
    pub fast_track_bytes: usize,
    pub fast_track_idle: Duration,
    pub connect_per_sec: f64,
    pub connect_burst: f64,
    pub max_conns: usize,
    pub max_conns_per_host: usize,
    pub connect_timeout: Duration,
    pub gate_timeout: Duration,
    pub bypass_hosts: Vec<String>,
    pub mount_env: bool,
    pub headless: bool,
    pub start_hidden: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: if cfg!(feature = "portable") {
                RunMode::WinDivert
            } else {
                RunMode::Proxy
            },
            listen: "127.0.0.1:18888".parse().unwrap(),
            upload_kbps: 1800,
            burst_bytes: 0,
            slice_bytes: 0,
            fast_track_bytes: 16 * 1024,
            fast_track_idle: Duration::from_millis(200),
            connect_per_sec: 10.0,
            connect_burst: 16.0,
            max_conns: 512,
            max_conns_per_host: 128,
            connect_timeout: Duration::from_millis(20_000),
            gate_timeout: Duration::from_millis(30_000),
            bypass_hosts: Vec::new(),
            mount_env: !cfg!(feature = "portable"),
            headless: false,
            start_hidden: false,
        }
    }
}

pub fn kbps_to_bps(kbps: u64) -> f64 {
    (kbps as f64) * 125.0
}

pub fn resolve_burst_bytes(rate_bps: f64, configured: usize) -> usize {
    if configured > 0 {
        return configured.clamp(512, MAX_BURST_BYTES);
    }
    if !(rate_bps > 0.0) || !rate_bps.is_finite() {
        return 64 * 1024;
    }
    let auto = (rate_bps * 0.04).round() as usize;
    auto.clamp(3 * 1024, 24 * 1024)
}

pub fn resolve_slice_bytes(rate_bps: f64, burst_bytes: usize, configured: usize) -> usize {
    let raw = if configured > 0 {
        configured.clamp(256, MAX_SLICE_BYTES)
    } else if !(rate_bps > 0.0) || !rate_bps.is_finite() {
        32 * 1024
    } else {
        let auto = (rate_bps * 0.007).round() as usize;
        auto.clamp(512, 4 * 1024)
    };
    raw.min(burst_bytes.max(256))
}

pub fn parse_custom_rate_kbps(input: &str) -> Result<u64, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("請輸入上限數值".to_string());
    }
    let lower = raw.to_ascii_lowercase();
    let (num_str, multiplier) = if let Some(s) = lower.strip_suffix("mbps") {
        (s.trim(), 1000.0)
    } else if let Some(s) = lower.strip_suffix('m') {
        (s.trim(), 1000.0)
    } else if let Some(s) = lower.strip_suffix("kbps") {
        (s.trim(), 1.0)
    } else if let Some(s) = lower.strip_suffix('k') {
        (s.trim(), 1.0)
    } else {
        (lower.as_str(), 1000.0)
    };
    if num_str.is_empty() {
        return Err("格式無效，例: 1.5 或 800k".to_string());
    }
    let val = num_str
        .parse::<f64>()
        .map_err(|_| "格式無效，例: 1.5 或 800k".to_string())?;
    if !val.is_finite() || val < 0.0 {
        return Err("數值須為非負數字".to_string());
    }
    if val == 0.0 {
        return Ok(0);
    }
    let kbps_f = (val * multiplier).round();
    if !kbps_f.is_finite() || kbps_f > MAX_UPLOAD_KBPS as f64 {
        return Err(format!("上限不可超過 {} Mbps", MAX_UPLOAD_KBPS / 1000));
    }
    let kbps = kbps_f as u64;
    if kbps == 0 {
        return Err("數值過小，不限請輸入 0".to_string());
    }
    Ok(kbps)
}

pub fn format_rate_input_mbps(kbps: u64) -> String {
    if kbps == 0 {
        return "0".to_string();
    }
    let whole = kbps / 1000;
    let frac = kbps % 1000;
    if frac == 0 {
        format!("{whole}")
    } else {
        let mut frac_str = format!("{frac:03}");
        while frac_str.ends_with('0') {
            frac_str.pop();
        }
        format!("{whole}.{frac_str}")
    }
}
