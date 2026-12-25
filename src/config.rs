use std::net::SocketAddr;
use std::time::Duration;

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
            mount_env: true,
            headless: false,
            start_hidden: false,
        }
    }
}

pub fn kbps_to_bps(kbps: u64) -> f64 {
    (kbps as f64) * 1000.0 / 8.0
}

pub fn resolve_burst_bytes(rate_bps: f64, configured: usize) -> usize {
    if configured > 0 {
        return configured.max(512);
    }
    if rate_bps <= 0.0 {
        return 64 * 1024;
    }
    let auto = (rate_bps * 0.04).round() as usize;
    auto.clamp(3 * 1024, 24 * 1024)
}

pub fn resolve_slice_bytes(rate_bps: f64, burst_bytes: usize, configured: usize) -> usize {
    let raw = if configured > 0 {
        configured.max(256)
    } else if rate_bps <= 0.0 {
        32 * 1024
    } else {
        let auto = (rate_bps * 0.007).round() as usize;
        auto.clamp(512, 4 * 1024)
    };
    raw.min(burst_bytes.max(256))
}
