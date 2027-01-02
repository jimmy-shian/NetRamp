use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::net_util::{format_bytes, format_rate_bps, lock_unpoison, wide};

const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const WINHTTP_FLAG_REFRESH: u32 = 0x0000_0100;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
const WINHTTP_OPTION_REDIRECT_POLICY_NEVER: u32 = 0;
const WINHTTP_OPTION_DISABLE_FEATURE: u32 = 63;
const WINHTTP_DISABLE_KEEP_ALIVE: u32 = 0x0000_0002;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

const ERROR_WINHTTP_TIMEOUT: u32 = 12002;
const ERROR_WINHTTP_NAME_NOT_RESOLVED: u32 = 12007;
const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
const ERROR_WINHTTP_CONNECTION_ERROR: u32 = 12030;
const ERROR_WINHTTP_SECURE_FAILURE: u32 = 12175;

const PROBE_TIMEOUT_MS: i32 = 3000;
const TRANSFER_SEND_TIMEOUT_MS: i32 = 8000;
const TRANSFER_RECV_TIMEOUT_MS: i32 = 8000;
const DOWNLOAD_DURATION: Duration = Duration::from_secs(5);
const UPLOAD_DURATION: Duration = Duration::from_secs(5);
const DOWNLOAD_CHUNK_BYTES: usize = 25 * 1024 * 1024;
const DOWNLOAD_READ_BUF: usize = 32 * 1024;
const UPLOAD_SLICE_BYTES: usize = 16 * 1024;
const UPLOAD_MIN_POST_BYTES: usize = 32 * 1024;
const UPLOAD_MAX_POST_BYTES: usize = 2 * 1024 * 1024;
const RATE_WINDOW: Duration = Duration::from_millis(800);
const SAMPLE_INTERVAL: Duration = Duration::from_millis(200);
const MAX_SAMPLES: usize = 120;
const PEAK_WARMUP: Duration = Duration::from_millis(300);

const HTTP_PROBES: [(&str, u16, &str, bool); 2] = [
    ("cp.cloudflare.com", 80, "/generate_204", true),
    ("www.msftconnecttest.com", 80, "/connecttest.txt", false),
];
const SPEED_HOST: &str = "speed.cloudflare.com";
const SPEED_PORT: u16 = 443;
const HTTPS_PING_PATH: &str = "/__down?bytes=0";
const UPLOAD_PATH: &str = "/__up";

#[repr(C)]
struct SystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
    fn GetLocalTime(lp_system_time: *mut SystemTime);
}

#[link(name = "winhttp")]
extern "system" {
    fn WinHttpOpen(
        psz_agent_w: *const u16,
        dw_access_type: u32,
        psz_proxy_w: *const u16,
        psz_proxy_bypass_w: *const u16,
        dw_flags: u32,
    ) -> isize;
    fn WinHttpSetTimeouts(
        h_internet: isize,
        n_resolve_timeout: i32,
        n_connect_timeout: i32,
        n_send_timeout: i32,
        n_receive_timeout: i32,
    ) -> i32;
    fn WinHttpSetOption(
        h_internet: isize,
        dw_option: u32,
        lp_buffer: *const c_void,
        dw_buffer_length: u32,
    ) -> i32;
    fn WinHttpConnect(
        h_session: isize,
        pswz_server_name: *const u16,
        n_server_port: u16,
        dw_reserved: u32,
    ) -> isize;
    fn WinHttpOpenRequest(
        h_connect: isize,
        pwsz_verb: *const u16,
        pwsz_object_name: *const u16,
        pwsz_version: *const u16,
        pwsz_referrer: *const u16,
        ppwsz_accept_types: *const *const u16,
        dw_flags: u32,
    ) -> isize;
    fn WinHttpSendRequest(
        h_request: isize,
        lpsz_headers: *const u16,
        dw_headers_length: u32,
        lp_optional: *const c_void,
        dw_optional_length: u32,
        dw_total_length: u32,
        dw_context: usize,
    ) -> i32;
    fn WinHttpWriteData(
        h_request: isize,
        lp_buffer: *const c_void,
        dw_number_of_bytes_to_write: u32,
        lpdw_number_of_bytes_written: *mut u32,
    ) -> i32;
    fn WinHttpReceiveResponse(h_request: isize, lp_reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        h_request: isize,
        dw_info_level: u32,
        pwsz_name: *const u16,
        lp_buffer: *mut c_void,
        lpdw_buffer_length: *mut u32,
        lpdw_index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(
        h_request: isize,
        lp_buffer: *mut c_void,
        dw_number_of_bytes_to_read: u32,
        lpdw_number_of_bytes_read: *mut u32,
    ) -> i32;
    fn WinHttpCloseHandle(h_internet: isize) -> i32;
}

struct WinHttpHandle(isize);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpeedTestMode {
    ConnectivityOnly,
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpeedTestPhase {
    Idle,
    ProbingHttp,
    ProbingHttps,
    Downloading,
    Uploading,
    Done,
    Cancelled,
}

impl SpeedTestPhase {
    pub fn label(self) -> &'static str {
        match self {
            SpeedTestPhase::Idle => "待命",
            SpeedTestPhase::ProbingHttp => "偵測 HTTP 連通",
            SpeedTestPhase::ProbingHttps => "偵測 HTTPS 延遲",
            SpeedTestPhase::Downloading => "下載測速中",
            SpeedTestPhase::Uploading => "上傳測速中",
            SpeedTestPhase::Done => "測試完成",
            SpeedTestPhase::Cancelled => "已停止",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectivityStatus {
    Unknown,
    Online,
    CaptivePortal,
    DnsError,
    Timeout,
    Offline,
}

impl ConnectivityStatus {
    pub fn label(self) -> &'static str {
        match self {
            ConnectivityStatus::Unknown => "待命",
            ConnectivityStatus::Online => "正常",
            ConnectivityStatus::CaptivePortal => "疑似受限",
            ConnectivityStatus::DnsError => "DNS 失敗",
            ConnectivityStatus::Timeout => "連線逾時",
            ConnectivityStatus::Offline => "無外網",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepStatus {
    Pending,
    Running,
    Ok,
    Warn,
    Failed,
    Skipped,
}

impl StepStatus {
    pub fn label(self) -> &'static str {
        match self {
            StepStatus::Pending => "待測",
            StepStatus::Running => "測試中",
            StepStatus::Ok => "正常",
            StepStatus::Warn => "受限",
            StepStatus::Failed => "失敗",
            StepStatus::Skipped => "略過",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SpeedSample {
    pub elapsed_ms: u64,
    pub down_bps: Option<u64>,
    pub up_bps: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct StepResult {
    pub label: &'static str,
    pub target: String,
    pub status: StepStatus,
    pub metric: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct SpeedTestSnapshot {
    pub phase: SpeedTestPhase,
    pub running: bool,
    pub connectivity: ConnectivityStatus,
    pub connectivity_detail: String,
    pub latency_ms: Option<u64>,
    pub current_down_bps: u64,
    pub avg_down_bps: u64,
    pub peak_down_bps: u64,
    pub down_bytes: u64,
    pub down_progress: f32,
    pub current_up_bps: u64,
    pub avg_up_bps: u64,
    pub peak_up_bps: u64,
    pub up_bytes: u64,
    pub up_progress: f32,
    pub elapsed_ms: u64,
    pub last_finished_hms: Option<String>,
    pub error_msg: Option<String>,
    pub steps: [StepResult; 4],
    pub samples: Vec<SpeedSample>,
}

impl SpeedTestSnapshot {
    fn idle() -> Self {
        Self {
            phase: SpeedTestPhase::Idle,
            running: false,
            connectivity: ConnectivityStatus::Unknown,
            connectivity_detail: "點擊右側按鈕才連線，待機 0 佔用".to_string(),
            latency_ms: None,
            current_down_bps: 0,
            avg_down_bps: 0,
            peak_down_bps: 0,
            down_bytes: 0,
            down_progress: 0.0,
            current_up_bps: 0,
            avg_up_bps: 0,
            peak_up_bps: 0,
            up_bytes: 0,
            up_progress: 0.0,
            elapsed_ms: 0,
            last_finished_hms: None,
            error_msg: None,
            steps: default_steps(),
            samples: Vec::new(),
        }
    }
}

fn default_steps() -> [StepResult; 4] {
    [
        StepResult {
            label: "HTTP 連通",
            target: "cp.cloudflare.com".to_string(),
            status: StepStatus::Pending,
            metric: "--".to_string(),
            detail: "尚未測試".to_string(),
        },
        StepResult {
            label: "HTTPS 延遲",
            target: SPEED_HOST.to_string(),
            status: StepStatus::Pending,
            metric: "--".to_string(),
            detail: "尚未測試".to_string(),
        },
        StepResult {
            label: "下載測速",
            target: SPEED_HOST.to_string(),
            status: StepStatus::Pending,
            metric: "--".to_string(),
            detail: "尚未測試".to_string(),
        },
        StepResult {
            label: "上傳測速",
            target: SPEED_HOST.to_string(),
            status: StepStatus::Pending,
            metric: "--".to_string(),
            detail: "尚未測試".to_string(),
        },
    ]
}

struct ControllerInner {
    snapshot: SpeedTestSnapshot,
    cancel: Arc<AtomicBool>,
    run_seq: u64,
}

pub struct SpeedTestController {
    inner: Arc<Mutex<ControllerInner>>,
}

impl SpeedTestController {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ControllerInner {
                snapshot: SpeedTestSnapshot::idle(),
                cancel: Arc::new(AtomicBool::new(false)),
                run_seq: 0,
            })),
        }
    }

    pub fn is_running(&self) -> bool {
        lock_unpoison(&self.inner).snapshot.running
    }

    pub fn snapshot(&self) -> SpeedTestSnapshot {
        lock_unpoison(&self.inner).snapshot.clone()
    }

    pub fn cancel(&self) {
        let cancel = {
            let guard = lock_unpoison(&self.inner);
            if !guard.snapshot.running {
                return;
            }
            Arc::clone(&guard.cancel)
        };
        cancel.store(true, Ordering::Release);
    }

    pub fn reset_idle(&self) {
        let mut guard = lock_unpoison(&self.inner);
        if !guard.snapshot.running {
            guard.snapshot = SpeedTestSnapshot::idle();
        }
    }

    pub fn start(&self, mode: SpeedTestMode) -> bool {
        let (run_seq, cancel) = {
            let mut guard = lock_unpoison(&self.inner);
            if guard.snapshot.running {
                return false;
            }
            guard.run_seq = guard.run_seq.saturating_add(1);
            let run_seq = guard.run_seq;
            let cancel = Arc::new(AtomicBool::new(false));
            guard.cancel = Arc::clone(&cancel);
            let mut snap = SpeedTestSnapshot::idle();
            snap.running = true;
            snap.phase = SpeedTestPhase::ProbingHttp;
            snap.connectivity_detail = "正在偵測外網連通狀態...".to_string();
            snap.steps[0].status = StepStatus::Running;
            snap.steps[0].detail = "偵測中...".to_string();
            if mode == SpeedTestMode::ConnectivityOnly {
                snap.steps[2].status = StepStatus::Skipped;
                snap.steps[2].detail = "僅測連通".to_string();
                snap.steps[3].status = StepStatus::Skipped;
                snap.steps[3].detail = "僅測連通".to_string();
            }
            guard.snapshot = snap;
            (run_seq, cancel)
        };
        let inner = Arc::clone(&self.inner);
        let spawn_res = thread::Builder::new()
            .name("netramp-speedtest".to_string())
            .stack_size(512 * 1024)
            .spawn(move || {
                run_speedtest(inner, run_seq, mode, cancel);
            });
        if let Err(err) = spawn_res {
            let mut guard = lock_unpoison(&self.inner);
            if guard.run_seq == run_seq {
                guard.snapshot.running = false;
                guard.snapshot.phase = SpeedTestPhase::Done;
                guard.snapshot.connectivity = ConnectivityStatus::Offline;
                guard.snapshot.error_msg = Some(format!("建立測速執行緒失敗: {err}"));
                guard.snapshot.connectivity_detail = format!("啟動失敗: {err}");
            }
            return false;
        }
        true
    }
}

impl Default for SpeedTestController {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SpeedTestController {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub fn classify_winhttp_error(code: u32) -> (ConnectivityStatus, &'static str) {
    match code {
        ERROR_WINHTTP_NAME_NOT_RESOLVED => (ConnectivityStatus::DnsError, "DNS 解析失敗"),
        ERROR_WINHTTP_TIMEOUT => (ConnectivityStatus::Timeout, "連線逾時"),
        ERROR_WINHTTP_SECURE_FAILURE => (
            ConnectivityStatus::CaptivePortal,
            "TLS 憑證異常，可能需登入",
        ),
        ERROR_WINHTTP_CANNOT_CONNECT | ERROR_WINHTTP_CONNECTION_ERROR => {
            (ConnectivityStatus::Offline, "無法連線至外網")
        }
        _ => (ConnectivityStatus::Offline, "網路請求失敗"),
    }
}

pub fn evaluate_http_probe(
    status_code: u32,
    body: &[u8],
    expect_204: bool,
) -> (ConnectivityStatus, StepStatus, String) {
    if (300..400).contains(&status_code) {
        return (
            ConnectivityStatus::CaptivePortal,
            StepStatus::Warn,
            format!("HTTP {status_code} 導向登入頁"),
        );
    }
    if expect_204 {
        if status_code == 204 {
            return (
                ConnectivityStatus::Online,
                StepStatus::Ok,
                "HTTP 204 正常".to_string(),
            );
        }
        if status_code == 200 {
            return (
                ConnectivityStatus::CaptivePortal,
                StepStatus::Warn,
                "HTTP 200 異常回應，疑似攔截".to_string(),
            );
        }
        return (
            ConnectivityStatus::Offline,
            StepStatus::Failed,
            format!("HTTP {status_code}"),
        );
    }
    if status_code == 200 {
        let text = String::from_utf8_lossy(body);
        if text.trim_start().starts_with("Microsoft Connect Test") {
            return (
                ConnectivityStatus::Online,
                StepStatus::Ok,
                "HTTP 200 正常".to_string(),
            );
        }
        return (
            ConnectivityStatus::CaptivePortal,
            StepStatus::Warn,
            "內容不符，疑似需登入".to_string(),
        );
    }
    (
        ConnectivityStatus::Offline,
        StepStatus::Failed,
        format!("HTTP {status_code}"),
    )
}

pub fn compute_rolling_bps(window: &VecDeque<(Instant, u64)>, now: Instant) -> u64 {
    let Some(&(oldest, _)) = window.front() else {
        return 0;
    };
    let elapsed = now.saturating_duration_since(oldest).as_secs_f64();
    if elapsed < 0.05 {
        return 0;
    }
    let total: u64 = window
        .iter()
        .map(|(_, bytes)| *bytes)
        .fold(0u64, u64::saturating_add);
    (total as f64 / elapsed).round().max(0.0) as u64
}

fn push_rate_sample(window: &mut VecDeque<(Instant, u64)>, now: Instant, bytes: u64) {
    if bytes > 0 {
        window.push_back((now, bytes));
    }
    while let Some(&(t, _)) = window.front() {
        if now.saturating_duration_since(t) > RATE_WINDOW {
            window.pop_front();
        } else {
            break;
        }
    }
}

fn push_chart_sample(samples: &mut Vec<SpeedSample>, sample: SpeedSample) {
    if samples.len() >= MAX_SAMPLES {
        let mut compacted = Vec::with_capacity(MAX_SAMPLES / 2 + 1);
        for (i, item) in samples.drain(..).enumerate() {
            if i % 2 == 0 {
                compacted.push(item);
            }
        }
        *samples = compacted;
    }
    samples.push(sample);
}

fn local_time_hms() -> String {
    let mut st = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe { GetLocalTime(&mut st) };
    format!("{:02}:{:02}:{:02}", st.hour, st.minute, st.second)
}

fn update_snap(inner: &Arc<Mutex<ControllerInner>>, run_seq: u64, f: impl FnOnce(&mut SpeedTestSnapshot)) {
    let mut guard = lock_unpoison(inner);
    if guard.run_seq == run_seq {
        f(&mut guard.snapshot);
    }
}

fn finish_run(
    inner: &Arc<Mutex<ControllerInner>>,
    run_seq: u64,
    cancelled: bool,
    started: Instant,
) {
    update_snap(inner, run_seq, |snap| {
        snap.running = false;
        snap.current_down_bps = 0;
        snap.current_up_bps = 0;
        snap.elapsed_ms = started.elapsed().as_millis() as u64;
        snap.phase = if cancelled {
            SpeedTestPhase::Cancelled
        } else {
            SpeedTestPhase::Done
        };
        snap.last_finished_hms = Some(local_time_hms());
        if cancelled {
            for step in &mut snap.steps {
                if step.status == StepStatus::Running {
                    step.status = StepStatus::Skipped;
                    step.detail = "已手動停止".to_string();
                }
            }
        }
    });
}

fn open_session() -> Result<WinHttpHandle, u32> {
    let agent = wide("NetRamp/1.0");
    let h = unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if h == 0 {
        return Err(unsafe { GetLastError() });
    }
    let session = WinHttpHandle(h);
    unsafe {
        WinHttpSetTimeouts(
            session.0,
            PROBE_TIMEOUT_MS,
            PROBE_TIMEOUT_MS,
            TRANSFER_SEND_TIMEOUT_MS,
            TRANSFER_RECV_TIMEOUT_MS,
        );
    }
    Ok(session)
}

fn open_request(
    connect: &WinHttpHandle,
    verb: &str,
    path: &str,
    secure: bool,
    disable_redirect: bool,
) -> Result<WinHttpHandle, u32> {
    let verb_w = wide(verb);
    let path_w = wide(path);
    let flags = WINHTTP_FLAG_REFRESH | if secure { WINHTTP_FLAG_SECURE } else { 0 };
    let h = unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
        )
    };
    if h == 0 {
        return Err(unsafe { GetLastError() });
    }
    let req = WinHttpHandle(h);
    if disable_redirect {
        let policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        unsafe {
            WinHttpSetOption(
                req.0,
                WINHTTP_OPTION_REDIRECT_POLICY,
                (&policy as *const u32) as *const c_void,
                std::mem::size_of::<u32>() as u32,
            );
        }
    }
    Ok(req)
}

fn query_status_code(req: &WinHttpHandle) -> Result<u32, u32> {
    let mut status: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let mut idx: u32 = 0;
    let ok = unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status as *mut u32) as *mut c_void,
            &mut size,
            &mut idx,
        )
    };
    if ok == 0 {
        return Err(unsafe { GetLastError() });
    }
    Ok(status)
}

fn connect_host(session: &WinHttpHandle, host: &str, port: u16) -> Result<WinHttpHandle, u32> {
    let host_w = wide(host);
    let h = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) };
    if h == 0 {
        return Err(unsafe { GetLastError() });
    }
    Ok(WinHttpHandle(h))
}

fn run_http_probe(session: &WinHttpHandle) -> (ConnectivityStatus, StepStatus, String, String, Option<u64>) {
    let mut last_conn = ConnectivityStatus::Offline;
    let mut last_host = HTTP_PROBES[0].0.to_string();
    let mut last_detail = "無法連線".to_string();
    for (host, port, path, expect_204) in HTTP_PROBES {
        last_host = host.to_string();
        let t0 = Instant::now();
        let connect = match connect_host(session, host, port) {
            Ok(c) => c,
            Err(code) => {
                let (conn, msg) = classify_winhttp_error(code);
                last_conn = conn;
                last_detail = format!("{msg} ({code})");
                continue;
            }
        };
        let req = match open_request(&connect, "GET", path, false, true) {
            Ok(r) => r,
            Err(code) => {
                let (conn, msg) = classify_winhttp_error(code);
                last_conn = conn;
                last_detail = format!("{msg} ({code})");
                continue;
            }
        };
        let sent = unsafe {
            WinHttpSendRequest(req.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0)
        };
        if sent == 0 {
            let code = unsafe { GetLastError() };
            let (conn, msg) = classify_winhttp_error(code);
            last_conn = conn;
            last_detail = format!("{msg} ({code})");
            continue;
        }
        if unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) } == 0 {
            let code = unsafe { GetLastError() };
            let (conn, msg) = classify_winhttp_error(code);
            last_conn = conn;
            last_detail = format!("{msg} ({code})");
            continue;
        }
        let rtt_ms = t0.elapsed().as_millis() as u64;
        let status = match query_status_code(&req) {
            Ok(s) => s,
            Err(code) => {
                let (conn, msg) = classify_winhttp_error(code);
                last_conn = conn;
                last_detail = format!("{msg} ({code})");
                continue;
            }
        };
        let mut body = Vec::new();
        if !expect_204 && status == 200 {
            let mut buf = [0u8; 256];
            let mut read = 0u32;
            if unsafe {
                WinHttpReadData(req.0, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut read)
            } != 0
                && read > 0
            {
                body.extend_from_slice(&buf[..read as usize]);
            }
        }
        let (conn, step_st, detail) = evaluate_http_probe(status, &body, expect_204);
        return (conn, step_st, last_host, detail, Some(rtt_ms));
    }
    (last_conn, StepStatus::Failed, last_host, last_detail, None)
}

fn single_https_ping(connect: &WinHttpHandle) -> Result<(u32, u64), u32> {
    let t0 = Instant::now();
    let req = open_request(connect, "GET", HTTPS_PING_PATH, true, true)?;
    let sent = unsafe {
        WinHttpSendRequest(req.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0)
    };
    if sent == 0 {
        return Err(unsafe { GetLastError() });
    }
    if unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) } == 0 {
        return Err(unsafe { GetLastError() });
    }
    let ms = t0.elapsed().as_millis() as u64;
    let status = query_status_code(&req)?;
    let mut drain = [0u8; 256];
    let mut read = 0u32;
    let _ = unsafe {
        WinHttpReadData(req.0, drain.as_mut_ptr() as *mut c_void, drain.len() as u32, &mut read)
    };
    Ok((status, ms))
}

fn run_speedtest(
    inner: Arc<Mutex<ControllerInner>>,
    run_seq: u64,
    mode: SpeedTestMode,
    cancel: Arc<AtomicBool>,
) {
    let started = Instant::now();
    let session = match open_session() {
        Ok(s) => s,
        Err(code) => {
            update_snap(&inner, run_seq, |snap| {
                snap.connectivity = ConnectivityStatus::Offline;
                snap.connectivity_detail = format!("初始化 WinHTTP 失敗 ({code})");
                snap.steps[0].status = StepStatus::Failed;
                snap.steps[0].detail = format!("錯誤碼 {code}");
                snap.error_msg = Some(format!("WinHTTP 錯誤碼 {code}"));
            });
            finish_run(&inner, run_seq, false, started);
            return;
        }
    };
    unsafe {
        WinHttpSetTimeouts(
            session.0,
            PROBE_TIMEOUT_MS,
            PROBE_TIMEOUT_MS,
            PROBE_TIMEOUT_MS,
            PROBE_TIMEOUT_MS,
        );
    }

    let (http_conn, http_step, http_host, http_detail, http_rtt) = run_http_probe(&session);
    if cancel.load(Ordering::Acquire) {
        finish_run(&inner, run_seq, true, started);
        return;
    }
    update_snap(&inner, run_seq, |snap| {
        snap.elapsed_ms = started.elapsed().as_millis() as u64;
        snap.connectivity = http_conn;
        snap.steps[0].target = http_host;
        snap.steps[0].status = http_step;
        snap.steps[0].metric = http_rtt
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "--".to_string());
        snap.steps[0].detail = http_detail.clone();
        snap.phase = SpeedTestPhase::ProbingHttps;
        snap.steps[1].status = StepStatus::Running;
        snap.steps[1].detail = "偵測中...".to_string();
    });

    let https_connect = match connect_host(&session, SPEED_HOST, SPEED_PORT) {
        Ok(c) => Some(c),
        Err(code) => {
            let (conn, msg) = classify_winhttp_error(code);
            update_snap(&inner, run_seq, |snap| {
                snap.steps[1].status = StepStatus::Failed;
                snap.steps[1].detail = format!("{msg} ({code})");
                if http_conn != ConnectivityStatus::Online {
                    snap.connectivity = conn;
                }
            });
            None
        }
    };

    let mut https_ok = false;
    let mut https_rtt_ms = None;
    let mut https_err_detail = String::new();
    if let Some(ref conn_handle) = https_connect {
        match single_https_ping(conn_handle) {
            Ok((status, first_ms)) => {
                if (200..300).contains(&status) {
                    https_ok = true;
                    let second_ms = single_https_ping(conn_handle)
                        .ok()
                        .filter(|(s, _)| (200..300).contains(s))
                        .map(|(_, ms)| ms);
                    https_rtt_ms = Some(second_ms.unwrap_or(first_ms));
                } else if (300..400).contains(&status) {
                    https_err_detail = format!("HTTP {status} 導向登入頁");
                } else {
                    https_err_detail = format!("HTTP {status}");
                }
            }
            Err(code) => {
                let (_, msg) = classify_winhttp_error(code);
                https_err_detail = format!("{msg} ({code})");
                if http_conn != ConnectivityStatus::Online && code == ERROR_WINHTTP_SECURE_FAILURE {
                    update_snap(&inner, run_seq, |snap| {
                        snap.connectivity = ConnectivityStatus::CaptivePortal;
                    });
                }
            }
        }
    }

    if cancel.load(Ordering::Acquire) {
        finish_run(&inner, run_seq, true, started);
        return;
    }

    let final_conn = if http_conn == ConnectivityStatus::Online && https_ok {
        ConnectivityStatus::Online
    } else if http_conn == ConnectivityStatus::CaptivePortal {
        ConnectivityStatus::CaptivePortal
    } else if https_ok {
        ConnectivityStatus::Online
    } else {
        http_conn
    };
    let summary_detail = match (http_conn, https_ok) {
        (ConnectivityStatus::Online, true) => "HTTP 與 HTTPS 皆正常連通".to_string(),
        (ConnectivityStatus::Online, false) => "HTTP 正常，HTTPS 測試異常".to_string(),
        (ConnectivityStatus::CaptivePortal, _) => "偵測到導向登入頁或憑證異常".to_string(),
        (_, true) => "HTTPS 正常連通 (HTTP 探測受限)".to_string(),
        (ConnectivityStatus::DnsError, _) => "無法解析網域，請檢查 DNS 或線路".to_string(),
        (ConnectivityStatus::Timeout, _) => "連線逾時，可能斷線或網路阻塞".to_string(),
        _ => "有區域連線但無法連上外網".to_string(),
    };

    update_snap(&inner, run_seq, |snap| {
        snap.elapsed_ms = started.elapsed().as_millis() as u64;
        snap.connectivity = final_conn;
        snap.connectivity_detail = summary_detail;
        if let Some(ms) = https_rtt_ms {
            snap.latency_ms = Some(ms);
            snap.steps[1].status = StepStatus::Ok;
            snap.steps[1].metric = format!("{ms} ms");
            snap.steps[1].detail = "TLS 200 正常".to_string();
        } else {
            if https_ok || http_rtt.is_some() {
                snap.latency_ms = http_rtt;
            }
            if snap.steps[1].status == StepStatus::Running {
                snap.steps[1].status = if final_conn == ConnectivityStatus::CaptivePortal {
                    StepStatus::Warn
                } else {
                    StepStatus::Failed
                };
                if !https_err_detail.is_empty() {
                    snap.steps[1].detail = https_err_detail;
                }
            }
        }
    });

    if mode == SpeedTestMode::ConnectivityOnly {
        finish_run(&inner, run_seq, false, started);
        return;
    }

    if !https_ok {
        update_snap(&inner, run_seq, |snap| {
            snap.steps[2].status = StepStatus::Skipped;
            snap.steps[2].detail = "外網未通，已略過".to_string();
            snap.steps[3].status = StepStatus::Skipped;
            snap.steps[3].detail = "外網未通，已略過".to_string();
        });
        finish_run(&inner, run_seq, false, started);
        return;
    }

    unsafe {
        WinHttpSetTimeouts(
            session.0,
            PROBE_TIMEOUT_MS,
            PROBE_TIMEOUT_MS,
            TRANSFER_SEND_TIMEOUT_MS,
            TRANSFER_RECV_TIMEOUT_MS,
        );
    }
    let Some(speed_conn) = https_connect else {
        finish_run(&inner, run_seq, false, started);
        return;
    };

    run_download_phase(&inner, run_seq, &speed_conn, &cancel, started);
    if cancel.load(Ordering::Acquire) {
        finish_run(&inner, run_seq, true, started);
        return;
    }

    run_upload_phase(&inner, run_seq, &cancel, started);
    let was_cancelled = cancel.load(Ordering::Acquire);
    finish_run(&inner, run_seq, was_cancelled, started);
}

fn run_download_phase(
    inner: &Arc<Mutex<ControllerInner>>,
    run_seq: u64,
    connect: &WinHttpHandle,
    cancel: &AtomicBool,
    test_started: Instant,
) {
    update_snap(inner, run_seq, |snap| {
        snap.phase = SpeedTestPhase::Downloading;
        snap.steps[2].status = StepStatus::Running;
        snap.steps[2].detail = "接收資料中...".to_string();
    });

    let phase_start = Instant::now();
    let mut transfer_start: Option<Instant> = None;
    let mut total_bytes: u64 = 0;
    let mut peak_bps: u64 = 0;
    let mut window: VecDeque<(Instant, u64)> = VecDeque::new();
    let mut last_sample = Instant::now() - SAMPLE_INTERVAL;
    let mut buf = vec![0u8; DOWNLOAD_READ_BUF];
    let path = format!("/__down?bytes={DOWNLOAD_CHUNK_BYTES}");
    let mut last_error: Option<String> = None;

    while phase_start.elapsed() < DOWNLOAD_DURATION && !cancel.load(Ordering::Acquire) {
        let req = match open_request(connect, "GET", &path, true, false) {
            Ok(r) => r,
            Err(code) => {
                let (_, msg) = classify_winhttp_error(code);
                last_error = Some(format!("{msg} ({code})"));
                break;
            }
        };
        let disable = WINHTTP_DISABLE_KEEP_ALIVE;
        unsafe {
            WinHttpSetOption(
                req.0,
                WINHTTP_OPTION_DISABLE_FEATURE,
                (&disable as *const u32) as *const c_void,
                std::mem::size_of::<u32>() as u32,
            );
        }
        if unsafe { WinHttpSendRequest(req.0, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) } == 0
        {
            let code = unsafe { GetLastError() };
            let (_, msg) = classify_winhttp_error(code);
            last_error = Some(format!("{msg} ({code})"));
            break;
        }
        if unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) } == 0 {
            let code = unsafe { GetLastError() };
            let (_, msg) = classify_winhttp_error(code);
            last_error = Some(format!("{msg} ({code})"));
            break;
        }
        match query_status_code(&req) {
            Ok(s) if (200..300).contains(&s) => {}
            Ok(s) => {
                last_error = Some(format!("HTTP {s}"));
                break;
            }
            Err(code) => {
                let (_, msg) = classify_winhttp_error(code);
                last_error = Some(format!("{msg} ({code})"));
                break;
            }
        }
        loop {
            if cancel.load(Ordering::Acquire) || phase_start.elapsed() >= DOWNLOAD_DURATION {
                break;
            }
            let mut read: u32 = 0;
            let ok = unsafe {
                WinHttpReadData(
                    req.0,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut read,
                )
            };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                let (_, msg) = classify_winhttp_error(code);
                last_error = Some(format!("{msg} ({code})"));
                break;
            }
            if read == 0 {
                break;
            }
            let now = Instant::now();
            let t_start = *transfer_start.get_or_insert(now);
            total_bytes = total_bytes.saturating_add(read as u64);
            push_rate_sample(&mut window, now, read as u64);
            if now.saturating_duration_since(last_sample) >= SAMPLE_INTERVAL {
                last_sample = now;
                let cur_bps = compute_rolling_bps(&window, now);
                let dt = now.saturating_duration_since(t_start).as_secs_f64();
                let avg_bps = if dt >= 0.05 {
                    (total_bytes as f64 / dt).round() as u64
                } else {
                    0
                };
                if now.saturating_duration_since(t_start) >= PEAK_WARMUP && cur_bps > peak_bps {
                    peak_bps = cur_bps;
                }
                let progress = (phase_start.elapsed().as_secs_f32()
                    / DOWNLOAD_DURATION.as_secs_f32())
                .clamp(0.0, 1.0);
                let elapsed_ms = test_started.elapsed().as_millis() as u64;
                update_snap(inner, run_seq, |snap| {
                    snap.elapsed_ms = elapsed_ms;
                    snap.current_down_bps = cur_bps;
                    snap.avg_down_bps = avg_bps;
                    snap.peak_down_bps = peak_bps;
                    snap.down_bytes = total_bytes;
                    snap.down_progress = progress;
                    snap.steps[2].metric = format_rate_bps(cur_bps);
                    snap.steps[2].detail = format!("已收 {}", format_bytes(total_bytes));
                    push_chart_sample(
                        &mut snap.samples,
                        SpeedSample {
                            elapsed_ms,
                            down_bps: Some(cur_bps),
                            up_bps: None,
                        },
                    );
                });
            }
        }
        if last_error.is_some() {
            break;
        }
    }

    if cancel.load(Ordering::Acquire) {
        return;
    }
    let dt = transfer_start
        .map(|t| t.elapsed().as_secs_f64())
        .unwrap_or(0.0);
    let avg_bps = if total_bytes > 0 && dt >= 0.05 {
        (total_bytes as f64 / dt).round() as u64
    } else {
        0
    };
    if avg_bps > peak_bps {
        peak_bps = avg_bps;
    }
    let ok = total_bytes > 0 && (last_error.is_none() || dt >= 1.0);
    update_snap(inner, run_seq, |snap| {
        snap.current_down_bps = 0;
        snap.avg_down_bps = avg_bps;
        snap.peak_down_bps = peak_bps;
        snap.down_bytes = total_bytes;
        snap.down_progress = 1.0;
        snap.steps[2].status = if ok { StepStatus::Ok } else { StepStatus::Failed };
        snap.steps[2].metric = if avg_bps > 0 {
            format_rate_bps(avg_bps)
        } else {
            "--".to_string()
        };
        snap.steps[2].detail = if let Some(err) = last_error {
            if total_bytes > 0 {
                format!("已收 {} ({err})", format_bytes(total_bytes))
            } else {
                err
            }
        } else {
            format!(
                "已收 {} · 峰值 {} · {:.1}s",
                format_bytes(total_bytes),
                format_rate_bps(peak_bps),
                dt
            )
        };
    });
}

fn run_upload_phase(
    inner: &Arc<Mutex<ControllerInner>>,
    run_seq: u64,
    cancel: &AtomicBool,
    test_started: Instant,
) {
    update_snap(inner, run_seq, |snap| {
        snap.phase = SpeedTestPhase::Uploading;
        snap.steps[3].status = StepStatus::Running;
        snap.steps[3].detail = "傳送資料中...".to_string();
    });

    let mut _session = match open_session() {
        Ok(s) => s,
        Err(code) => {
            update_snap(inner, run_seq, |snap| {
                snap.steps[3].status = StepStatus::Failed;
                snap.steps[3].detail = format!("建立連線失敗 ({code})");
            });
            return;
        }
    };
    let mut connect = match connect_host(&_session, SPEED_HOST, SPEED_PORT) {
        Ok(c) => c,
        Err(code) => {
            let (_, msg) = classify_winhttp_error(code);
            update_snap(inner, run_seq, |snap| {
                snap.steps[3].status = StepStatus::Failed;
                snap.steps[3].detail = format!("{msg} ({code})");
            });
            return;
        }
    };

    let phase_start = Instant::now();
    let mut acked_bytes: u64 = 0;
    let mut sent_bytes: u64 = 0;
    let mut peak_bps: u64 = 0;
    let mut post_size = UPLOAD_MIN_POST_BYTES;
    let mut window: VecDeque<(Instant, u64)> = VecDeque::new();
    let mut last_sample = Instant::now() - SAMPLE_INTERVAL;
    let payload: Vec<u8> = (0..UPLOAD_SLICE_BYTES)
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let hdr = wide("Content-Type: application/octet-stream\r\n");
    let mut last_error: Option<String> = None;
    let mut retried = false;

    while phase_start.elapsed() < UPLOAD_DURATION && !cancel.load(Ordering::Acquire) {
        let req_start = Instant::now();
        let req = match open_request(&connect, "POST", UPLOAD_PATH, true, false) {
            Ok(r) => r,
            Err(code) => {
                let (_, msg) = classify_winhttp_error(code);
                last_error = Some(format!("{msg} ({code})"));
                break;
            }
        };
        let sent = unsafe {
            WinHttpSendRequest(
                req.0,
                hdr.as_ptr(),
                (hdr.len() - 1) as u32,
                std::ptr::null(),
                0,
                post_size as u32,
                0,
            )
        };
        if sent == 0 {
            let code = unsafe { GetLastError() };
            let (_, msg) = classify_winhttp_error(code);
            last_error = Some(format!("{msg} ({code})"));
            break;
        }
        let mut remaining = post_size;
        let mut write_failed = false;
        while remaining > 0 && !cancel.load(Ordering::Acquire) {
            let to_write = remaining.min(UPLOAD_SLICE_BYTES);
            let mut written: u32 = 0;
            let ok = unsafe {
                WinHttpWriteData(
                    req.0,
                    payload.as_ptr() as *const c_void,
                    to_write as u32,
                    &mut written,
                )
            };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                let (_, msg) = classify_winhttp_error(code);
                last_error = Some(format!("{msg} ({code})"));
                write_failed = true;
                break;
            }
            if written == 0 {
                break;
            }
            let now = Instant::now();
            remaining = remaining.saturating_sub(written as usize);
            sent_bytes = sent_bytes.saturating_add(written as u64);
            push_rate_sample(&mut window, now, written as u64);
            if now.saturating_duration_since(last_sample) >= SAMPLE_INTERVAL {
                last_sample = now;
                let dt = phase_start.elapsed().as_secs_f64();
                let progress = (dt as f32 / UPLOAD_DURATION.as_secs_f32()).clamp(0.0, 1.0);
                let elapsed_ms = test_started.elapsed().as_millis() as u64;
                if acked_bytes > 0 {
                    let cur_bps = compute_rolling_bps(&window, now);
                    let avg_bps = if dt >= 0.05 {
                        (acked_bytes as f64 / dt).round() as u64
                    } else {
                        0
                    };
                    if dt >= PEAK_WARMUP.as_secs_f64() && cur_bps > peak_bps {
                        peak_bps = cur_bps;
                    }
                    update_snap(inner, run_seq, |snap| {
                        snap.elapsed_ms = elapsed_ms;
                        snap.current_up_bps = cur_bps;
                        snap.avg_up_bps = avg_bps;
                        snap.peak_up_bps = peak_bps;
                        snap.up_bytes = sent_bytes;
                        snap.up_progress = progress;
                        snap.steps[3].metric = format_rate_bps(cur_bps);
                        snap.steps[3].detail = format!("已傳 {}", format_bytes(sent_bytes));
                        push_chart_sample(
                            &mut snap.samples,
                            SpeedSample {
                                elapsed_ms,
                                down_bps: None,
                                up_bps: Some(cur_bps),
                            },
                        );
                    });
                } else {
                    update_snap(inner, run_seq, |snap| {
                        snap.elapsed_ms = elapsed_ms;
                        snap.up_bytes = sent_bytes;
                        snap.up_progress = progress;
                        snap.steps[3].detail = format!("傳送中 {}", format_bytes(sent_bytes));
                    });
                }
            }
        }
        if write_failed || cancel.load(Ordering::Acquire) {
            if !cancel.load(Ordering::Acquire) && acked_bytes == 0 && !retried {
                retried = true;
                sent_bytes = 0;
                window.clear();
                last_error = None;
                if let Ok(ns) = open_session() {
                    if let Ok(nc) = connect_host(&ns, SPEED_HOST, SPEED_PORT) {
                        _session = ns;
                        connect = nc;
                        continue;
                    }
                }
            }
            break;
        }
        if unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) } == 0 {
            let code = unsafe { GetLastError() };
            let (_, msg) = classify_winhttp_error(code);
            if !cancel.load(Ordering::Acquire) && acked_bytes == 0 && !retried {
                retried = true;
                sent_bytes = 0;
                window.clear();
                if let Ok(ns) = open_session() {
                    if let Ok(nc) = connect_host(&ns, SPEED_HOST, SPEED_PORT) {
                        _session = ns;
                        connect = nc;
                        continue;
                    }
                }
            }
            last_error = Some(format!("{msg} ({code})"));
            break;
        }
        match query_status_code(&req) {
            Ok(s) if (200..300).contains(&s) => {}
            Ok(s) => {
                last_error = Some(format!("HTTP {s}"));
                break;
            }
            Err(code) => {
                let (_, msg) = classify_winhttp_error(code);
                last_error = Some(format!("{msg} ({code})"));
                break;
            }
        }
        let req_dt = req_start.elapsed().as_secs_f64();
        let total_dt = phase_start.elapsed().as_secs_f64();
        acked_bytes = acked_bytes.saturating_add(post_size as u64);
        let req_bps = if req_dt >= 0.02 {
            (post_size as f64 / req_dt).round() as u64
        } else {
            0
        };
        let avg_bps = if total_dt >= 0.05 {
            (acked_bytes as f64 / total_dt).round() as u64
        } else {
            0
        };
        if req_bps > peak_bps && total_dt >= PEAK_WARMUP.as_secs_f64() {
            peak_bps = req_bps;
        } else if acked_bytes == post_size as u64 && avg_bps > peak_bps {
            peak_bps = avg_bps;
        }
        let progress = (total_dt as f32 / UPLOAD_DURATION.as_secs_f32()).clamp(0.0, 1.0);
        let elapsed_ms = test_started.elapsed().as_millis() as u64;
        last_sample = Instant::now();
        update_snap(inner, run_seq, |snap| {
            snap.elapsed_ms = elapsed_ms;
            snap.current_up_bps = if req_bps > 0 { req_bps } else { avg_bps };
            snap.avg_up_bps = avg_bps;
            snap.peak_up_bps = peak_bps;
            snap.up_bytes = acked_bytes;
            snap.up_progress = progress;
            snap.steps[3].metric = format_rate_bps(avg_bps);
            snap.steps[3].detail = format!("已傳 {}", format_bytes(acked_bytes));
            push_chart_sample(
                &mut snap.samples,
                SpeedSample {
                    elapsed_ms,
                    down_bps: None,
                    up_bps: Some(if req_bps > 0 { req_bps } else { avg_bps }),
                },
            );
        });
        if req_dt < 0.6 && post_size < UPLOAD_MAX_POST_BYTES {
            post_size = (post_size * 2).min(UPLOAD_MAX_POST_BYTES);
        }
    }

    if cancel.load(Ordering::Acquire) {
        return;
    }
    let dt = phase_start.elapsed().as_secs_f64();
    let avg_bps = if acked_bytes > 0 && dt >= 0.05 {
        (acked_bytes as f64 / dt).round() as u64
    } else {
        0
    };
    if avg_bps > peak_bps {
        peak_bps = avg_bps;
    }
    let ok = acked_bytes > 0 && (last_error.is_none() || dt >= 1.0);
    update_snap(inner, run_seq, |snap| {
        snap.current_up_bps = 0;
        snap.avg_up_bps = avg_bps;
        snap.peak_up_bps = peak_bps;
        snap.up_bytes = acked_bytes;
        snap.up_progress = 1.0;
        snap.steps[3].status = if ok { StepStatus::Ok } else { StepStatus::Failed };
        snap.steps[3].metric = if avg_bps > 0 {
            format_rate_bps(avg_bps)
        } else {
            "--".to_string()
        };
        snap.steps[3].detail = if let Some(err) = last_error {
            if acked_bytes > 0 {
                format!("已傳 {} ({err})", format_bytes(acked_bytes))
            } else {
                err
            }
        } else {
            format!(
                "已傳 {} · 峰值 {} · {:.1}s",
                format_bytes(acked_bytes),
                format_rate_bps(peak_bps),
                dt
            )
        };
    });
}
