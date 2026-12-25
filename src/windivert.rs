use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, c_void, CString};
#[cfg(any(feature = "portable", test))]
use std::fs;
use std::net::IpAddr;
#[cfg(any(feature = "portable", test))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::{kbps_to_bps, resolve_burst_bytes, Config};
use crate::net_util::{is_private_ip, refill_tokens, wide};
use crate::packet::{extract_tls_sni, parse_ip_packet};
use crate::proc_lookup::{AiGroup, ClientIdentity, ProcessClassifier};
use crate::stats::Stats;

const WINDIVERT_LAYER_NETWORK: i32 = 0;
const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
const WINDIVERT_PARAM_QUEUE_LENGTH: i32 = 0;
const WINDIVERT_PARAM_QUEUE_TIME: i32 = 1;
const WINDIVERT_PARAM_QUEUE_SIZE: i32 = 2;
const WINDIVERT_SHUTDOWN_RECV: i32 = 0x1;
const WINDIVERT_SHUTDOWN_BOTH: i32 = 0x3;
const INVALID_HANDLE_VALUE: isize = -1;

pub const OUTBOUND_FILTER: &str = "outbound and not loopback and (ip or ipv6) and ((tcp and tcp.PayloadLength > 0) or (udp and udp.DstPort != 53 and udp.DstPort != 123))";
pub const INBOUND_SNIFF_FILTER: &str = "inbound and not loopback and (ip or ipv6) and ((tcp and tcp.PayloadLength > 0) or udp)";

const MAX_PACKET_BYTES: usize = 65535 + 40;
const INTERACTIVE_PAYLOAD_MAX: usize = 320;
const FLOW_FAST_TRACK_BYTES: u64 = 16 * 1024;
const MAX_INTERACTIVE_STREAK: u32 = 4;
const MAX_LANE_BYTES: usize = 256 * 1024;
const MAX_BULK_AGE: Duration = Duration::from_millis(350);
const FLOW_IDLE_EXPIRE: Duration = Duration::from_secs(60);
const OTHER_RECHECK_TTL: Duration = Duration::from_secs(30);
const MAX_SNI_ENTRIES: usize = 1024;
const MAX_TRACKED_FLOWS: usize = 2048;

#[repr(C)]
#[derive(Clone, Copy)]
struct WinDivertAddress {
    timestamp: i64,
    bitfields: u32,
    reserved2: u32,
    data: [u8; 64],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bitfields: 0,
            reserved2: 0,
            data: [0; 64],
        }
    }
}

type FnOpen = unsafe extern "system" fn(*const c_char, i32, i16, u64) -> isize;
type FnRecv = unsafe extern "system" fn(isize, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32;
type FnSend = unsafe extern "system" fn(isize, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnShutdown = unsafe extern "system" fn(isize, i32) -> i32;
type FnClose = unsafe extern "system" fn(isize) -> i32;
type FnSetParam = unsafe extern "system" fn(isize, i32, u64) -> i32;
type FnCompileFilter = unsafe extern "system" fn(*const c_char, i32, *mut c_char, u32, *mut *const c_char, *mut u32) -> i32;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> isize;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const c_char) -> isize;
    fn GetLastError() -> u32;
}

#[derive(Clone, Copy)]
struct WinDivertApi {
    open: FnOpen,
    recv: FnRecv,
    send: FnSend,
    shutdown: FnShutdown,
    close: FnClose,
    set_param: FnSetParam,
    compile_filter: FnCompileFilter,
}

#[cfg(feature = "portable")]
const EMBEDDED_WINDIVERT_DLL: &[u8] = include_bytes!("../vendor/windivert/x64/WinDivert.dll");
#[cfg(feature = "portable")]
const EMBEDDED_WINDIVERT_SYS: &[u8] = include_bytes!("../vendor/windivert/x64/WinDivert64.sys");

impl WinDivertApi {
    fn load() -> Result<Self, String> {
        let mut hmod = 0isize;
        #[cfg(feature = "portable")]
        {
            if let Ok(dll_path) = extract_embedded_driver() {
                let w = wide(&dll_path.to_string_lossy());
                hmod = unsafe { LoadLibraryW(w.as_ptr()) };
            }
        }
        if hmod == 0 {
            let candidates = dll_candidates();
            for path in &candidates {
                if !path.exists() {
                    continue;
                }
                let w = wide(&path.to_string_lossy());
                let h = unsafe { LoadLibraryW(w.as_ptr()) };
                if h != 0 {
                    hmod = h;
                    break;
                }
            }
        }
        if hmod == 0 {
            let w = wide("WinDivert.dll");
            hmod = unsafe { LoadLibraryW(w.as_ptr()) };
        }
        if hmod == 0 {
            return Err("找不到 WinDivert.dll 或 WinDivert64.sys".to_string());
        }
        unsafe {
            Ok(Self {
                open: std::mem::transmute(get_proc(hmod, "WinDivertOpen")?),
                recv: std::mem::transmute(get_proc(hmod, "WinDivertRecv")?),
                send: std::mem::transmute(get_proc(hmod, "WinDivertSend")?),
                shutdown: std::mem::transmute(get_proc(hmod, "WinDivertShutdown")?),
                close: std::mem::transmute(get_proc(hmod, "WinDivertClose")?),
                set_param: std::mem::transmute(get_proc(hmod, "WinDivertSetParam")?),
                compile_filter: std::mem::transmute(get_proc(hmod, "WinDivertHelperCompileFilter")?),
            })
        }
    }

    fn check_filter(&self, filter: &str) -> Result<(), String> {
        let c = CString::new(filter).map_err(|_| "invalid filter string".to_string())?;
        let mut err_ptr: *const c_char = std::ptr::null();
        let mut err_pos: u32 = 0;
        let ok = unsafe {
            (self.compile_filter)(
                c.as_ptr(),
                WINDIVERT_LAYER_NETWORK,
                std::ptr::null_mut(),
                0,
                &mut err_ptr,
                &mut err_pos,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let msg = if !err_ptr.is_null() {
            unsafe { std::ffi::CStr::from_ptr(err_ptr).to_string_lossy().to_string() }
        } else {
            "filter compile failed".to_string()
        };
        Err(format!("{msg} at pos {err_pos}"))
    }
}

fn get_proc(hmod: isize, name: &str) -> Result<isize, String> {
    let cname = CString::new(name).unwrap();
    let p = unsafe { GetProcAddress(hmod, cname.as_ptr()) };
    if p == 0 {
        return Err(format!("missing WinDivert export: {name}"));
    }
    Ok(p)
}

#[cfg(any(feature = "portable", test))]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(any(feature = "portable", test))]
pub fn ensure_file_bytes(path: &Path, expected: &[u8]) -> Result<(), String> {
    if let Ok(existing) = fs::read(path) {
        if existing.len() == expected.len() && fnv1a64(&existing) == fnv1a64(expected) {
            return Ok(());
        }
    }
    fs::write(path, expected).map_err(|e| format!("寫入 {} 失敗: {e}", path.display()))
}

#[cfg(feature = "portable")]
fn extract_embedded_driver() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("NetRamp").join("driver").join("2.2.2");
    fs::create_dir_all(&dir).map_err(|e| format!("建立驅動目錄失敗: {e}"))?;
    let dll_path = dir.join("WinDivert.dll");
    let sys_path = dir.join("WinDivert64.sys");
    ensure_file_bytes(&dll_path, EMBEDDED_WINDIVERT_DLL)?;
    ensure_file_bytes(&sys_path, EMBEDDED_WINDIVERT_SYS)?;
    Ok(dll_path)
}

fn dll_candidates() -> Vec<PathBuf> {
    let mut list = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            list.push(dir.join("WinDivert.dll"));
            if let Some(p1) = dir.parent() {
                if let Some(p2) = p1.parent() {
                    list.push(p2.join("vendor\\windivert\\x64\\WinDivert.dll"));
                }
            }
        }
    }
    list.push(PathBuf::from("C:\\Users\\botsz\\Desktop\\NetRamp\\vendor\\windivert\\x64\\WinDivert.dll"));
    list
}

#[cfg(test)]
pub fn verify_lso_debt_cap() {
    let mut cfg = Config::default();
    cfg.upload_kbps = 2500;
    let mut st = ShaperState::new(&cfg);
    let t0 = Instant::now();
    st.last_refill = t0;
    st.tokens = 0.0;
    for _ in 0..2 {
        let _ = st.enqueue(
            QueuedPacket {
                data: vec![0u8; 32 * 1024],
                addr: WinDivertAddress::default(),
                group: AiGroup::Agy,
                exe_name: "agy.exe".to_string(),
                target_label: "a.googleapis.com:443".to_string(),
                is_tcp: true,
                enqueued_at: t0,
            },
            false,
        );
    }
    assert!(st.pop_next_ready(t0).is_some());
    assert!(st.tokens < 0.0);
    assert!(st.pop_next_ready(t0).is_none());
    assert!(st.next_wait().unwrap() > Duration::ZERO);
    let t1 = t0 + Duration::from_millis(120);
    refill_tokens(&mut st.tokens, &mut st.last_refill, t1, st.rate_bps, st.burst_bytes as f64);
    assert!(st.pop_next_ready(t1).is_some());
}

#[cfg(test)]
pub fn verify_filters_with_dll() -> Result<(), String> {
    let api = WinDivertApi::load()?;
    api.check_filter(OUTBOUND_FILTER)?;
    api.check_filter(INBOUND_SNIFF_FILTER)?;
    Ok(())
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct FlowKey {
    is_tcp: bool,
    is_v6: bool,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

struct FlowMeta {
    identity: ClientIdentity,
    target_label: String,
    bytes_sent: u64,
    id_checked: Instant,
    last_seen: Instant,
}

struct FlowTracker {
    flows: HashMap<FlowKey, FlowMeta>,
    sni_cache: HashMap<(IpAddr, u16), String>,
    last_prune: Instant,
}

impl FlowTracker {
    fn new() -> Self {
        Self {
            flows: HashMap::new(),
            sni_cache: HashMap::new(),
            last_prune: Instant::now(),
        }
    }

    fn resolve_outbound(
        &mut self,
        key: FlowKey,
        payload: &[u8],
        classifier: &ProcessClassifier,
        stats: &Stats,
    ) -> (ClientIdentity, String, bool) {
        let now = Instant::now();
        if let Some(sni) = extract_tls_sni(payload) {
            if self.sni_cache.len() >= MAX_SNI_ENTRIES {
                self.sni_cache.clear();
            }
            self.sni_cache.insert((key.remote_ip, key.remote_port), sni);
        }
        let sni_label = self
            .sni_cache
            .get(&(key.remote_ip, key.remote_port))
            .map(|h| format!("{h}:{}", key.remote_port));
        let is_new = !self.flows.contains_key(&key);
        if is_new && self.flows.len() >= MAX_TRACKED_FLOWS {
            self.prune(now, stats);
        }
        let entry = if is_new {
            let identity =
                classifier.identify_socket(key.is_tcp, key.is_v6, key.local_port, key.remote_port);
            let target_label =
                sni_label.unwrap_or_else(|| format!("{}:{}", key.remote_ip, key.remote_port));
            if identity.group != AiGroup::Other {
                stats.on_connection_start(identity.group, &identity.exe_name, &target_label, false);
            }
            self.flows.insert(
                key,
                FlowMeta {
                    identity,
                    target_label,
                    bytes_sent: 0,
                    id_checked: now,
                    last_seen: now,
                },
            );
            self.flows.get_mut(&key).unwrap()
        } else {
            let meta = self.flows.get_mut(&key).unwrap();
            if now.saturating_duration_since(meta.id_checked) >= OTHER_RECHECK_TTL
                && meta.identity.group == AiGroup::Other
            {
                let id = classifier.identify_socket(
                    key.is_tcp,
                    key.is_v6,
                    key.local_port,
                    key.remote_port,
                );
                if id.group != AiGroup::Other {
                    meta.identity = id;
                    stats.on_connection_start(
                        meta.identity.group,
                        &meta.identity.exe_name,
                        &meta.target_label,
                        false,
                    );
                }
                meta.id_checked = now;
            }
            if let Some(lbl) = sni_label {
                if meta.target_label != lbl && meta.identity.group != AiGroup::Other {
                    stats.on_connection_end(meta.identity.group, &meta.target_label);
                    stats.on_connection_start(
                        meta.identity.group,
                        &meta.identity.exe_name,
                        &lbl,
                        false,
                    );
                    meta.target_label = lbl;
                }
            }
            meta.last_seen = now;
            meta
        };
        let is_fast = entry.bytes_sent < FLOW_FAST_TRACK_BYTES;
        entry.bytes_sent = entry.bytes_sent.saturating_add(payload.len() as u64);
        let result = (entry.identity.clone(), entry.target_label.clone(), is_fast);
        if now.saturating_duration_since(self.last_prune) >= Duration::from_secs(5) {
            self.prune(now, stats);
        }
        result
    }

    fn resolve_inbound_known(&mut self, key: FlowKey) -> Option<(ClientIdentity, String)> {
        let now = Instant::now();
        let meta = self.flows.get_mut(&key)?;
        meta.last_seen = now;
        if meta.identity.group == AiGroup::Other {
            return None;
        }
        Some((meta.identity.clone(), meta.target_label.clone()))
    }

    fn prune(&mut self, now: Instant, stats: &Stats) {
        self.last_prune = now;
        let expired: Vec<(FlowKey, AiGroup, String)> = self
            .flows
            .iter()
            .filter(|(_, m)| now.saturating_duration_since(m.last_seen) >= FLOW_IDLE_EXPIRE)
            .map(|(k, m)| (*k, m.identity.group, m.target_label.clone()))
            .collect();
        for (k, g, label) in expired {
            self.flows.remove(&k);
            if g != AiGroup::Other {
                stats.on_connection_end(g, &label);
            }
        }
    }

    fn close_all(&mut self, stats: &Stats) {
        for (_, m) in self.flows.drain() {
            if m.identity.group != AiGroup::Other {
                stats.on_connection_end(m.identity.group, &m.target_label);
            }
        }
    }
}

struct QueuedPacket {
    data: Vec<u8>,
    addr: WinDivertAddress,
    group: AiGroup,
    exe_name: String,
    target_label: String,
    is_tcp: bool,
    enqueued_at: Instant,
}

struct LaneQueue {
    packets: VecDeque<QueuedPacket>,
    bytes: usize,
    vtime: u64,
    last_served: Instant,
}

impl LaneQueue {
    fn new(now: Instant) -> Self {
        Self {
            packets: VecDeque::new(),
            bytes: 0,
            vtime: 0,
            last_served: now,
        }
    }
}

struct ShaperState {
    rate_bps: f64,
    burst_bytes: usize,
    tokens: f64,
    last_refill: Instant,
    interactive: VecDeque<QueuedPacket>,
    interactive_streak: u32,
    lanes: [LaneQueue; 3],
    virtual_clock: u64,
    paused: bool,
    shutdown: bool,
}

impl ShaperState {
    fn new(cfg: &Config) -> Self {
        let now = Instant::now();
        let rate_bps = kbps_to_bps(cfg.upload_kbps);
        let burst_bytes = resolve_burst_bytes(rate_bps, cfg.burst_bytes).max(1600);
        Self {
            rate_bps,
            burst_bytes,
            tokens: burst_bytes as f64,
            last_refill: now,
            interactive: VecDeque::new(),
            interactive_streak: 0,
            lanes: [LaneQueue::new(now), LaneQueue::new(now), LaneQueue::new(now)],
            virtual_clock: 0,
            paused: false,
            shutdown: false,
        }
    }

    fn queued_count(&self) -> usize {
        self.interactive.len() + self.lanes.iter().map(|l| l.packets.len()).sum::<usize>()
    }

    fn enqueue(&mut self, pkt: QueuedPacket, is_interactive: bool) -> Option<QueuedPacket> {
        let now = Instant::now();
        if is_interactive {
            self.interactive.push_back(pkt);
            return None;
        }
        let gi = pkt.group.idx().min(2);
        let catchup_floor = self.virtual_clock.saturating_sub(self.burst_bytes as u64);
        let vclock = self.virtual_clock;
        let lane = &mut self.lanes[gi];
        if lane.packets.is_empty() {
            if now.saturating_duration_since(lane.last_served) > Duration::from_millis(250) {
                lane.vtime = vclock;
            } else {
                lane.vtime = lane.vtime.max(catchup_floor);
            }
        }
        if lane.bytes + pkt.data.len() > MAX_LANE_BYTES {
            return Some(pkt);
        }
        lane.bytes += pkt.data.len();
        lane.packets.push_back(pkt);
        None
    }

    fn pop_next_ready(&mut self, now: Instant) -> Option<QueuedPacket> {
        if self.paused || self.rate_bps <= 0.0 || self.shutdown {
            if let Some(p) = self.interactive.pop_front() {
                return Some(p);
            }
            for l in &mut self.lanes {
                if let Some(p) = l.packets.pop_front() {
                    l.bytes = l.bytes.saturating_sub(p.data.len());
                    return Some(p);
                }
            }
            return None;
        }
        let has_interactive = !self.interactive.is_empty();
        let best_lane = self.pick_bulk_lane();
        if has_interactive && (best_lane.is_none() || self.interactive_streak < MAX_INTERACTIVE_STREAK) {
            let need = self.interactive.front().unwrap().data.len() as f64;
            if self.tokens >= need || (need > self.burst_bytes as f64 && self.tokens >= 0.0) {
                self.tokens -= need;
                self.interactive_streak = self.interactive_streak.saturating_add(1);
                return self.interactive.pop_front();
            }
            return None;
        }
        if let Some(gi) = best_lane {
            while let Some(front) = self.lanes[gi].packets.front() {
                if front.is_tcp
                    && self.lanes[gi].bytes > 32 * 1024
                    && now.saturating_duration_since(front.enqueued_at) > MAX_BULK_AGE
                {
                    let dropped = self.lanes[gi].packets.pop_front().unwrap();
                    self.lanes[gi].bytes = self.lanes[gi].bytes.saturating_sub(dropped.data.len());
                    continue;
                }
                break;
            }
            if let Some(front) = self.lanes[gi].packets.front() {
                let need = front.data.len() as f64;
                if self.tokens >= need || (need > self.burst_bytes as f64 && self.tokens >= 0.0) {
                    self.tokens -= need;
                    let pkt = self.lanes[gi].packets.pop_front().unwrap();
                    self.lanes[gi].bytes = self.lanes[gi].bytes.saturating_sub(pkt.data.len());
                    let new_v = self.lanes[gi]
                        .vtime
                        .max(self.virtual_clock.saturating_sub(self.burst_bytes as u64))
                        .saturating_add(pkt.data.len() as u64);
                    self.lanes[gi].vtime = new_v;
                    self.lanes[gi].last_served = now;
                    if new_v > self.virtual_clock {
                        let min_active = self
                            .lanes
                            .iter()
                            .filter(|l| !l.packets.is_empty())
                            .map(|l| l.vtime)
                            .min()
                            .unwrap_or(new_v);
                        self.virtual_clock = self.virtual_clock.max(min_active);
                    }
                    self.interactive_streak = 0;
                    return Some(pkt);
                }
            }
            return None;
        }
        None
    }

    fn pick_bulk_lane(&self) -> Option<usize> {
        let mut best: Option<(u64, usize)> = None;
        for (i, lane) in self.lanes.iter().enumerate() {
            if !lane.packets.is_empty() {
                match best {
                    None => best = Some((lane.vtime, i)),
                    Some((bv, _)) if lane.vtime < bv => best = Some((lane.vtime, i)),
                    _ => {}
                }
            }
        }
        best.map(|(_, i)| i)
    }

    fn next_wait(&self) -> Option<Duration> {
        let next_len = if !self.interactive.is_empty()
            && (self.pick_bulk_lane().is_none() || self.interactive_streak < MAX_INTERACTIVE_STREAK)
        {
            self.interactive.front()?.data.len()
        } else if let Some(gi) = self.pick_bulk_lane() {
            self.lanes[gi].packets.front()?.data.len()
        } else {
            return None;
        };
        if self.paused || self.rate_bps <= 0.0 || self.shutdown {
            return Some(Duration::ZERO);
        }
        let need = next_len as f64;
        if self.tokens >= need || (need > self.burst_bytes as f64 && self.tokens >= 0.0) {
            return Some(Duration::ZERO);
        }
        let target_tokens = if need > self.burst_bytes as f64 { 0.0 } else { need };
        let deficit = (target_tokens - self.tokens).max(1.0);
        Some(Duration::from_secs_f64((deficit / self.rate_bps).max(0.0005)).min(Duration::from_millis(50)))
    }

    fn drain_all(&mut self) -> Vec<QueuedPacket> {
        let mut out = Vec::new();
        while let Some(p) = self.interactive.pop_front() {
            out.push(p);
        }
        for l in &mut self.lanes {
            while let Some(p) = l.packets.pop_front() {
                l.bytes = l.bytes.saturating_sub(p.data.len());
                out.push(p);
            }
        }
        out
    }
}

pub struct WinDivertEngine {
    api: WinDivertApi,
    shaper_handle: isize,
    sniff_handle: isize,
    shared: Arc<(Mutex<ShaperState>, Condvar)>,
    queued_approx: Arc<AtomicUsize>,
    stop_flag: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl WinDivertEngine {
    pub fn start(
        cfg: &Config,
        stats: Arc<Stats>,
        classifier: Arc<ProcessClassifier>,
    ) -> Result<Arc<Self>, String> {
        let api = WinDivertApi::load()?;
        api.check_filter(OUTBOUND_FILTER)?;
        api.check_filter(INBOUND_SNIFF_FILTER)?;

        let out_c = CString::new(OUTBOUND_FILTER).unwrap();
        let shaper_handle = unsafe { (api.open)(out_c.as_ptr(), WINDIVERT_LAYER_NETWORK, 0, 0) };
        if shaper_handle == INVALID_HANDLE_VALUE || shaper_handle == 0 {
            let err = unsafe { GetLastError() };
            return Err(format_open_error(err));
        }
        unsafe {
            (api.set_param)(shaper_handle, WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
            (api.set_param)(shaper_handle, WINDIVERT_PARAM_QUEUE_TIME, 1000);
            (api.set_param)(shaper_handle, WINDIVERT_PARAM_QUEUE_SIZE, 8 * 1024 * 1024);
        }

        let in_c = CString::new(INBOUND_SNIFF_FILTER).unwrap();
        let sniff_handle =
            unsafe { (api.open)(in_c.as_ptr(), WINDIVERT_LAYER_NETWORK, -1, WINDIVERT_FLAG_SNIFF) };
        if sniff_handle == INVALID_HANDLE_VALUE || sniff_handle == 0 {
            unsafe {
                (api.close)(shaper_handle);
            }
            let err = unsafe { GetLastError() };
            return Err(format_open_error(err));
        }

        let shared = Arc::new((Mutex::new(ShaperState::new(cfg)), Condvar::new()));
        let queued_approx = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let flows = Arc::new(Mutex::new(FlowTracker::new()));

        let mut threads = Vec::with_capacity(3);

        let p_shared = Arc::clone(&shared);
        let p_stats = Arc::clone(&stats);
        let p_queued = Arc::clone(&queued_approx);
        threads.push(
            thread::Builder::new()
                .name("netramp-wd-pacer".to_string())
                .spawn(move || pacer_loop(api, shaper_handle, p_shared, p_stats, p_queued))
                .map_err(|e| format!("spawn pacer failed: {e}"))?,
        );

        let r_shared = Arc::clone(&shared);
        let r_stats = Arc::clone(&stats);
        let r_cls = Arc::clone(&classifier);
        let r_flows = Arc::clone(&flows);
        let r_stop = Arc::clone(&stop_flag);
        let r_queued = Arc::clone(&queued_approx);
        threads.push(
            thread::Builder::new()
                .name("netramp-wd-recv".to_string())
                .spawn(move || {
                    recv_loop(
                        api,
                        shaper_handle,
                        r_shared,
                        r_stats,
                        r_cls,
                        r_flows,
                        r_stop,
                        r_queued,
                    )
                })
                .map_err(|e| format!("spawn recv failed: {e}"))?,
        );

        let s_stats = Arc::clone(&stats);
        let s_flows = Arc::clone(&flows);
        let s_stop = Arc::clone(&stop_flag);
        threads.push(
            thread::Builder::new()
                .name("netramp-wd-sniff".to_string())
                .spawn(move || sniff_loop(api, sniff_handle, s_stats, s_flows, s_stop))
                .map_err(|e| format!("spawn sniff failed: {e}"))?,
        );

        Ok(Arc::new(Self {
            api,
            shaper_handle,
            sniff_handle,
            shared,
            queued_approx,
            stop_flag,
            threads: Mutex::new(threads),
        }))
    }

    pub fn queued_packets(&self) -> usize {
        self.queued_approx.load(Ordering::Relaxed)
    }

    pub fn set_upload_kbps(&self, kbps: u64) {
        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().unwrap();
        st.rate_bps = kbps_to_bps(kbps);
        st.burst_bytes = resolve_burst_bytes(st.rate_bps, 0).max(1600);
        if st.tokens > st.burst_bytes as f64 {
            st.tokens = st.burst_bytes as f64;
        }
        cv.notify_one();
    }

    pub fn set_paused(&self, paused: bool) {
        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().unwrap();
        st.paused = paused;
        if !paused {
            st.last_refill = Instant::now();
        }
        cv.notify_one();
    }

    pub fn shutdown(&self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        unsafe {
            (self.api.shutdown)(self.shaper_handle, WINDIVERT_SHUTDOWN_RECV);
            (self.api.shutdown)(self.sniff_handle, WINDIVERT_SHUTDOWN_BOTH);
        }
        {
            let (lock, cv) = &*self.shared;
            let mut st = lock.lock().unwrap();
            st.shutdown = true;
            cv.notify_all();
        }
        let handles: Vec<JoinHandle<()>> = self.threads.lock().unwrap().drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
        unsafe {
            (self.api.shutdown)(self.shaper_handle, WINDIVERT_SHUTDOWN_BOTH);
            (self.api.close)(self.shaper_handle);
            (self.api.close)(self.sniff_handle);
        }
    }
}

impl Drop for WinDivertEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn format_open_error(code: u32) -> String {
    match code {
        5 => "需要系統管理員權限才能啟動封包層模式".to_string(),
        2 => "找不到 WinDivert64.sys 驅動檔".to_string(),
        577 => "WinDivert64.sys 簽章驗證失敗".to_string(),
        _ => format!("WinDivertOpen 失敗 (錯誤碼 {code})"),
    }
}

#[allow(clippy::too_many_arguments)]
fn recv_loop(
    api: WinDivertApi,
    handle: isize,
    shared: Arc<(Mutex<ShaperState>, Condvar)>,
    stats: Arc<Stats>,
    classifier: Arc<ProcessClassifier>,
    flows: Arc<Mutex<FlowTracker>>,
    stop_flag: Arc<AtomicBool>,
    queued_approx: Arc<AtomicUsize>,
) {
    let mut buf = vec![0u8; MAX_PACKET_BYTES];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;

    while !stop_flag.load(Ordering::Relaxed) {
        let ok = unsafe {
            (api.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_millis(1));
            continue;
        }
        let n = recv_len as usize;
        if n == 0 {
            continue;
        }
        let pkt_bytes = &buf[..n];
        let Some(parsed) = parse_ip_packet(pkt_bytes) else {
            send_raw(api, handle, pkt_bytes, &addr);
            continue;
        };
        if is_private_ip(parsed.dst_ip) {
            send_raw(api, handle, pkt_bytes, &addr);
            continue;
        }
        let key = FlowKey {
            is_tcp: parsed.is_tcp,
            is_v6: parsed.is_v6,
            local_port: parsed.src_port,
            remote_ip: parsed.dst_ip,
            remote_port: parsed.dst_port,
        };
        let payload = &pkt_bytes[parsed.payload_offset..parsed.payload_offset + parsed.payload_len];
        let (identity, target_label, is_fast) = {
            let mut ft = flows.lock().unwrap();
            ft.resolve_outbound(key, payload, &classifier, &stats)
        };
        if identity.group == AiGroup::Other {
            send_raw(api, handle, pkt_bytes, &addr);
            continue;
        }
        let is_interactive = is_fast || parsed.payload_len <= INTERACTIVE_PAYLOAD_MAX;
        let (lock, cv) = &*shared;
        let pass_now = {
            let mut st = lock.lock().unwrap();
            if st.paused || st.rate_bps <= 0.0 || st.shutdown {
                true
            } else {
                let pkt = QueuedPacket {
                    data: pkt_bytes.to_vec(),
                    addr,
                    group: identity.group,
                    exe_name: identity.exe_name.clone(),
                    target_label: target_label.clone(),
                    is_tcp: parsed.is_tcp,
                    enqueued_at: Instant::now(),
                };
                let _dropped = st.enqueue(pkt, is_interactive);
                queued_approx.store(st.queued_count(), Ordering::Relaxed);
                cv.notify_one();
                false
            }
        };
        if pass_now {
            send_raw(api, handle, pkt_bytes, &addr);
            stats.on_upload(identity.group, &identity.exe_name, &target_label, n as u64, false);
        }
    }
    flows.lock().unwrap().close_all(&stats);
}

fn pacer_loop(
    api: WinDivertApi,
    handle: isize,
    shared: Arc<(Mutex<ShaperState>, Condvar)>,
    stats: Arc<Stats>,
    queued_approx: Arc<AtomicUsize>,
) {
    let (lock, cv) = &*shared;
    loop {
        let mut ready: Vec<QueuedPacket> = Vec::new();
        let sleep_dur: Option<Duration>;
        {
            let mut st = lock.lock().unwrap();
            loop {
                if st.shutdown {
                    ready = st.drain_all();
                    queued_approx.store(0, Ordering::Relaxed);
                    sleep_dur = None;
                    break;
                }
                if st.queued_count() == 0 {
                    queued_approx.store(0, Ordering::Relaxed);
                    st = cv.wait(st).unwrap();
                    continue;
                }
                let now = Instant::now();
                let st_mut = &mut *st;
                refill_tokens(
                    &mut st_mut.tokens,
                    &mut st_mut.last_refill,
                    now,
                    st_mut.rate_bps,
                    st_mut.burst_bytes as f64,
                );
                while let Some(pkt) = st.pop_next_ready(now) {
                    ready.push(pkt);
                    if ready.len() >= 16 {
                        break;
                    }
                }
                queued_approx.store(st.queued_count(), Ordering::Relaxed);
                sleep_dur = if ready.is_empty() {
                    st.next_wait()
                } else {
                    Some(Duration::ZERO)
                };
                break;
            }
            if st.shutdown {
                drop(st);
                for pkt in ready {
                    send_raw(api, handle, &pkt.data, &pkt.addr);
                }
                return;
            }
        }
        for pkt in ready {
            let len = pkt.data.len() as u64;
            send_raw(api, handle, &pkt.data, &pkt.addr);
            stats.on_upload(pkt.group, &pkt.exe_name, &pkt.target_label, len, false);
        }
        if let Some(dur) = sleep_dur {
            if !dur.is_zero() {
                thread::sleep(dur);
            }
        }
    }
}

fn sniff_loop(
    api: WinDivertApi,
    handle: isize,
    stats: Arc<Stats>,
    flows: Arc<Mutex<FlowTracker>>,
    stop_flag: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; MAX_PACKET_BYTES];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;

    while !stop_flag.load(Ordering::Relaxed) {
        let ok = unsafe {
            (api.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_millis(2));
            continue;
        }
        let n = recv_len as usize;
        if n == 0 {
            continue;
        }
        let Some(parsed) = parse_ip_packet(&buf[..n]) else {
            continue;
        };
        if is_private_ip(parsed.src_ip) {
            continue;
        }
        let key = FlowKey {
            is_tcp: parsed.is_tcp,
            is_v6: parsed.is_v6,
            local_port: parsed.dst_port,
            remote_ip: parsed.src_ip,
            remote_port: parsed.src_port,
        };
        let found = flows
            .try_lock()
            .ok()
            .and_then(|mut ft| ft.resolve_inbound_known(key));
        if let Some((identity, target_label)) = found {
            stats.on_download(identity.group, &identity.exe_name, &target_label, n as u64, false);
        }
    }
}

fn send_raw(api: WinDivertApi, handle: isize, data: &[u8], addr: &WinDivertAddress) {
    let mut sent: u32 = 0;
    unsafe {
        (api.send)(
            handle,
            data.as_ptr() as *const c_void,
            data.len() as u32,
            &mut sent,
            addr,
        );
    }
}
