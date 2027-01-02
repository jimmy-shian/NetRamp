use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, c_void, CString};
use std::fs;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::{kbps_to_bps, resolve_burst_bytes, Config};
use crate::net_util::{
    is_private_ip, lock_unpoison, refill_tokens, wait_timeout_unpoison, wait_unpoison,
};
use crate::packet::{extract_tls_sni, parse_ip_packet};
use crate::proc_lookup::{AgentId, AiGroup, ClientIdentity, ProcessClassifier, AGENT_BUCKET_COUNT};
use crate::stats::Stats;

const WINDIVERT_LAYER_NETWORK: i32 = 0;
const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
const WINDIVERT_PARAM_QUEUE_LENGTH: i32 = 0;
const WINDIVERT_PARAM_QUEUE_TIME: i32 = 1;
const WINDIVERT_PARAM_QUEUE_SIZE: i32 = 2;
const WINDIVERT_SHUTDOWN_RECV: i32 = 0x1;
const WINDIVERT_SHUTDOWN_BOTH: i32 = 0x3;
const INVALID_HANDLE_VALUE: isize = -1;
const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0001;
const MOVEFILE_WRITE_THROUGH: u32 = 0x0008;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NO_DATA: u32 = 232;
const ERROR_OPERATION_ABORTED: u32 = 995;

pub const OUTBOUND_FILTER: &str = "outbound and not loopback and (ip or ipv6) and ((tcp and tcp.PayloadLength > 0) or (udp and udp.DstPort != 53 and udp.DstPort != 123))";
pub const INBOUND_SNIFF_FILTER: &str = "inbound and not loopback and (ip or ipv6) and ((tcp and tcp.PayloadLength > 0) or udp)";

const MAX_PACKET_BYTES: usize = 65535 + 40;
const INTERACTIVE_PAYLOAD_MAX: usize = 320;
const INTERACTIVE_FAST_PACKET_MAX: usize = 2048;
const FLOW_FAST_TRACK_BYTES: u64 = 16 * 1024;
const MAX_INTERACTIVE_STREAK: u32 = 4;
const MAX_INTERACTIVE_BYTES: usize = 256 * 1024;
const MAX_LANE_BYTES: usize = 256 * 1024;
const MAX_BULK_AGE: Duration = Duration::from_millis(350);
const FLOW_IDLE_EXPIRE: Duration = Duration::from_secs(60);
const OTHER_RECHECK_TTL: Duration = Duration::from_secs(5);
const MAX_TRACKED_FLOWS: usize = 2048;
const PRUNE_INTERVAL: Duration = Duration::from_secs(5);
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(not(target_arch = "x86_64"))]
compile_error!("WinDivert integration targets x86_64 Windows");

#[repr(C)]
#[derive(Clone, Copy)]
struct WinDivertAddress {
    timestamp: i64,
    bitfields: u32,
    reserved2: u32,
    data: [u8; 64],
}

const _: () = assert!(
    std::mem::size_of::<WinDivertAddress>() == 80
        && std::mem::align_of::<WinDivertAddress>() == 8
);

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
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: isize, dw_flags: u32) -> isize;
    fn FreeLibrary(h_lib_module: isize) -> i32;
    fn GetProcAddress(h_module: isize, lp_proc_name: *const c_char) -> isize;
    fn GetLastError() -> u32;
    fn MoveFileExW(existing: *const u16, new_file: *const u16, flags: u32) -> i32;
}

struct ModuleGuard(isize);

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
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

fn wide_os(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .filter(|&c| c != 0)
        .chain(std::iter::once(0))
        .collect()
}

fn load_library_restricted(path: &Path) -> Result<isize, u32> {
    let w = wide_os(path);
    let h = unsafe {
        LoadLibraryExW(
            w.as_ptr(),
            0,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if h == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(h)
    }
}

impl WinDivertApi {
    fn load() -> Result<(Self, ModuleGuard), String> {
        #[cfg(feature = "portable")]
        let hmod = {
            let dll_path = extract_embedded_driver()?;
            load_library_restricted(&dll_path)
                .map_err(|code| format!("{}: LoadLibraryExW error {code}", dll_path.display()))?
        };
        #[cfg(not(feature = "portable"))]
        let hmod = {
            let mut loaded = 0isize;
            let mut errors: Vec<String> = Vec::new();
            for path in dll_candidates() {
                match load_library_restricted(&path) {
                    Ok(h) => {
                        loaded = h;
                        break;
                    }
                    Err(code) => errors.push(format!("{}: error {code}", path.display())),
                }
            }
            if loaded == 0 {
                let detail = if errors.is_empty() {
                    "無可用候選路徑".to_string()
                } else {
                    errors.join("; ")
                };
                return Err(format!("找不到或無法載入 WinDivert.dll ({detail})"));
            }
            loaded
        };
        let guard = ModuleGuard(hmod);
        let api = unsafe {
            Self {
                open: std::mem::transmute(get_proc(hmod, "WinDivertOpen")?),
                recv: std::mem::transmute(get_proc(hmod, "WinDivertRecv")?),
                send: std::mem::transmute(get_proc(hmod, "WinDivertSend")?),
                shutdown: std::mem::transmute(get_proc(hmod, "WinDivertShutdown")?),
                close: std::mem::transmute(get_proc(hmod, "WinDivertClose")?),
                set_param: std::mem::transmute(get_proc(hmod, "WinDivertSetParam")?),
                compile_filter: std::mem::transmute(get_proc(hmod, "WinDivertHelperCompileFilter")?),
            }
        };
        Ok((api, guard))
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
    let cname = CString::new(name).map_err(|_| format!("invalid export name: {name}"))?;
    let p = unsafe { GetProcAddress(hmod, cname.as_ptr()) };
    if p == 0 {
        return Err(format!("missing WinDivert export: {name}"));
    }
    Ok(p)
}

#[cfg(test)]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

pub fn ensure_file_bytes(path: &Path, expected: &[u8]) -> Result<(), String> {
    if let Ok(existing) = fs::read(path) {
        if existing == expected {
            return Ok(());
        }
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp)
            .map_err(|e| format!("建立暫存檔 {} 失敗: {e}", tmp.display()))?;
        f.write_all(expected)
            .map_err(|e| format!("寫入暫存檔 {} 失敗: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("同步暫存檔 {} 失敗: {e}", tmp.display()))?;
    }
    let src_w = wide_os(&tmp);
    let dst_w = wide_os(path);
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        let _ = fs::remove_file(&tmp);
        return Err(format!("替換 {} 失敗 (錯誤碼 {code})", path.display()));
    }
    Ok(())
}

#[cfg(feature = "portable")]
fn extract_embedded_driver() -> Result<PathBuf, String> {
    let base = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .ok_or_else(|| "找不到 ProgramFiles 環境變數".to_string())?;
    let dir = base.join("NetRamp").join("driver").join("2.2.2");
    fs::create_dir_all(&dir).map_err(|e| format!("建立驅動目錄失敗: {e}"))?;
    let dll_path = dir.join("WinDivert.dll");
    let sys_path = dir.join("WinDivert64.sys");
    ensure_file_bytes(&dll_path, EMBEDDED_WINDIVERT_DLL)?;
    ensure_file_bytes(&sys_path, EMBEDDED_WINDIVERT_SYS)?;
    Ok(dll_path)
}

#[cfg(not(feature = "portable"))]
fn dll_candidates() -> Vec<PathBuf> {
    let mut list = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            list.push(dir.join("WinDivert.dll"));
        }
    }
    #[cfg(test)]
    {
        list.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("vendor")
                .join("windivert")
                .join("x64")
                .join("WinDivert.dll"),
        );
    }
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
                agent: Some(AgentId::Agy),
                lane_idx: AgentId::Agy.idx(),
                monitored: true,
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
    let (api, _mod_guard) = WinDivertApi::load()?;
    api.check_filter(OUTBOUND_FILTER)?;
    api.check_filter(INBOUND_SNIFF_FILTER)?;
    Ok(())
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct FlowKey {
    is_tcp: bool,
    is_v6: bool,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

struct FlowMeta {
    identity: ClientIdentity,
    target_label: String,
    has_sni: bool,
    bytes_sent: u64,
    rules_version: u64,
    id_checked: Instant,
    last_seen: Instant,
}

struct FlowTracker {
    flows: HashMap<FlowKey, FlowMeta>,
    last_prune: Instant,
}

impl FlowTracker {
    fn new() -> Self {
        Self {
            flows: HashMap::new(),
            last_prune: Instant::now(),
        }
    }

    fn resolve_outbound(
        flows: &Mutex<FlowTracker>,
        key: FlowKey,
        payload: &[u8],
        classifier: &ProcessClassifier,
        stats: &Stats,
    ) -> (ClientIdentity, String, bool) {
        let now = Instant::now();
        let rules_ver = classifier.rules_version();
        let pkt_sni = extract_tls_sni(payload);
        let needs_lookup = {
            let mut ft = lock_unpoison(flows);
            if let Some(meta) = ft.flows.get_mut(&key) {
                if pkt_sni.is_some() {
                    meta.bytes_sent = 0;
                    Some(if meta.identity.monitored {
                        Some((meta.identity.group, meta.identity.agent, meta.target_label.clone()))
                    } else {
                        None
                    })
                } else if meta.rules_version != rules_ver
                    || (!meta.identity.monitored
                        && now.saturating_duration_since(meta.id_checked) >= OTHER_RECHECK_TTL)
                {
                    meta.id_checked = now;
                    Some(None)
                } else {
                    meta.last_seen = now;
                    let is_fast = meta.bytes_sent < FLOW_FAST_TRACK_BYTES;
                    meta.bytes_sent = meta.bytes_sent.saturating_add(payload.len() as u64);
                    let res = (meta.identity.clone(), meta.target_label.clone(), is_fast);
                    if now.saturating_duration_since(ft.last_prune) >= PRUNE_INTERVAL {
                        let evicted = ft.collect_pruned(now);
                        drop(ft);
                        for (_, g, ag, monitored, label) in evicted {
                            if monitored {
                                stats.on_connection_end_agent(g, ag, &label);
                            }
                        }
                    }
                    return res;
                }
            } else {
                Some(None)
            }
        };
        let prev_to_end = needs_lookup.flatten();
        let identity =
            classifier.identify_socket(key.is_tcp, key.local_ip, key.local_port, key.remote_ip, key.remote_port);
        let mut to_end: Vec<(AiGroup, Option<AgentId>, String)> = Vec::new();
        let mut to_start: Option<(AiGroup, Option<AgentId>, String, String)> = None;
        let result = {
            let mut ft = lock_unpoison(flows);
            if let Some((old_g, old_ag, old_lbl)) = prev_to_end {
                to_end.push((old_g, old_ag, old_lbl));
                ft.flows.remove(&key);
            }
            if !ft.flows.contains_key(&key) && ft.flows.len() >= MAX_TRACKED_FLOWS {
                let evicted = ft.collect_pruned(now);
                for (_, g, ag, monitored, label) in evicted {
                    if monitored {
                        to_end.push((g, ag, label));
                    }
                }
                if ft.flows.len() >= MAX_TRACKED_FLOWS {
                    if let Some((ev_k, ev_g, ev_ag, ev_mon, ev_lbl)) = ft.pick_oldest_eviction() {
                        ft.flows.remove(&ev_k);
                        if ev_mon {
                            to_end.push((ev_g, ev_ag, ev_lbl));
                        }
                    }
                }
            }
            let entry = match ft.flows.get_mut(&key) {
                Some(meta) => {
                    let was_mon = meta.identity.monitored;
                    let old_g = meta.identity.group;
                    let old_ag = meta.identity.agent;
                    let old_lbl = meta.target_label.clone();
                    if !meta.has_sni {
                        if let Some(ref sni) = pkt_sni {
                            meta.target_label = format!("{sni}:{}", key.remote_port);
                            meta.has_sni = true;
                        }
                    }
                    if meta.rules_version != rules_ver || (!was_mon && identity.monitored) {
                        if was_mon && (!identity.monitored || old_g != identity.group || old_ag != identity.agent) {
                            to_end.push((old_g, old_ag, old_lbl));
                        }
                        if identity.monitored && (!was_mon || old_g != identity.group || old_ag != identity.agent) {
                            to_start = Some((
                                identity.group,
                                identity.agent,
                                identity.exe_name.clone(),
                                meta.target_label.clone(),
                            ));
                        }
                        meta.identity = identity;
                        meta.rules_version = rules_ver;
                    }
                    meta.id_checked = now;
                    meta.last_seen = now;
                    meta
                }
                None => {
                    let has_sni = pkt_sni.is_some();
                    let target_label = pkt_sni
                        .map(|h| format!("{h}:{}", key.remote_port))
                        .unwrap_or_else(|| format!("{}:{}", key.remote_ip, key.remote_port));
                    if identity.monitored {
                        to_start = Some((
                            identity.group,
                            identity.agent,
                            identity.exe_name.clone(),
                            target_label.clone(),
                        ));
                    }
                    ft.flows.entry(key).or_insert(FlowMeta {
                        identity,
                        target_label,
                        has_sni,
                        bytes_sent: 0,
                        rules_version: rules_ver,
                        id_checked: now,
                        last_seen: now,
                    })
                }
            };
            let is_fast = entry.bytes_sent < FLOW_FAST_TRACK_BYTES;
            entry.bytes_sent = entry.bytes_sent.saturating_add(payload.len() as u64);
            (entry.identity.clone(), entry.target_label.clone(), is_fast)
        };
        for (g, ag, label) in to_end {
            stats.on_connection_end_agent(g, ag, &label);
        }
        if let Some((g, ag, exe, label)) = to_start {
            stats.on_connection_start_agent(g, ag, &exe, &label, false);
        }
        result
    }

    fn resolve_inbound_known(&mut self, key: FlowKey) -> Option<(ClientIdentity, String)> {
        let now = Instant::now();
        let meta = self.flows.get_mut(&key)?;
        meta.last_seen = now;
        Some((meta.identity.clone(), meta.target_label.clone()))
    }

    fn collect_pruned(&mut self, now: Instant) -> Vec<(FlowKey, AiGroup, Option<AgentId>, bool, String)> {
        self.last_prune = now;
        let expired: Vec<(FlowKey, AiGroup, Option<AgentId>, bool, String)> = self
            .flows
            .iter()
            .filter(|(_, m)| now.saturating_duration_since(m.last_seen) >= FLOW_IDLE_EXPIRE)
            .map(|(k, m)| {
                (
                    *k,
                    m.identity.group,
                    m.identity.agent,
                    m.identity.monitored,
                    m.target_label.clone(),
                )
            })
            .collect();
        for (k, _, _, _, _) in &expired {
            self.flows.remove(k);
        }
        expired
    }

    fn pick_oldest_eviction(&self) -> Option<(FlowKey, AiGroup, Option<AgentId>, bool, String)> {
        self.flows
            .iter()
            .filter(|(_, m)| !m.identity.monitored)
            .min_by_key(|(_, m)| m.last_seen)
            .or_else(|| self.flows.iter().min_by_key(|(_, m)| m.last_seen))
            .map(|(k, m)| {
                (
                    *k,
                    m.identity.group,
                    m.identity.agent,
                    m.identity.monitored,
                    m.target_label.clone(),
                )
            })
    }

    fn close_all(&mut self, stats: &Stats) {
        let items: Vec<(AiGroup, Option<AgentId>, String)> = self
            .flows
            .drain()
            .filter_map(|(_, m)| {
                if m.identity.monitored {
                    Some((m.identity.group, m.identity.agent, m.target_label))
                } else {
                    None
                }
            })
            .collect();
        for (g, ag, label) in items {
            stats.on_connection_end_agent(g, ag, &label);
        }
    }
}

struct QueuedPacket {
    data: Vec<u8>,
    addr: WinDivertAddress,
    group: AiGroup,
    agent: Option<AgentId>,
    lane_idx: usize,
    monitored: bool,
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
    configured_burst: usize,
    burst_bytes: usize,
    tokens: f64,
    last_refill: Instant,
    interactive: VecDeque<QueuedPacket>,
    interactive_bytes: usize,
    interactive_streak: u32,
    lanes: [LaneQueue; AGENT_BUCKET_COUNT],
    virtual_clock: u64,
    paused: bool,
    shutdown: bool,
    notify_epoch: u64,
}

impl ShaperState {
    fn new(cfg: &Config) -> Self {
        let now = Instant::now();
        let rate_bps = kbps_to_bps(cfg.upload_kbps);
        let burst_bytes = resolve_burst_bytes(rate_bps, cfg.burst_bytes).max(1600);
        Self {
            rate_bps,
            configured_burst: cfg.burst_bytes,
            burst_bytes,
            tokens: burst_bytes as f64,
            last_refill: now,
            interactive: VecDeque::new(),
            interactive_bytes: 0,
            interactive_streak: 0,
            lanes: std::array::from_fn(|_| LaneQueue::new(now)),
            virtual_clock: 0,
            paused: false,
            shutdown: false,
            notify_epoch: 0,
        }
    }

    fn bump_epoch(&mut self) {
        self.notify_epoch = self.notify_epoch.wrapping_add(1);
    }

    fn max_debt(&self) -> f64 {
        (self.rate_bps * 0.5).max(self.burst_bytes as f64)
    }

    fn queued_count(&self) -> usize {
        self.interactive.len() + self.lanes.iter().map(|l| l.packets.len()).sum::<usize>()
    }

    fn enqueue(&mut self, pkt: QueuedPacket, is_interactive: bool) -> Option<QueuedPacket> {
        let now = Instant::now();
        if !pkt.monitored {
            return Some(pkt);
        }
        if is_interactive {
            let next = self.interactive_bytes.saturating_add(pkt.data.len());
            if next > MAX_INTERACTIVE_BYTES {
                return Some(pkt);
            }
            self.interactive_bytes = next;
            self.interactive.push_back(pkt);
            self.bump_epoch();
            return None;
        }
        let gi = pkt.lane_idx.min(AGENT_BUCKET_COUNT - 1);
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
        let next = lane.bytes.saturating_add(pkt.data.len());
        if next > MAX_LANE_BYTES {
            return Some(pkt);
        }
        lane.bytes = next;
        lane.packets.push_back(pkt);
        None
    }

    fn pop_next_ready(&mut self, now: Instant) -> Option<QueuedPacket> {
        if self.paused || self.rate_bps <= 0.0 || self.shutdown {
            if let Some(p) = self.interactive.pop_front() {
                self.interactive_bytes = self.interactive_bytes.saturating_sub(p.data.len());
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
            let need = self.interactive.front()?.data.len() as f64;
            if self.tokens >= need || (need > self.burst_bytes as f64 && self.tokens >= 0.0) {
                let floor = -self.max_debt();
                self.tokens = (self.tokens - need).max(floor);
                self.interactive_streak = self.interactive_streak.saturating_add(1);
                let p = self.interactive.pop_front()?;
                self.interactive_bytes = self.interactive_bytes.saturating_sub(p.data.len());
                return Some(p);
            }
            return None;
        }
        let max_age = if self.rate_bps > 0.0 {
            MAX_BULK_AGE.max(Duration::from_secs_f64((32768.0 / self.rate_bps).min(5.0)))
        } else {
            MAX_BULK_AGE
        };
        while let Some(gi) = self.pick_bulk_lane() {
            while let Some(front) = self.lanes[gi].packets.front() {
                if front.is_tcp
                    && self.lanes[gi].bytes > 32 * 1024
                    && now.saturating_duration_since(front.enqueued_at) > max_age
                {
                    if let Some(dropped) = self.lanes[gi].packets.pop_front() {
                        self.lanes[gi].bytes = self.lanes[gi].bytes.saturating_sub(dropped.data.len());
                    }
                    continue;
                }
                break;
            }
            if let Some(front) = self.lanes[gi].packets.front() {
                let need = front.data.len() as f64;
                if self.tokens >= need || (need > self.burst_bytes as f64 && self.tokens >= 0.0) {
                    let floor = -self.max_debt();
                    self.tokens = (self.tokens - need).max(floor);
                    let pkt = self.lanes[gi].packets.pop_front()?;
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
                return None;
            }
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
        let target_tokens = if need > self.burst_bytes as f64 {
            0.0
        } else {
            need
        };
        let deficit = (target_tokens - self.tokens).max(1.0);
        let secs = (deficit / self.rate_bps).clamp(0.0005, 0.05);
        Some(Duration::from_secs_f64(secs))
    }

    fn drain_all(&mut self) -> Vec<QueuedPacket> {
        let mut out = Vec::new();
        while let Some(p) = self.interactive.pop_front() {
            self.interactive_bytes = self.interactive_bytes.saturating_sub(p.data.len());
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
    _module: ModuleGuard,
    shaper_handle: isize,
    sniff_handle: isize,
    shared: Arc<(Mutex<ShaperState>, Condvar)>,
    queued_approx: Arc<AtomicUsize>,
    stop_flag: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    closed: Mutex<bool>,
}

fn cleanup_partial_start(
    api: WinDivertApi,
    shaper_handle: isize,
    sniff_handle: isize,
    shared: &(Mutex<ShaperState>, Condvar),
    stop_flag: &AtomicBool,
    threads: Vec<JoinHandle<()>>,
) {
    stop_flag.store(true, Ordering::SeqCst);
    unsafe {
        let _ = (api.shutdown)(shaper_handle, WINDIVERT_SHUTDOWN_RECV);
        let _ = (api.shutdown)(sniff_handle, WINDIVERT_SHUTDOWN_BOTH);
    }
    {
        let (lock, cv) = shared;
        let mut st = lock_unpoison(lock);
        st.shutdown = true;
        st.bump_epoch();
        cv.notify_all();
    }
    for h in threads {
        let _ = h.join();
    }
    unsafe {
        let _ = (api.shutdown)(shaper_handle, WINDIVERT_SHUTDOWN_BOTH);
        let _ = (api.close)(shaper_handle);
        let _ = (api.close)(sniff_handle);
    }
}

impl WinDivertEngine {
    pub fn start(
        cfg: &Config,
        stats: Arc<Stats>,
        classifier: Arc<ProcessClassifier>,
    ) -> Result<Arc<Self>, String> {
        let (api, module) = WinDivertApi::load()?;
        api.check_filter(OUTBOUND_FILTER)?;
        api.check_filter(INBOUND_SNIFF_FILTER)?;

        let out_c = CString::new(OUTBOUND_FILTER).map_err(|_| "invalid outbound filter".to_string())?;
        let shaper_handle = unsafe { (api.open)(out_c.as_ptr(), WINDIVERT_LAYER_NETWORK, 0, 0) };
        if shaper_handle == INVALID_HANDLE_VALUE || shaper_handle == 0 {
            let err = unsafe { GetLastError() };
            return Err(format_open_error(err));
        }
        unsafe {
            let _ = (api.set_param)(shaper_handle, WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
            let _ = (api.set_param)(shaper_handle, WINDIVERT_PARAM_QUEUE_TIME, 1000);
            let _ = (api.set_param)(shaper_handle, WINDIVERT_PARAM_QUEUE_SIZE, 8 * 1024 * 1024);
        }

        let in_c = CString::new(INBOUND_SNIFF_FILTER).map_err(|_| {
            unsafe {
                let _ = (api.close)(shaper_handle);
            }
            "invalid inbound filter".to_string()
        })?;
        let sniff_handle =
            unsafe { (api.open)(in_c.as_ptr(), WINDIVERT_LAYER_NETWORK, -1, WINDIVERT_FLAG_SNIFF) };
        if sniff_handle == INVALID_HANDLE_VALUE || sniff_handle == 0 {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = (api.close)(shaper_handle);
            }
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
        match thread::Builder::new()
            .name("netramp-wd-pacer".to_string())
            .spawn(move || pacer_loop(api, shaper_handle, p_shared, p_stats, p_queued))
        {
            Ok(h) => threads.push(h),
            Err(e) => {
                cleanup_partial_start(api, shaper_handle, sniff_handle, &shared, &stop_flag, threads);
                return Err(format!("spawn pacer failed: {e}"));
            }
        }

        let r_shared = Arc::clone(&shared);
        let r_stats = Arc::clone(&stats);
        let r_cls = Arc::clone(&classifier);
        let r_flows = Arc::clone(&flows);
        let r_stop = Arc::clone(&stop_flag);
        let r_queued = Arc::clone(&queued_approx);
        match thread::Builder::new()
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
            }) {
            Ok(h) => threads.push(h),
            Err(e) => {
                cleanup_partial_start(api, shaper_handle, sniff_handle, &shared, &stop_flag, threads);
                return Err(format!("spawn recv failed: {e}"));
            }
        }

        let s_stats = Arc::clone(&stats);
        let s_flows = Arc::clone(&flows);
        let s_stop = Arc::clone(&stop_flag);
        match thread::Builder::new()
            .name("netramp-wd-sniff".to_string())
            .spawn(move || sniff_loop(api, sniff_handle, s_stats, s_flows, s_stop))
        {
            Ok(h) => threads.push(h),
            Err(e) => {
                cleanup_partial_start(api, shaper_handle, sniff_handle, &shared, &stop_flag, threads);
                return Err(format!("spawn sniff failed: {e}"));
            }
        }

        Ok(Arc::new(Self {
            api,
            _module: module,
            shaper_handle,
            sniff_handle,
            shared,
            queued_approx,
            stop_flag,
            threads: Mutex::new(threads),
            closed: Mutex::new(false),
        }))
    }

    pub fn queued_packets(&self) -> usize {
        self.queued_approx.load(Ordering::Relaxed)
    }

    pub fn set_upload_kbps(&self, kbps: u64) {
        let (lock, cv) = &*self.shared;
        let mut st = lock_unpoison(lock);
        let now = Instant::now();
        if !st.paused {
            let st_mut = &mut *st;
            refill_tokens(
                &mut st_mut.tokens,
                &mut st_mut.last_refill,
                now,
                st_mut.rate_bps,
                st_mut.burst_bytes as f64,
            );
        }
        st.rate_bps = kbps_to_bps(kbps);
        st.burst_bytes = resolve_burst_bytes(st.rate_bps, st.configured_burst).max(1600);
        if st.rate_bps <= 0.0 {
            st.tokens = st.burst_bytes as f64;
        } else {
            let floor = -st.max_debt();
            st.tokens = st.tokens.clamp(floor, st.burst_bytes as f64);
        }
        st.last_refill = now;
        st.bump_epoch();
        cv.notify_all();
    }

    pub fn set_burst_bytes(&self, burst_bytes: usize) {
        let (lock, cv) = &*self.shared;
        let mut st = lock_unpoison(lock);
        st.configured_burst = burst_bytes;
        st.burst_bytes = resolve_burst_bytes(st.rate_bps, st.configured_burst).max(1600);
        let floor = -st.max_debt();
        st.tokens = st.tokens.clamp(floor, st.burst_bytes as f64);
        st.bump_epoch();
        cv.notify_all();
    }

    pub fn set_paused(&self, paused: bool) {
        let (lock, cv) = &*self.shared;
        let mut st = lock_unpoison(lock);
        st.paused = paused;
        if !paused {
            st.last_refill = Instant::now();
        }
        st.bump_epoch();
        cv.notify_all();
    }

    pub fn shutdown(&self) {
        let mut closed = lock_unpoison(&self.closed);
        if *closed {
            return;
        }
        self.stop_flag.store(true, Ordering::SeqCst);
        unsafe {
            let _ = (self.api.shutdown)(self.shaper_handle, WINDIVERT_SHUTDOWN_RECV);
            let _ = (self.api.shutdown)(self.sniff_handle, WINDIVERT_SHUTDOWN_BOTH);
        }
        {
            let (lock, cv) = &*self.shared;
            let mut st = lock_unpoison(lock);
            st.shutdown = true;
            st.bump_epoch();
            cv.notify_all();
        }
        let handles: Vec<JoinHandle<()>> = lock_unpoison(&self.threads).drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
        unsafe {
            let _ = (self.api.shutdown)(self.shaper_handle, WINDIVERT_SHUTDOWN_BOTH);
            let _ = (self.api.close)(self.shaper_handle);
            let _ = (self.api.close)(self.sniff_handle);
        }
        *closed = true;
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

fn is_fatal_recv_error(code: u32) -> bool {
    matches!(
        code,
        ERROR_ACCESS_DENIED | ERROR_INVALID_HANDLE | ERROR_NO_DATA | ERROR_OPERATION_ABORTED
    )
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
            if is_fatal_recv_error(unsafe { GetLastError() }) {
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
            let _ = send_raw(api, handle, pkt_bytes, &addr);
            continue;
        };
        if is_private_ip(parsed.dst_ip) {
            let _ = send_raw(api, handle, pkt_bytes, &addr);
            continue;
        }
        let key = FlowKey {
            is_tcp: parsed.is_tcp,
            is_v6: parsed.is_v6,
            local_ip: parsed.src_ip,
            local_port: parsed.src_port,
            remote_ip: parsed.dst_ip,
            remote_port: parsed.dst_port,
        };
        let payload = &pkt_bytes[parsed.payload_offset..parsed.payload_offset + parsed.payload_len];
        let (identity, target_label, is_fast) =
            FlowTracker::resolve_outbound(&flows, key, payload, &classifier, &stats);
        if !identity.monitored {
            if send_raw(api, handle, pkt_bytes, &addr) && identity.exe_name != "unknown" {
                stats.record_app_upload(&identity.exe_name, n as u64);
            }
            continue;
        }
        let is_interactive = parsed.payload_len <= INTERACTIVE_PAYLOAD_MAX
            || (is_fast && pkt_bytes.len() <= INTERACTIVE_FAST_PACKET_MAX);
        let (lock, cv) = &*shared;
        let pass_now = {
            let mut st = lock_unpoison(lock);
            if st.paused || st.rate_bps <= 0.0 || st.shutdown {
                true
            } else {
                let pkt = QueuedPacket {
                    data: pkt_bytes.to_vec(),
                    addr,
                    group: identity.group,
                    agent: identity.agent,
                    lane_idx: identity.lane_idx(),
                    monitored: true,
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
        if pass_now && send_raw(api, handle, pkt_bytes, &addr) {
            stats.on_upload_agent(
                identity.group,
                identity.agent,
                &identity.exe_name,
                &target_label,
                n as u64,
                false,
            );
            stats.record_app_upload(&identity.exe_name, n as u64);
        }
    }
    lock_unpoison(&flows).close_all(&stats);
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
        {
            let mut st = lock_unpoison(lock);
            loop {
                if st.shutdown {
                    ready = st.drain_all();
                    queued_approx.store(0, Ordering::Relaxed);
                    break;
                }
                if st.queued_count() == 0 {
                    queued_approx.store(0, Ordering::Relaxed);
                    st = wait_unpoison(cv, st);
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
                if !ready.is_empty() {
                    break;
                }
                if let Some(dur) = st.next_wait() {
                    if !dur.is_zero() {
                        let (next_st, _) = wait_timeout_unpoison(cv, st, dur);
                        st = next_st;
                        continue;
                    }
                }
                break;
            }
            if st.shutdown {
                drop(st);
                for pkt in ready {
                    let _ = send_raw(api, handle, &pkt.data, &pkt.addr);
                }
                return;
            }
        }
        for pkt in ready {
            let len = pkt.data.len() as u64;
            if send_raw(api, handle, &pkt.data, &pkt.addr) {
                stats.on_upload_agent(
                    pkt.group,
                    pkt.agent,
                    &pkt.exe_name,
                    &pkt.target_label,
                    len,
                    false,
                );
                stats.record_app_upload(&pkt.exe_name, len);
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
            if is_fatal_recv_error(unsafe { GetLastError() }) {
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
            local_ip: parsed.dst_ip,
            local_port: parsed.dst_port,
            remote_ip: parsed.src_ip,
            remote_port: parsed.src_port,
        };
        let found = flows
            .try_lock()
            .ok()
            .and_then(|mut ft| ft.resolve_inbound_known(key));
        if let Some((identity, target_label)) = found {
            if identity.monitored {
                stats.on_download_agent(
                    identity.group,
                    identity.agent,
                    &identity.exe_name,
                    &target_label,
                    n as u64,
                    false,
                );
            }
            if identity.exe_name != "unknown" {
                stats.record_app_download_try(&identity.exe_name, n as u64);
            }
        }
    }
}

fn send_raw(api: WinDivertApi, handle: isize, data: &[u8], addr: &WinDivertAddress) -> bool {
    let mut sent: u32 = 0;
    let ok = unsafe {
        (api.send)(
            handle,
            data.as_ptr() as *const c_void,
            data.len() as u32,
            &mut sent,
            addr,
        )
    };
    ok != 0 && sent as usize == data.len()
}
