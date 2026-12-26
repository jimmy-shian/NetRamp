use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::net_util::{canonical_ip, lock_unpoison};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;
const TCP_STATE_CLOSED: u32 = 1;
const TCP_STATE_TIME_WAIT: u32 = 11;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: isize = -1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AiGroup {
    Agy,
    Claude,
    Codex,
    Other,
}

impl AiGroup {
    pub const ALL: [AiGroup; 4] = [
        AiGroup::Agy,
        AiGroup::Claude,
        AiGroup::Codex,
        AiGroup::Other,
    ];

    pub fn idx(self) -> usize {
        match self {
            AiGroup::Agy => 0,
            AiGroup::Claude => 1,
            AiGroup::Codex => 2,
            AiGroup::Other => 3,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AiGroup::Agy => "AGY",
            AiGroup::Claude => "Claude",
            AiGroup::Codex => "Codex",
            AiGroup::Other => "其他",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            AiGroup::Agy => "agy",
            AiGroup::Claude => "claude",
            AiGroup::Codex => "codex",
            AiGroup::Other => "other",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ClientIdentity {
    pub group: AiGroup,
    pub exe_name: String,
}

#[repr(C)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
struct MibTcp6RowOwnerPid {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    remote_addr: [u8; 16],
    remote_scope_id: u32,
    remote_port: u32,
    state: u32,
    owning_pid: u32,
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
struct MibUdpRowOwnerPid {
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
struct MibUdp6RowOwnerPid {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    owning_pid: u32,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut u8,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        p_udp_table: *mut u8,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
    fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn CloseHandle(h_object: isize) -> i32;
}

struct HandleGuard(isize);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct ProcNode {
    parent_pid: u32,
    exe_name: String,
}

struct ProcCache {
    updated_at: Option<Instant>,
    nodes: HashMap<u32, ProcNode>,
}

pub struct ProcessClassifier {
    cache: Mutex<ProcCache>,
}

impl ProcessClassifier {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(ProcCache {
                updated_at: None,
                nodes: HashMap::new(),
            }),
        }
    }

    pub fn identify(&self, peer: SocketAddr, listen_port: u16) -> ClientIdentity {
        let pid = find_client_pid(peer, listen_port).unwrap_or(0);
        self.identity_for_pid(pid)
    }

    pub fn identify_socket(
        &self,
        is_tcp: bool,
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
    ) -> ClientIdentity {
        let pid = if is_tcp {
            find_tcp_pid(local_ip, local_port, remote_ip, remote_port)
        } else {
            find_udp_pid(local_ip, local_port)
        }
        .unwrap_or(0);
        self.identity_for_pid(pid)
    }

    fn identity_for_pid(&self, pid: u32) -> ClientIdentity {
        if pid == 0 || pid == std::process::id() {
            return ClientIdentity {
                group: AiGroup::Other,
                exe_name: "unknown".to_string(),
            };
        }
        let need_refresh = {
            let cache = lock_unpoison(&self.cache);
            match cache.updated_at {
                None => true,
                Some(t) => {
                    let elapsed = t.elapsed();
                    elapsed >= Duration::from_secs(3)
                        || (!cache.nodes.contains_key(&pid) && elapsed >= Duration::from_millis(500))
                }
            }
        };
        if need_refresh {
            if let Some(fresh) = snapshot_processes() {
                let mut cache = lock_unpoison(&self.cache);
                cache.nodes = fresh;
                cache.updated_at = Some(Instant::now());
            } else {
                let mut cache = lock_unpoison(&self.cache);
                if cache.updated_at.is_none() {
                    cache.updated_at = Some(Instant::now());
                }
            }
        }
        let cache = lock_unpoison(&self.cache);
        resolve_identity_in_nodes(&cache.nodes, pid)
    }
}

pub fn is_excluded_browser(name: &str) -> bool {
    const BROWSERS: [&str; 6] = [
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
    ];
    BROWSERS.iter().any(|b| name.eq_ignore_ascii_case(b))
}

fn resolve_identity_in_nodes(nodes: &HashMap<u32, ProcNode>, pid: u32) -> ClientIdentity {
    let exe_name = nodes
        .get(&pid)
        .map(|n| n.exe_name.clone())
        .unwrap_or_else(|| format!("pid:{pid}"));
    let mut group = AiGroup::Other;
    let mut cur = pid;
    let mut visited = [0u32; 8];
    for step in 0..visited.len() {
        if visited[..step].contains(&cur) {
            break;
        }
        visited[step] = cur;
        let Some(node) = nodes.get(&cur) else {
            break;
        };
        if step == 0 && is_excluded_browser(&node.exe_name) {
            break;
        }
        let g = classify_exe(&node.exe_name);
        if g != AiGroup::Other {
            group = g;
            break;
        }
        if node.parent_pid == 0 || node.parent_pid == cur {
            break;
        }
        cur = node.parent_pid;
    }
    ClientIdentity { group, exe_name }
}

#[cfg(test)]
pub fn resolve_group_for_test(entries: &[(u32, u32, &str)], pid: u32) -> AiGroup {
    let nodes: HashMap<u32, ProcNode> = entries
        .iter()
        .map(|&(p, pp, name)| {
            (
                p,
                ProcNode {
                    parent_pid: pp,
                    exe_name: name.to_string(),
                },
            )
        })
        .collect();
    resolve_identity_in_nodes(&nodes, pid).group
}

pub fn classify_exe(name: &str) -> AiGroup {
    let lower = name.to_ascii_lowercase();
    if lower == "agy.exe"
        || lower == "antigravity.exe"
        || lower == "language_server.exe"
        || lower.starts_with("agy-")
    {
        return AiGroup::Agy;
    }
    if lower == "claude.exe" || lower.starts_with("claude-") {
        return AiGroup::Claude;
    }
    if lower == "codex.exe"
        || lower.starts_with("codex-")
        || lower == "chatgpt.exe"
    {
        return AiGroup::Codex;
    }
    AiGroup::Other
}

fn port_from_network_u32(val: u32) -> u16 {
    u16::from_be((val & 0xffff) as u16)
}

fn fetch_table(is_tcp: bool, af: u32, class: u32) -> Option<(Vec<u32>, usize)> {
    let mut size: u32 = 0;
    for _ in 0..4 {
        let probe_len = size.max(4) as usize;
        let alloc_bytes = probe_len.checked_add(1024)?.min(MAX_TABLE_BYTES);
        if alloc_bytes < 4 {
            return None;
        }
        let words = alloc_bytes.div_ceil(4);
        let mut buf = vec![0u32; words];
        let mut buf_len = u32::try_from(buf.len() * 4).ok()?;
        let rc = unsafe {
            if is_tcp {
                GetExtendedTcpTable(buf.as_mut_ptr() as *mut u8, &mut buf_len, 0, af, class, 0)
            } else {
                GetExtendedUdpTable(buf.as_mut_ptr() as *mut u8, &mut buf_len, 0, af, class, 0)
            }
        };
        if rc == 0 {
            let valid_len = (buf_len as usize).min(buf.len() * 4);
            if valid_len < 4 {
                return None;
            }
            return Some((buf, valid_len));
        }
        if rc != ERROR_INSUFFICIENT_BUFFER || buf_len <= size {
            return None;
        }
        size = buf_len;
    }
    None
}

fn find_client_pid(peer: SocketAddr, listen_port: u16) -> Option<u32> {
    let ip = canonical_ip(peer.ip());
    find_tcp_pid(ip, peer.port(), ip, listen_port)
}

fn find_tcp_pid(
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
) -> Option<u32> {
    match (canonical_ip(local_ip), canonical_ip(remote_ip)) {
        (IpAddr::V4(lip), IpAddr::V4(rip)) => find_pid_v4(lip, local_port, rip, remote_port)
            .or_else(|| {
                find_pid_v6(
                    lip.to_ipv6_mapped(),
                    local_port,
                    rip.to_ipv6_mapped(),
                    remote_port,
                )
            }),
        (IpAddr::V6(lip), IpAddr::V6(rip)) => find_pid_v6(lip, local_port, rip, remote_port),
        _ => None,
    }
}

fn find_udp_pid(local_ip: IpAddr, local_port: u16) -> Option<u32> {
    match canonical_ip(local_ip) {
        IpAddr::V4(lip) => find_udp_pid_v4(lip, local_port)
            .or_else(|| find_udp_pid_v6(lip.to_ipv6_mapped(), local_port)),
        IpAddr::V6(lip) => find_udp_pid_v6(lip, local_port),
    }
}

fn is_active_tcp_state(state: u32) -> bool {
    state != TCP_STATE_CLOSED && state != TCP_STATE_TIME_WAIT
}

fn find_pid_v4(
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Option<u32> {
    let (buf, valid_len) = fetch_table(true, AF_INET, TCP_TABLE_OWNER_PID_ALL)?;
    let count = buf[0] as usize;
    let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
    let base = 4usize;
    let max_rows = valid_len.saturating_sub(base) / row_size;
    let n = count.min(max_rows);
    let raw_bytes = buf.as_ptr() as *const u8;
    let mut best_score = 0u8;
    let mut best_pid = None;
    for i in 0..n {
        let ptr = unsafe { raw_bytes.add(base + i * row_size) as *const MibTcpRowOwnerPid };
        let row = unsafe { std::ptr::read_unaligned(ptr) };
        let lport = port_from_network_u32(row.dw_local_port);
        let rport = port_from_network_u32(row.dw_remote_port);
        if lport != local_port || rport != remote_port {
            continue;
        }
        let lip = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes());
        let rip = Ipv4Addr::from(row.dw_remote_addr.to_ne_bytes());
        let ip_match = lip == local_ip && rip == remote_ip;
        let active = is_active_tcp_state(row.dw_state) && row.dw_owning_pid != 0;
        let score = if ip_match && active {
            4
        } else if active {
            3
        } else if ip_match {
            2
        } else {
            1
        };
        if score > best_score {
            best_score = score;
            best_pid = Some(row.dw_owning_pid);
            if score == 4 {
                break;
            }
        }
    }
    best_pid
}

fn find_pid_v6(
    local_ip: Ipv6Addr,
    local_port: u16,
    remote_ip: Ipv6Addr,
    remote_port: u16,
) -> Option<u32> {
    let (buf, valid_len) = fetch_table(true, AF_INET6, TCP_TABLE_OWNER_PID_ALL)?;
    let count = buf[0] as usize;
    let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
    let base = 4usize;
    let max_rows = valid_len.saturating_sub(base) / row_size;
    let n = count.min(max_rows);
    let raw_bytes = buf.as_ptr() as *const u8;
    let mut best_score = 0u8;
    let mut best_pid = None;
    for i in 0..n {
        let ptr = unsafe { raw_bytes.add(base + i * row_size) as *const MibTcp6RowOwnerPid };
        let row = unsafe { std::ptr::read_unaligned(ptr) };
        let lport = port_from_network_u32(row.local_port);
        let rport = port_from_network_u32(row.remote_port);
        if lport != local_port || rport != remote_port {
            continue;
        }
        let lip = Ipv6Addr::from(row.local_addr);
        let rip = Ipv6Addr::from(row.remote_addr);
        let ip_match = lip == local_ip && rip == remote_ip;
        let active = is_active_tcp_state(row.state) && row.owning_pid != 0;
        let score = if ip_match && active {
            4
        } else if active {
            3
        } else if ip_match {
            2
        } else {
            1
        };
        if score > best_score {
            best_score = score;
            best_pid = Some(row.owning_pid);
            if score == 4 {
                break;
            }
        }
    }
    best_pid
}

fn find_udp_pid_v4(local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
    let (buf, valid_len) = fetch_table(false, AF_INET, UDP_TABLE_OWNER_PID)?;
    let count = buf[0] as usize;
    let row_size = std::mem::size_of::<MibUdpRowOwnerPid>();
    let base = 4usize;
    let max_rows = valid_len.saturating_sub(base) / row_size;
    let n = count.min(max_rows);
    let raw_bytes = buf.as_ptr() as *const u8;
    let mut fallback = None;
    for i in 0..n {
        let ptr = unsafe { raw_bytes.add(base + i * row_size) as *const MibUdpRowOwnerPid };
        let row = unsafe { std::ptr::read_unaligned(ptr) };
        if port_from_network_u32(row.dw_local_port) != local_port {
            continue;
        }
        let lip = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes());
        if lip == local_ip {
            return Some(row.dw_owning_pid);
        }
        if lip.is_unspecified() && fallback.is_none() {
            fallback = Some(row.dw_owning_pid);
        }
    }
    fallback
}

fn find_udp_pid_v6(local_ip: Ipv6Addr, local_port: u16) -> Option<u32> {
    let (buf, valid_len) = fetch_table(false, AF_INET6, UDP_TABLE_OWNER_PID)?;
    let count = buf[0] as usize;
    let row_size = std::mem::size_of::<MibUdp6RowOwnerPid>();
    let base = 4usize;
    let max_rows = valid_len.saturating_sub(base) / row_size;
    let n = count.min(max_rows);
    let raw_bytes = buf.as_ptr() as *const u8;
    let mut fallback = None;
    for i in 0..n {
        let ptr = unsafe { raw_bytes.add(base + i * row_size) as *const MibUdp6RowOwnerPid };
        let row = unsafe { std::ptr::read_unaligned(ptr) };
        if port_from_network_u32(row.local_port) != local_port {
            continue;
        }
        let lip = Ipv6Addr::from(row.local_addr);
        if lip == local_ip {
            return Some(row.owning_pid);
        }
        if lip.is_unspecified() && fallback.is_none() {
            fallback = Some(row.owning_pid);
        }
    }
    fallback
}

fn snapshot_processes() -> Option<HashMap<u32, ProcNode>> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap == 0 {
        return None;
    }
    let _guard = HandleGuard(snap);
    let mut map = HashMap::new();
    let mut entry = ProcessEntry32W {
        dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
        cnt_usage: 0,
        th32_process_id: 0,
        th32_default_heap_id: 0,
        th32_module_id: 0,
        cnt_threads: 0,
        th32_parent_process_id: 0,
        pc_pri_class_base: 0,
        dw_flags: 0,
        sz_exe_file: [0; 260],
    };
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    if ok == 0 {
        return None;
    }
    while ok != 0 {
        let end = entry
            .sz_exe_file
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.sz_exe_file.len());
        let name = String::from_utf16_lossy(&entry.sz_exe_file[..end]);
        map.insert(
            entry.th32_process_id,
            ProcNode {
                parent_pid: entry.th32_parent_process_id,
                exe_name: name,
            },
        );
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    Some(map)
}
