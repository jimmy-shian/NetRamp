use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: isize = -1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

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

struct ProcNode {
    parent_pid: u32,
    exe_name: String,
}

struct ProcCache {
    updated_at: Instant,
    nodes: HashMap<u32, ProcNode>,
}

pub struct ProcessClassifier {
    cache: Mutex<ProcCache>,
}

impl ProcessClassifier {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(ProcCache {
                updated_at: Instant::now() - Duration::from_secs(10),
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
        is_v6: bool,
        local_port: u16,
        remote_port: u16,
    ) -> ClientIdentity {
        let pid = if is_tcp {
            if is_v6 {
                find_pid_v6(local_port, remote_port)
            } else {
                find_pid_v4(local_port, remote_port)
            }
        } else if is_v6 {
            find_udp_pid_v6(local_port)
        } else {
            find_udp_pid_v4(local_port)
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
        let mut cache = self.cache.lock().unwrap();
        let elapsed = cache.updated_at.elapsed();
        if elapsed >= Duration::from_secs(3)
            || (!cache.nodes.contains_key(&pid) && elapsed >= Duration::from_millis(500))
        {
            cache.nodes = snapshot_processes();
            cache.updated_at = Instant::now();
        }
        let exe_name = cache
            .nodes
            .get(&pid)
            .map(|n| n.exe_name.clone())
            .unwrap_or_else(|| format!("pid:{pid}"));
        let mut group = AiGroup::Other;
        let mut cur = pid;
        for _ in 0..8 {
            let Some(node) = cache.nodes.get(&cur) else {
                break;
            };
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

fn find_client_pid(peer: SocketAddr, listen_port: u16) -> Option<u32> {
    match peer {
        SocketAddr::V4(_) => find_pid_v4(peer.port(), listen_port),
        SocketAddr::V6(_) => find_pid_v6(peer.port(), listen_port),
    }
}

fn find_pid_v4(peer_port: u16, listen_port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    unsafe {
        let rc = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return None;
        }
    }
    if size < 4 {
        return None;
    }
    let mut buf = vec![0u8; (size as usize) + 256];
    let mut buf_len = buf.len() as u32;
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr(),
            &mut buf_len,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
    let base = 4usize;
    let max_rows = (buf_len as usize).saturating_sub(base) / row_size;
    let n = count.min(max_rows);
    for i in 0..n {
        let ptr = unsafe { buf.as_ptr().add(base + i * row_size) as *const MibTcpRowOwnerPid };
        let row = unsafe { std::ptr::read_unaligned(ptr) };
        let lport = port_from_network_u32(row.dw_local_port);
        let rport = port_from_network_u32(row.dw_remote_port);
        if lport == peer_port && rport == listen_port {
            return Some(row.dw_owning_pid);
        }
    }
    None
}

fn find_pid_v6(peer_port: u16, listen_port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    unsafe {
        let rc = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return None;
        }
    }
    if size < 4 {
        return None;
    }
    let mut buf = vec![0u8; (size as usize) + 256];
    let mut buf_len = buf.len() as u32;
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr(),
            &mut buf_len,
            0,
            AF_INET6,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
    let base = 4usize;
    let max_rows = (buf_len as usize).saturating_sub(base) / row_size;
    let n = count.min(max_rows);
    for i in 0..n {
        let ptr = unsafe { buf.as_ptr().add(base + i * row_size) as *const MibTcp6RowOwnerPid };
        let row = unsafe { std::ptr::read_unaligned(ptr) };
        let lport = port_from_network_u32(row.local_port);
        let rport = port_from_network_u32(row.remote_port);
        if lport == peer_port && rport == listen_port {
            return Some(row.owning_pid);
        }
    }
    None
}

fn find_udp_pid_v4(local_port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    unsafe {
        let rc = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return None;
        }
    }
    if size < 4 {
        return None;
    }
    let mut buf = vec![0u8; (size as usize) + 256];
    let mut buf_len = buf.len() as u32;
    let rc = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr(),
            &mut buf_len,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibUdpRowOwnerPid>();
    let base = 4usize;
    let max_rows = (buf_len as usize).saturating_sub(base) / row_size;
    let n = count.min(max_rows);
    for i in 0..n {
        let ptr = unsafe { buf.as_ptr().add(base + i * row_size) as *const MibUdpRowOwnerPid };
        let row = unsafe { std::ptr::read_unaligned(ptr) };
        if port_from_network_u32(row.dw_local_port) == local_port {
            return Some(row.dw_owning_pid);
        }
    }
    None
}

fn find_udp_pid_v6(local_port: u16) -> Option<u32> {
    let mut size: u32 = 0;
    unsafe {
        let rc = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return None;
        }
    }
    if size < 4 {
        return None;
    }
    let mut buf = vec![0u8; (size as usize) + 256];
    let mut buf_len = buf.len() as u32;
    let rc = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr(),
            &mut buf_len,
            0,
            AF_INET6,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibUdp6RowOwnerPid>();
    let base = 4usize;
    let max_rows = (buf_len as usize).saturating_sub(base) / row_size;
    let n = count.min(max_rows);
    for i in 0..n {
        let ptr = unsafe { buf.as_ptr().add(base + i * row_size) as *const MibUdp6RowOwnerPid };
        let row = unsafe { std::ptr::read_unaligned(ptr) };
        if port_from_network_u32(row.local_port) == local_port {
            return Some(row.owning_pid);
        }
    }
    None
}

fn snapshot_processes() -> HashMap<u32, ProcNode> {
    let mut map = HashMap::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap == 0 {
        return map;
    }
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
    unsafe {
        CloseHandle(snap);
    }
    map
}
