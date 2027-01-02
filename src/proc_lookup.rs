use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::net_util::{canonical_ip, lock_unpoison, wide};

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
const MAX_CUSTOM_RULES: usize = 32;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0001;
const MOVEFILE_WRITE_THROUGH: u32 = 0x0008;
static SETTINGS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgentId {
    Agy,
    Claude,
    Codex,
    OpenCode,
    Cline,
    Cursor,
    Windsurf,
    Aider,
    Gemini,
    Copilot,
    Roo,
}

pub const CUSTOM_BUCKET_IDX: usize = AgentId::ALL.len();
pub const AGENT_BUCKET_COUNT: usize = AgentId::ALL.len() + 1;

impl AgentId {
    pub const ALL: [AgentId; 11] = [
        AgentId::Agy,
        AgentId::Claude,
        AgentId::Codex,
        AgentId::OpenCode,
        AgentId::Cline,
        AgentId::Cursor,
        AgentId::Windsurf,
        AgentId::Aider,
        AgentId::Gemini,
        AgentId::Copilot,
        AgentId::Roo,
    ];

    pub fn idx(self) -> usize {
        match self {
            AgentId::Agy => 0,
            AgentId::Claude => 1,
            AgentId::Codex => 2,
            AgentId::OpenCode => 3,
            AgentId::Cline => 4,
            AgentId::Cursor => 5,
            AgentId::Windsurf => 6,
            AgentId::Aider => 7,
            AgentId::Gemini => 8,
            AgentId::Copilot => 9,
            AgentId::Roo => 10,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            AgentId::Agy => "agy",
            AgentId::Claude => "claude",
            AgentId::Codex => "codex",
            AgentId::OpenCode => "opencode",
            AgentId::Cline => "cline",
            AgentId::Cursor => "cursor",
            AgentId::Windsurf => "windsurf",
            AgentId::Aider => "aider",
            AgentId::Gemini => "gemini",
            AgentId::Copilot => "copilot",
            AgentId::Roo => "roo",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AgentId::Agy => "AGY",
            AgentId::Claude => "Claude",
            AgentId::Codex => "Codex",
            AgentId::OpenCode => "OpenCode",
            AgentId::Cline => "Cline",
            AgentId::Cursor => "Cursor",
            AgentId::Windsurf => "Windsurf",
            AgentId::Aider => "Aider",
            AgentId::Gemini => "Gemini CLI",
            AgentId::Copilot => "Copilot",
            AgentId::Roo => "Roo / Kilo",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            AgentId::Agy => "agy.exe",
            AgentId::Claude => "claude.exe",
            AgentId::Codex => "codex / chatgpt",
            AgentId::OpenCode => "opencode.exe",
            AgentId::Cline => "cline.exe",
            AgentId::Cursor => "cursor.exe",
            AgentId::Windsurf => "windsurf.exe",
            AgentId::Aider => "aider.exe",
            AgentId::Gemini => "gemini.exe",
            AgentId::Copilot => "copilot.exe",
            AgentId::Roo => "roo / kilo",
        }
    }

    pub fn default_enabled(self) -> bool {
        matches!(
            self,
            AgentId::Agy | AgentId::Claude | AgentId::Codex | AgentId::OpenCode | AgentId::Cline
        )
    }

    pub fn group(self) -> AiGroup {
        match self {
            AgentId::Agy => AiGroup::Agy,
            AgentId::Claude => AiGroup::Claude,
            AgentId::Codex => AiGroup::Codex,
            _ => AiGroup::Other,
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.key().eq_ignore_ascii_case(key))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorRules {
    pub enabled_agents: [bool; AgentId::ALL.len()],
    pub custom_exes: Vec<String>,
}

impl Default for MonitorRules {
    fn default() -> Self {
        let mut enabled_agents = [false; AgentId::ALL.len()];
        for agent in AgentId::ALL {
            enabled_agents[agent.idx()] = agent.default_enabled();
        }
        Self {
            enabled_agents,
            custom_exes: Vec::new(),
        }
    }
}

impl MonitorRules {
    pub fn is_agent_enabled(&self, agent: AgentId) -> bool {
        self.enabled_agents[agent.idx()]
    }

    pub fn enabled_agent_count(&self) -> usize {
        self.enabled_agents.iter().filter(|&&v| v).count()
    }

    pub fn has_custom_exe(&self, exe_name: &str) -> bool {
        let lower = exe_name.trim().to_ascii_lowercase();
        self.custom_exes.iter().any(|c| c == &lower)
    }

    pub fn is_exe_monitored(&self, exe_name: &str) -> bool {
        if self.has_custom_exe(exe_name) {
            return true;
        }
        if let Some(agent) = classify_agent(exe_name) {
            return self.is_agent_enabled(agent);
        }
        false
    }

    pub fn encode_tsv(&self) -> String {
        let mut out = String::new();
        for agent in AgentId::ALL {
            let v = if self.enabled_agents[agent.idx()] { "1" } else { "0" };
            out.push_str(&format!("agent\t{}\t{v}\n", agent.key()));
        }
        for exe in &self.custom_exes {
            out.push_str(&format!("custom\t{exe}\n"));
        }
        out
    }

    pub fn decode_tsv(raw: &str) -> Self {
        let mut rules = Self::default();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.split('\t');
            match parts.next() {
                Some("agent") => {
                    if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
                        if let Some(agent) = AgentId::from_key(key) {
                            rules.enabled_agents[agent.idx()] = val == "1" || val.eq_ignore_ascii_case("true");
                        }
                    }
                }
                Some("custom") => {
                    if let Some(exe) = parts.next() {
                        if let Ok(norm) = normalize_custom_exe_name(exe) {
                            if rules.custom_exes.len() < MAX_CUSTOM_RULES
                                && !rules.custom_exes.iter().any(|c| c == &norm)
                            {
                                rules.custom_exes.push(norm);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        rules.custom_exes.sort();
        rules
    }
}

pub fn normalize_custom_exe_name(input: &str) -> Result<String, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("請輸入程式名稱".to_string());
    }
    if raw.chars().any(|c| {
        matches!(
            c,
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\t'
        ) || c.is_whitespace()
            || c.is_ascii_control()
    }) {
        return Err("格式無效，請輸入行程名稱如 python.exe".to_string());
    }
    let mut lower = raw.to_ascii_lowercase();
    if !lower.contains('.') {
        lower.push_str(".exe");
    }
    if lower.starts_with('.') || lower.len() > 128 {
        return Err("程式名稱格式或長度無效".to_string());
    }
    if matches!(
        lower.as_str(),
        "netramp.exe" | "netrampapp.exe" | "網路匝道.exe" | "unknown"
    ) {
        return Err("不可將本程式加入監控".to_string());
    }
    Ok(lower)
}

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
    pub agent: Option<AgentId>,
    pub exe_name: String,
    pub monitored: bool,
}

impl ClientIdentity {
    pub fn lane_idx(&self) -> usize {
        self.agent.map(|a| a.idx()).unwrap_or(CUSTOM_BUCKET_IDX)
    }

    pub fn display_label(&self) -> &'static str {
        self.agent.map(|a| a.label()).unwrap_or("自訂")
    }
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
    fn MoveFileExW(existing: *const u16, new_file: *const u16, flags: u32) -> i32;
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
    rules: Mutex<MonitorRules>,
    rules_version: AtomicU64,
    settings_file: PathBuf,
}

fn default_settings_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("NetRamp"))
        .unwrap_or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .unwrap_or_else(|| PathBuf::from("."))
        });
    base.join("settings.tsv")
}

fn write_text_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("建立設定目錄失敗: {e}"))?;
    }
    let seq = SETTINGS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp).map_err(|e| format!("寫入設定失敗: {e}"))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("寫入設定失敗: {e}"))?;
        f.sync_all().map_err(|e| format!("同步設定失敗: {e}"))?;
    }
    let src_w = wide(&tmp.to_string_lossy());
    let dst_w = wide(&path.to_string_lossy());
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let _ = fs::remove_file(&tmp);
        return Err("更新設定檔失敗".to_string());
    }
    Ok(())
}

impl ProcessClassifier {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(ProcCache {
                updated_at: None,
                nodes: HashMap::new(),
            }),
            rules: Mutex::new(MonitorRules::default()),
            rules_version: AtomicU64::new(1),
            settings_file: default_settings_path(),
        }
    }

    pub fn load_settings(&self) -> Result<(), String> {
        let raw = match fs::read_to_string(&self.settings_file) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(format!("讀取設定失敗: {err}")),
        };
        let loaded = MonitorRules::decode_tsv(&raw);
        *lock_unpoison(&self.rules) = loaded;
        self.rules_version.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub fn rules_version(&self) -> u64 {
        self.rules_version.load(Ordering::Acquire)
    }

    pub fn rules_snapshot(&self) -> MonitorRules {
        lock_unpoison(&self.rules).clone()
    }

    pub fn toggle_agent(&self, agent: AgentId) -> Result<bool, String> {
        let (enabled, encoded) = {
            let mut rules = lock_unpoison(&self.rules);
            let next = !rules.enabled_agents[agent.idx()];
            rules.enabled_agents[agent.idx()] = next;
            (next, rules.encode_tsv())
        };
        self.rules_version.fetch_add(1, Ordering::Release);
        write_text_atomic(&self.settings_file, &encoded)?;
        Ok(enabled)
    }

    pub fn add_custom_exe(&self, raw: &str) -> Result<String, String> {
        let norm = normalize_custom_exe_name(raw)?;
        let encoded = {
            let mut rules = lock_unpoison(&self.rules);
            if rules.custom_exes.iter().any(|c| c == &norm) {
                return Err(format!("{norm} 已在自訂清單"));
            }
            if rules.custom_exes.len() >= MAX_CUSTOM_RULES {
                return Err(format!("自訂程式上限為 {MAX_CUSTOM_RULES} 個"));
            }
            rules.custom_exes.push(norm.clone());
            rules.custom_exes.sort();
            rules.encode_tsv()
        };
        self.rules_version.fetch_add(1, Ordering::Release);
        write_text_atomic(&self.settings_file, &encoded)?;
        Ok(norm)
    }

    pub fn remove_custom_exe(&self, exe_name: &str) -> Result<bool, String> {
        let norm = exe_name.trim().to_ascii_lowercase();
        let (removed, encoded) = {
            let mut rules = lock_unpoison(&self.rules);
            let before = rules.custom_exes.len();
            rules.custom_exes.retain(|c| c != &norm);
            let changed = rules.custom_exes.len() != before;
            (changed, rules.encode_tsv())
        };
        if removed {
            self.rules_version.fetch_add(1, Ordering::Release);
            write_text_atomic(&self.settings_file, &encoded)?;
        }
        Ok(removed)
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
                agent: None,
                exe_name: "unknown".to_string(),
                monitored: false,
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
        let rules = lock_unpoison(&self.rules).clone();
        let cache = lock_unpoison(&self.cache);
        resolve_identity_in_nodes(&cache.nodes, pid, &rules)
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

fn resolve_identity_in_nodes(
    nodes: &HashMap<u32, ProcNode>,
    pid: u32,
    rules: &MonitorRules,
) -> ClientIdentity {
    let exe_name = nodes
        .get(&pid)
        .map(|n| n.exe_name.clone())
        .unwrap_or_else(|| format!("pid:{pid}"));
    if rules.has_custom_exe(&exe_name) {
        return ClientIdentity {
            group: AiGroup::Other,
            agent: None,
            exe_name,
            monitored: true,
        };
    }
    let mut group = AiGroup::Other;
    let mut matched_agent = None;
    let mut monitored = false;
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
        if step > 0 && rules.has_custom_exe(&node.exe_name) {
            group = AiGroup::Other;
            matched_agent = None;
            monitored = true;
            break;
        }
        if step == 0 && is_excluded_browser(&node.exe_name) {
            break;
        }
        if let Some(agent) = classify_agent(&node.exe_name) {
            if rules.is_agent_enabled(agent) {
                group = agent.group();
                matched_agent = Some(agent);
                monitored = true;
            }
            break;
        }
        if node.parent_pid == 0 || node.parent_pid == cur {
            break;
        }
        cur = node.parent_pid;
    }
    ClientIdentity {
        group,
        agent: matched_agent,
        exe_name,
        monitored,
    }
}

#[cfg(test)]
pub fn resolve_group_for_test(entries: &[(u32, u32, &str)], pid: u32) -> AiGroup {
    resolve_identity_for_test(entries, pid, &MonitorRules::default()).group
}

#[cfg(test)]
pub fn resolve_identity_for_test(
    entries: &[(u32, u32, &str)],
    pid: u32,
    rules: &MonitorRules,
) -> ClientIdentity {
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
    resolve_identity_in_nodes(&nodes, pid, rules)
}

pub fn classify_agent(name: &str) -> Option<AgentId> {
    let lower = name.to_ascii_lowercase();
    if lower == "agy.exe"
        || lower == "antigravity.exe"
        || lower == "language_server.exe"
        || lower.starts_with("agy-")
    {
        return Some(AgentId::Agy);
    }
    if lower == "claude.exe" || lower.starts_with("claude-") {
        return Some(AgentId::Claude);
    }
    if lower == "codex.exe" || lower.starts_with("codex-") || lower == "chatgpt.exe" {
        return Some(AgentId::Codex);
    }
    if lower == "opencode.exe" || lower.starts_with("opencode-") {
        return Some(AgentId::OpenCode);
    }
    if lower == "cline.exe" || lower.starts_with("cline-") {
        return Some(AgentId::Cline);
    }
    if lower == "cursor.exe" || lower.starts_with("cursor-") {
        return Some(AgentId::Cursor);
    }
    if lower == "windsurf.exe" || lower.starts_with("windsurf-") {
        return Some(AgentId::Windsurf);
    }
    if lower == "aider.exe" || lower.starts_with("aider-") {
        return Some(AgentId::Aider);
    }
    if lower == "gemini.exe" || lower.starts_with("gemini-") {
        return Some(AgentId::Gemini);
    }
    if lower == "copilot.exe" || lower.starts_with("copilot-") {
        return Some(AgentId::Copilot);
    }
    if lower == "roo.exe"
        || lower == "roocode.exe"
        || lower == "kilo.exe"
        || lower == "kilocode.exe"
    {
        return Some(AgentId::Roo);
    }
    None
}

pub fn classify_exe(name: &str) -> AiGroup {
    classify_agent(name).map(|a| a.group()).unwrap_or(AiGroup::Other)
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
