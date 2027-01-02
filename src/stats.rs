use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use crate::net_util::{json_escape, lock_unpoison};
use crate::proc_lookup::{AgentId, AiGroup, AGENT_BUCKET_COUNT, CUSTOM_BUCKET_IDX};

const RATE_SLOTS: usize = 10;
const SLOT_MS: u64 = 100;
const FREQ_SLOTS: usize = 60;
const FREQ_SLOT_MS: u64 = 1000;
const MAX_TARGETS: usize = 256;
const MAX_APP_USAGE: usize = 64;
pub const HISTORY_LEN: usize = 60;
pub const FREQ_HISTORY_LEN: usize = 30;

struct RollingCounter<const N: usize> {
    slots: [u64; N],
    slot_idx: usize,
    last_slot: u64,
    slot_ms: u64,
}

impl<const N: usize> RollingCounter<N> {
    fn new(start_ms: u64, slot_ms: u64) -> Self {
        Self {
            slots: [0; N],
            slot_idx: 0,
            last_slot: start_ms / slot_ms,
            slot_ms,
        }
    }

    fn advance(&mut self, now_ms: u64) {
        let cur = now_ms / self.slot_ms;
        if cur <= self.last_slot {
            return;
        }
        let delta = (cur - self.last_slot) as usize;
        if delta >= N {
            self.slots = [0; N];
            self.slot_idx = (cur as usize) % N;
        } else {
            for _ in 0..delta {
                self.slot_idx = (self.slot_idx + 1) % N;
                self.slots[self.slot_idx] = 0;
            }
        }
        self.last_slot = cur;
    }

    fn add(&mut self, now_ms: u64, value: u64) {
        self.advance(now_ms);
        self.slots[self.slot_idx] = self.slots[self.slot_idx].saturating_add(value);
    }

    fn sum(&mut self, now_ms: u64) -> u64 {
        self.advance(now_ms);
        self.slots.iter().copied().fold(0u64, u64::saturating_add)
    }
}

struct GroupEntry {
    active_tunnels: usize,
    request_count: u64,
    upload_bytes: u64,
    download_bytes: u64,
    upload_rate: RollingCounter<RATE_SLOTS>,
    download_rate: RollingCounter<RATE_SLOTS>,
    req_per_min: RollingCounter<FREQ_SLOTS>,
    pending_sec_reqs: u64,
}

impl GroupEntry {
    fn new(now_ms: u64) -> Self {
        Self {
            active_tunnels: 0,
            request_count: 0,
            upload_bytes: 0,
            download_bytes: 0,
            upload_rate: RollingCounter::new(now_ms, SLOT_MS),
            download_rate: RollingCounter::new(now_ms, SLOT_MS),
            req_per_min: RollingCounter::new(now_ms, FREQ_SLOT_MS),
            pending_sec_reqs: 0,
        }
    }
}

struct TargetEntry {
    group: AiGroup,
    agent: Option<AgentId>,
    target: String,
    exe_name: String,
    active_tunnels: usize,
    request_count: u64,
    upload_bytes: u64,
    download_bytes: u64,
    bypass: bool,
    upload_rate: RollingCounter<RATE_SLOTS>,
    download_rate: RollingCounter<RATE_SLOTS>,
    req_per_min: RollingCounter<FREQ_SLOTS>,
    last_seen_ms: u64,
}

#[derive(Clone)]
pub struct HistorySample {
    pub upload_bps: [u64; 4],
    pub reqs: [u64; 4],
    pub lane_upload_bps: [u64; AGENT_BUCKET_COUNT],
    pub lane_reqs: [u64; AGENT_BUCKET_COUNT],
}

#[derive(Clone)]
pub struct LaneSnapshot {
    pub lane_idx: usize,
    pub active_tunnels: usize,
    pub request_count: u64,
    pub req_per_min: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub current_upload_bps: u64,
    pub current_download_bps: u64,
}

#[derive(Clone)]
pub struct GroupSnapshot {
    pub group: AiGroup,
    pub active_tunnels: usize,
    pub request_count: u64,
    pub req_per_min: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub current_upload_bps: u64,
    pub current_download_bps: u64,
}

#[derive(Clone)]
pub struct TargetSnapshot {
    pub group: AiGroup,
    pub agent: Option<AgentId>,
    pub exe_name: String,
    pub target: String,
    pub active_tunnels: usize,
    pub request_count: u64,
    pub req_per_min: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub current_upload_bps: u64,
    pub current_download_bps: u64,
    pub bypass: bool,
}

#[derive(Clone)]
pub struct StatsSnapshot {
    pub uptime_secs: u64,
    pub total_upload_bytes: u64,
    pub total_download_bytes: u64,
    pub bypass_bytes: u64,
    pub current_upload_bps: u64,
    pub current_download_bps: u64,
    pub active_tunnels: usize,
    pub total_connections: u64,
    pub req_per_min: u64,
    pub rejected_connections: u64,
    pub groups: [GroupSnapshot; 4],
    pub lanes: [LaneSnapshot; AGENT_BUCKET_COUNT],
    pub targets: Vec<TargetSnapshot>,
    pub history: Vec<HistorySample>,
}

struct AppUsageEntry {
    exe_name: String,
    upload_bytes: u64,
    download_bytes: u64,
    upload_rate: RollingCounter<RATE_SLOTS>,
    download_rate: RollingCounter<RATE_SLOTS>,
    last_seen_ms: u64,
}

#[derive(Clone, Debug)]
pub struct AppUsageSnapshot {
    pub key: String,
    pub exe_name: String,
    pub current_upload_bps: u64,
    pub current_download_bps: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub idle_secs: u64,
    pub active: bool,
}

struct InnerMaps {
    upload_rate: RollingCounter<RATE_SLOTS>,
    download_rate: RollingCounter<RATE_SLOTS>,
    groups: [GroupEntry; 4],
    lanes: [GroupEntry; AGENT_BUCKET_COUNT],
    targets: HashMap<(AiGroup, String), TargetEntry>,
    history: VecDeque<HistorySample>,
}

pub struct Stats {
    started: Instant,
    total_upload_bytes: AtomicU64,
    total_download_bytes: AtomicU64,
    bypass_bytes: AtomicU64,
    active_tunnels: AtomicUsize,
    total_connections: AtomicU64,
    rejected_connections: AtomicU64,
    inner: Mutex<InnerMaps>,
    app_usage: Mutex<HashMap<String, AppUsageEntry>>,
}

impl Stats {
    pub fn new() -> Self {
        let mut history = VecDeque::with_capacity(HISTORY_LEN);
        for _ in 0..HISTORY_LEN {
            history.push_back(HistorySample {
                upload_bps: [0; 4],
                reqs: [0; 4],
                lane_upload_bps: [0; AGENT_BUCKET_COUNT],
                lane_reqs: [0; AGENT_BUCKET_COUNT],
            });
        }
        Self {
            started: Instant::now(),
            total_upload_bytes: AtomicU64::new(0),
            total_download_bytes: AtomicU64::new(0),
            bypass_bytes: AtomicU64::new(0),
            active_tunnels: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            rejected_connections: AtomicU64::new(0),
            inner: Mutex::new(InnerMaps {
                upload_rate: RollingCounter::new(0, SLOT_MS),
                download_rate: RollingCounter::new(0, SLOT_MS),
                groups: [
                    GroupEntry::new(0),
                    GroupEntry::new(0),
                    GroupEntry::new(0),
                    GroupEntry::new(0),
                ],
                lanes: std::array::from_fn(|_| GroupEntry::new(0)),
                targets: HashMap::new(),
                history,
            }),
            app_usage: Mutex::new(HashMap::new()),
        }
    }

    fn update_app_map(
        apps: &mut HashMap<String, AppUsageEntry>,
        exe_name: &str,
        up_bytes: u64,
        dl_bytes: u64,
        now_ms: u64,
    ) {
        let display = if exe_name.is_empty() { "unknown" } else { exe_name };
        let key = display.to_ascii_lowercase();
        if !apps.contains_key(&key) {
            while apps.len() >= MAX_APP_USAGE {
                let evict = apps
                    .iter()
                    .min_by_key(|(_, v)| v.last_seen_ms)
                    .map(|(k, _)| k.clone());
                match evict {
                    Some(k) => {
                        apps.remove(&k);
                    }
                    None => return,
                }
            }
            apps.insert(
                key.clone(),
                AppUsageEntry {
                    exe_name: display.to_string(),
                    upload_bytes: 0,
                    download_bytes: 0,
                    upload_rate: RollingCounter::new(now_ms, SLOT_MS),
                    download_rate: RollingCounter::new(now_ms, SLOT_MS),
                    last_seen_ms: now_ms,
                },
            );
        }
        if let Some(entry) = apps.get_mut(&key) {
            if !display.eq_ignore_ascii_case("unknown") && !display.starts_with("pid:") {
                entry.exe_name = display.to_string();
            }
            entry.last_seen_ms = now_ms;
            if up_bytes > 0 {
                entry.upload_bytes = entry.upload_bytes.saturating_add(up_bytes);
                entry.upload_rate.add(now_ms, up_bytes);
            }
            if dl_bytes > 0 {
                entry.download_bytes = entry.download_bytes.saturating_add(dl_bytes);
                entry.download_rate.add(now_ms, dl_bytes);
            }
        }
    }

    pub fn record_app_upload(&self, exe_name: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let now_ms = self.now_ms();
        let mut apps = lock_unpoison(&self.app_usage);
        Self::update_app_map(&mut apps, exe_name, bytes, 0, now_ms);
    }

    pub fn record_app_download_try(&self, exe_name: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let now_ms = self.now_ms();
        if let Ok(mut apps) = self.app_usage.try_lock() {
            Self::update_app_map(&mut apps, exe_name, 0, bytes, now_ms);
        }
    }

    pub fn clear_app_usage(&self) {
        lock_unpoison(&self.app_usage).clear();
    }

    pub fn app_usage_snapshot(&self) -> Vec<AppUsageSnapshot> {
        let now_ms = self.now_ms();
        let mut apps = lock_unpoison(&self.app_usage);
        let mut list: Vec<(u64, AppUsageSnapshot)> = apps
            .iter_mut()
            .map(|(k, v)| {
                let up_bps = v.upload_rate.sum(now_ms);
                let dl_bps = v.download_rate.sum(now_ms);
                let idle_secs = now_ms.saturating_sub(v.last_seen_ms) / 1000;
                (
                    v.last_seen_ms,
                    AppUsageSnapshot {
                        key: k.clone(),
                        exe_name: v.exe_name.clone(),
                        current_upload_bps: up_bps,
                        current_download_bps: dl_bps,
                        upload_bytes: v.upload_bytes,
                        download_bytes: v.download_bytes,
                        idle_secs,
                        active: up_bps > 0 || dl_bps > 0,
                    },
                )
            })
            .collect();
        list.sort_by(|(la, a), (lb, b)| {
            b.active
                .cmp(&a.active)
                .then_with(|| b.current_upload_bps.cmp(&a.current_upload_bps))
                .then_with(|| b.current_download_bps.cmp(&a.current_download_bps))
                .then_with(|| lb.cmp(la))
                .then_with(|| a.key.cmp(&b.key))
        });
        list.into_iter().map(|(_, s)| s).collect()
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn default_lane_idx(group: AiGroup) -> usize {
        match group {
            AiGroup::Agy => AgentId::Agy.idx(),
            AiGroup::Claude => AgentId::Claude.idx(),
            AiGroup::Codex => AgentId::Codex.idx(),
            AiGroup::Other => CUSTOM_BUCKET_IDX,
        }
    }

    fn ensure_target<'a>(
        targets: &'a mut HashMap<(AiGroup, String), TargetEntry>,
        group: AiGroup,
        agent: Option<AgentId>,
        target: &str,
        exe_name: &str,
        bypass: bool,
        now_ms: u64,
    ) -> Option<&'a mut TargetEntry> {
        let key = (group, target.to_string());
        if !targets.contains_key(&key) {
            while targets.len() >= MAX_TARGETS {
                let evict = targets
                    .iter()
                    .filter(|(_, v)| v.active_tunnels == 0 && v.request_count == 0)
                    .min_by_key(|(_, v)| v.last_seen_ms)
                    .or_else(|| {
                        targets
                            .iter()
                            .filter(|(_, v)| v.active_tunnels == 0)
                            .min_by_key(|(_, v)| v.last_seen_ms)
                    })
                    .map(|(k, _)| k.clone());
                match evict {
                    Some(k) => {
                        targets.remove(&k);
                    }
                    None => return None,
                }
            }
            targets.insert(
                key.clone(),
                TargetEntry {
                    group,
                    agent,
                    target: target.to_string(),
                    exe_name: exe_name.to_string(),
                    active_tunnels: 0,
                    request_count: 0,
                    upload_bytes: 0,
                    download_bytes: 0,
                    bypass,
                    upload_rate: RollingCounter::new(now_ms, SLOT_MS),
                    download_rate: RollingCounter::new(now_ms, SLOT_MS),
                    req_per_min: RollingCounter::new(now_ms, FREQ_SLOT_MS),
                    last_seen_ms: now_ms,
                },
            );
        }
        let entry = targets.get_mut(&key)?;
        entry.last_seen_ms = now_ms;
        entry.bypass = bypass;
        if agent.is_some() {
            entry.agent = agent;
        }
        if !exe_name.is_empty() && exe_name != "unknown" {
            entry.exe_name = exe_name.to_string();
        }
        Some(entry)
    }

    pub fn on_connection_start(&self, group: AiGroup, exe_name: &str, target: &str, bypass: bool) {
        let agent = match group {
            AiGroup::Agy => Some(AgentId::Agy),
            AiGroup::Claude => Some(AgentId::Claude),
            AiGroup::Codex => Some(AgentId::Codex),
            AiGroup::Other => None,
        };
        self.on_connection_start_agent(group, agent, exe_name, target, bypass);
    }

    pub fn on_connection_start_agent(
        &self,
        group: AiGroup,
        agent: Option<AgentId>,
        exe_name: &str,
        target: &str,
        bypass: bool,
    ) {
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        self.active_tunnels.fetch_add(1, Ordering::Relaxed);
        let now_ms = self.now_ms();
        let lane_idx = agent.map(|a| a.idx()).unwrap_or(CUSTOM_BUCKET_IDX);
        let mut inner = lock_unpoison(&self.inner);
        let g = &mut inner.groups[group.idx()];
        g.active_tunnels = g.active_tunnels.saturating_add(1);
        g.request_count = g.request_count.saturating_add(1);
        g.req_per_min.add(now_ms, 1);
        g.pending_sec_reqs = g.pending_sec_reqs.saturating_add(1);
        let l = &mut inner.lanes[lane_idx];
        l.active_tunnels = l.active_tunnels.saturating_add(1);
        l.request_count = l.request_count.saturating_add(1);
        l.req_per_min.add(now_ms, 1);
        l.pending_sec_reqs = l.pending_sec_reqs.saturating_add(1);
        if let Some(entry) = Self::ensure_target(
            &mut inner.targets,
            group,
            agent,
            target,
            exe_name,
            bypass,
            now_ms,
        ) {
            entry.active_tunnels = entry.active_tunnels.saturating_add(1);
            entry.request_count = entry.request_count.saturating_add(1);
            entry.req_per_min.add(now_ms, 1);
        }
    }

    pub fn on_connection_end(&self, group: AiGroup, target: &str) {
        self.on_connection_end_agent(group, None, target);
    }

    pub fn on_connection_end_agent(&self, group: AiGroup, agent: Option<AgentId>, target: &str) {
        let _ = self
            .active_tunnels
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
        let now_ms = self.now_ms();
        let lane_idx = agent
            .map(|a| a.idx())
            .unwrap_or_else(|| Self::default_lane_idx(group));
        let mut inner = lock_unpoison(&self.inner);
        let g = &mut inner.groups[group.idx()];
        g.active_tunnels = g.active_tunnels.saturating_sub(1);
        let l = &mut inner.lanes[lane_idx];
        l.active_tunnels = l.active_tunnels.saturating_sub(1);
        if let Some(entry) = inner.targets.get_mut(&(group, target.to_string())) {
            entry.active_tunnels = entry.active_tunnels.saturating_sub(1);
            entry.last_seen_ms = now_ms;
        }
    }

    pub fn on_rejected(&self) {
        self.rejected_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_upload(&self, group: AiGroup, exe_name: &str, target: &str, bytes: u64, bypass: bool) {
        let agent = match group {
            AiGroup::Agy => Some(AgentId::Agy),
            AiGroup::Claude => Some(AgentId::Claude),
            AiGroup::Codex => Some(AgentId::Codex),
            AiGroup::Other => None,
        };
        self.on_upload_agent(group, agent, exe_name, target, bytes, bypass);
    }

    pub fn on_upload_agent(
        &self,
        group: AiGroup,
        agent: Option<AgentId>,
        exe_name: &str,
        target: &str,
        bytes: u64,
        bypass: bool,
    ) {
        if bytes == 0 {
            return;
        }
        let now_ms = self.now_ms();
        let lane_idx = agent.map(|a| a.idx()).unwrap_or(CUSTOM_BUCKET_IDX);
        let mut inner = lock_unpoison(&self.inner);
        if bypass {
            self.bypass_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.total_upload_bytes.fetch_add(bytes, Ordering::Relaxed);
            inner.upload_rate.add(now_ms, bytes);
            let g = &mut inner.groups[group.idx()];
            g.upload_bytes = g.upload_bytes.saturating_add(bytes);
            g.upload_rate.add(now_ms, bytes);
            let l = &mut inner.lanes[lane_idx];
            l.upload_bytes = l.upload_bytes.saturating_add(bytes);
            l.upload_rate.add(now_ms, bytes);
        }
        if let Some(entry) = Self::ensure_target(
            &mut inner.targets,
            group,
            agent,
            target,
            exe_name,
            bypass,
            now_ms,
        ) {
            entry.upload_bytes = entry.upload_bytes.saturating_add(bytes);
            entry.upload_rate.add(now_ms, bytes);
        }
    }

    pub fn on_download(
        &self,
        group: AiGroup,
        exe_name: &str,
        target: &str,
        bytes: u64,
        bypass: bool,
    ) {
        let agent = match group {
            AiGroup::Agy => Some(AgentId::Agy),
            AiGroup::Claude => Some(AgentId::Claude),
            AiGroup::Codex => Some(AgentId::Codex),
            AiGroup::Other => None,
        };
        self.on_download_agent(group, agent, exe_name, target, bytes, bypass);
    }

    pub fn on_download_agent(
        &self,
        group: AiGroup,
        agent: Option<AgentId>,
        exe_name: &str,
        target: &str,
        bytes: u64,
        bypass: bool,
    ) {
        if bytes == 0 {
            return;
        }
        let now_ms = self.now_ms();
        let lane_idx = agent.map(|a| a.idx()).unwrap_or(CUSTOM_BUCKET_IDX);
        let mut inner = lock_unpoison(&self.inner);
        if bypass {
            self.bypass_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.total_download_bytes.fetch_add(bytes, Ordering::Relaxed);
            inner.download_rate.add(now_ms, bytes);
            let g = &mut inner.groups[group.idx()];
            g.download_bytes = g.download_bytes.saturating_add(bytes);
            g.download_rate.add(now_ms, bytes);
            let l = &mut inner.lanes[lane_idx];
            l.download_bytes = l.download_bytes.saturating_add(bytes);
            l.download_rate.add(now_ms, bytes);
        }
        if let Some(entry) = Self::ensure_target(
            &mut inner.targets,
            group,
            agent,
            target,
            exe_name,
            bypass,
            now_ms,
        ) {
            entry.download_bytes = entry.download_bytes.saturating_add(bytes);
            entry.download_rate.add(now_ms, bytes);
        }
    }

    pub fn record_sample(&self) {
        let now_ms = self.now_ms();
        let mut inner = lock_unpoison(&self.inner);
        let mut upload_bps = [0u64; 4];
        let mut reqs = [0u64; 4];
        for (i, g) in inner.groups.iter_mut().enumerate() {
            upload_bps[i] = g.upload_rate.sum(now_ms);
            reqs[i] = g.pending_sec_reqs;
            g.pending_sec_reqs = 0;
        }
        let mut lane_upload_bps = [0u64; AGENT_BUCKET_COUNT];
        let mut lane_reqs = [0u64; AGENT_BUCKET_COUNT];
        for (i, l) in inner.lanes.iter_mut().enumerate() {
            lane_upload_bps[i] = l.upload_rate.sum(now_ms);
            lane_reqs[i] = l.pending_sec_reqs;
            l.pending_sec_reqs = 0;
        }
        if inner.history.len() >= HISTORY_LEN {
            inner.history.pop_front();
        }
        inner.history.push_back(HistorySample {
            upload_bps,
            reqs,
            lane_upload_bps,
            lane_reqs,
        });
    }

    pub fn brief_snapshot(&self) -> (u64, u64, usize) {
        let now_ms = self.now_ms();
        let mut inner = lock_unpoison(&self.inner);
        let up = inner.upload_rate.sum(now_ms);
        let dl = inner.download_rate.sum(now_ms);
        let tunnels = self.active_tunnels.load(Ordering::Relaxed);
        (up, dl, tunnels)
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let now_ms = self.now_ms();
        let mut inner = lock_unpoison(&self.inner);
        let current_upload_bps = inner.upload_rate.sum(now_ms);
        let current_download_bps = inner.download_rate.sum(now_ms);
        let mut total_rpm = 0u64;
        let groups = AiGroup::ALL.map(|ag| {
            let g = &mut inner.groups[ag.idx()];
            let rpm = g.req_per_min.sum(now_ms);
            total_rpm = total_rpm.saturating_add(rpm);
            GroupSnapshot {
                group: ag,
                active_tunnels: g.active_tunnels,
                request_count: g.request_count,
                req_per_min: rpm,
                upload_bytes: g.upload_bytes,
                download_bytes: g.download_bytes,
                current_upload_bps: g.upload_rate.sum(now_ms),
                current_download_bps: g.download_rate.sum(now_ms),
            }
        });
        let lanes: [LaneSnapshot; AGENT_BUCKET_COUNT] = std::array::from_fn(|i| {
            let l = &mut inner.lanes[i];
            LaneSnapshot {
                lane_idx: i,
                active_tunnels: l.active_tunnels,
                request_count: l.request_count,
                req_per_min: l.req_per_min.sum(now_ms),
                upload_bytes: l.upload_bytes,
                download_bytes: l.download_bytes,
                current_upload_bps: l.upload_rate.sum(now_ms),
                current_download_bps: l.download_rate.sum(now_ms),
            }
        });
        let mut ranked: Vec<(u64, TargetSnapshot)> = inner
            .targets
            .values_mut()
            .filter(|v| v.active_tunnels > 0 || v.request_count > 0)
            .map(|v| {
                let up_bps = v.upload_rate.sum(now_ms);
                let dl_bps = v.download_rate.sum(now_ms);
                let rpm = v.req_per_min.sum(now_ms);
                (
                    v.last_seen_ms,
                    TargetSnapshot {
                        group: v.group,
                        agent: v.agent,
                        exe_name: v.exe_name.clone(),
                        target: v.target.clone(),
                        active_tunnels: v.active_tunnels,
                        request_count: v.request_count,
                        req_per_min: rpm,
                        upload_bytes: v.upload_bytes,
                        download_bytes: v.download_bytes,
                        current_upload_bps: up_bps,
                        current_download_bps: dl_bps,
                        bypass: v.bypass,
                    },
                )
            })
            .collect();
        ranked.sort_by(|(la, a), (lb, b)| {
            b.current_upload_bps
                .cmp(&a.current_upload_bps)
                .then_with(|| b.active_tunnels.cmp(&a.active_tunnels))
                .then_with(|| lb.cmp(la))
        });
        ranked.truncate(24);
        let targets = ranked.into_iter().map(|(_, s)| s).collect();
        let history = inner.history.iter().cloned().collect();
        StatsSnapshot {
            uptime_secs: self.started.elapsed().as_secs(),
            total_upload_bytes: self.total_upload_bytes.load(Ordering::Relaxed),
            total_download_bytes: self.total_download_bytes.load(Ordering::Relaxed),
            bypass_bytes: self.bypass_bytes.load(Ordering::Relaxed),
            current_upload_bps,
            current_download_bps,
            active_tunnels: self.active_tunnels.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            req_per_min: total_rpm,
            rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
            groups,
            lanes,
            targets,
            history,
        }
    }
}

pub fn render_status_json(
    snap: &StatsSnapshot,
    upload_kbps: u64,
    burst_bytes: usize,
    slice_bytes: usize,
    connect_per_sec: f64,
    paused: bool,
    env_mounted: bool,
    queued_waiters: usize,
    gate_waiting: usize,
) -> String {
    let cps = if connect_per_sec.is_finite() && connect_per_sec > 0.0 {
        connect_per_sec
    } else {
        0.0
    };
    let mut s = String::with_capacity(2048);
    s.push_str(&format!(
        "{{\"upload_kbps\":{upload_kbps},\"paused\":{paused},\"env_mounted\":{env_mounted},\"burst_bytes\":{burst_bytes},\"slice_bytes\":{slice_bytes},\"connect_per_sec\":{cps:.2},\"current_upload_bps\":{},\"current_download_bps\":{},\"active_tunnels\":{},\"req_per_min\":{req_per_min},\"queued_waiters\":{queued_waiters},\"gate_waiting\":{gate_waiting},\"total_upload_bytes\":{},\"total_download_bytes\":{},\"bypass_bytes\":{},\"total_connections\":{},\"rejected_connections\":{},\"uptime_secs\":{},\"groups\":[",
        snap.current_upload_bps,
        snap.current_download_bps,
        snap.active_tunnels,
        snap.total_upload_bytes,
        snap.total_download_bytes,
        snap.bypass_bytes,
        snap.total_connections,
        snap.rejected_connections,
        snap.uptime_secs,
        req_per_min = snap.req_per_min,
    ));
    for (i, g) in snap.groups.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"name\":\"{}\",\"active_tunnels\":{},\"request_count\":{},\"req_per_min\":{},\"upload_bytes\":{},\"download_bytes\":{},\"current_upload_bps\":{},\"current_download_bps\":{}}}",
            g.group.key(),
            g.active_tunnels,
            g.request_count,
            g.req_per_min,
            g.upload_bytes,
            g.download_bytes,
            g.current_upload_bps,
            g.current_download_bps,
        ));
    }
    s.push_str("],\"targets\":[");
    for (i, t) in snap.targets.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"group\":\"{}\",\"exe\":\"{}\",\"target\":\"{}\",\"active_tunnels\":{},\"request_count\":{},\"req_per_min\":{},\"upload_bytes\":{},\"download_bytes\":{},\"current_upload_bps\":{},\"current_download_bps\":{},\"bypass\":{}}}",
            t.group.key(),
            json_escape(&t.exe_name),
            json_escape(&t.target),
            t.active_tunnels,
            t.request_count,
            t.req_per_min,
            t.upload_bytes,
            t.download_bytes,
            t.current_upload_bps,
            t.current_download_bps,
            t.bypass,
        ));
    }
    s.push_str("]}");
    s
}
