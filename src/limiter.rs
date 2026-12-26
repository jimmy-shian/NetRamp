use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::{kbps_to_bps, resolve_burst_bytes, resolve_slice_bytes, Config};
use crate::net_util::{lock_unpoison, refill_tokens, wait_timeout_unpoison, wait_unpoison};

const MAX_INTERACTIVE_STREAK: u32 = 4;
const INTERACTIVE_SLICE_CAP: usize = 1024;
const MAX_PACER_SLEEP: Duration = Duration::from_millis(50);

struct WaitSlot {
    result: Mutex<Option<usize>>,
    cv: Condvar,
}

impl WaitSlot {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn resolve(&self, granted: usize) {
        let mut guard = lock_unpoison(&self.result);
        *guard = Some(granted);
        self.cv.notify_one();
    }

    fn wait(&self) -> usize {
        let mut guard = lock_unpoison(&self.result);
        while guard.is_none() {
            guard = wait_unpoison(&self.cv, guard);
        }
        guard.unwrap_or(0)
    }
}

struct Ticket {
    requested: usize,
    slot: Arc<WaitSlot>,
}

struct LaneMeta {
    queue: VecDeque<u64>,
    vtime: u64,
    last_served: Instant,
}

struct SchedulerState {
    upload_kbps: u64,
    rate_bps: f64,
    configured_burst: usize,
    configured_slice: usize,
    burst_bytes: usize,
    slice_bytes: usize,
    interactive_slice: usize,
    available_tokens: f64,
    last_refill: Instant,
    paused: bool,
    shutdown: bool,
    notify_epoch: u64,
    next_ticket_id: u64,
    interactive_streak: u32,
    interactive_queue: VecDeque<u64>,
    virtual_clock: u64,
    lanes: BTreeMap<String, LaneMeta>,
    tickets: HashMap<u64, Ticket>,
}

impl SchedulerState {
    fn new(cfg: &Config) -> Self {
        let rate_bps = kbps_to_bps(cfg.upload_kbps);
        let burst_bytes = resolve_burst_bytes(rate_bps, cfg.burst_bytes);
        let slice_bytes = resolve_slice_bytes(rate_bps, burst_bytes, cfg.slice_bytes);
        let interactive_slice = slice_bytes.min(INTERACTIVE_SLICE_CAP).max(256);
        Self {
            upload_kbps: cfg.upload_kbps,
            rate_bps,
            configured_burst: cfg.burst_bytes,
            configured_slice: cfg.slice_bytes,
            burst_bytes,
            slice_bytes,
            interactive_slice,
            available_tokens: burst_bytes as f64,
            last_refill: Instant::now(),
            paused: false,
            shutdown: false,
            notify_epoch: 0,
            next_ticket_id: 1,
            interactive_streak: 0,
            interactive_queue: VecDeque::new(),
            virtual_clock: 0,
            lanes: BTreeMap::new(),
            tickets: HashMap::new(),
        }
    }

    fn bump_epoch(&mut self) {
        self.notify_epoch = self.notify_epoch.wrapping_add(1);
    }

    fn apply_rate_params(&mut self, now: Instant) {
        if !self.paused {
            refill_tokens(
                &mut self.available_tokens,
                &mut self.last_refill,
                now,
                self.rate_bps,
                self.burst_bytes as f64,
            );
        }
        self.rate_bps = kbps_to_bps(self.upload_kbps);
        self.burst_bytes = resolve_burst_bytes(self.rate_bps, self.configured_burst);
        self.slice_bytes =
            resolve_slice_bytes(self.rate_bps, self.burst_bytes, self.configured_slice);
        self.interactive_slice = self.slice_bytes.min(INTERACTIVE_SLICE_CAP).max(256);
        if self.rate_bps <= 0.0 || self.available_tokens > self.burst_bytes as f64 {
            self.available_tokens = self.burst_bytes as f64;
        }
        self.last_refill = now;
        self.bump_epoch();
    }

    fn has_waiters(&self) -> bool {
        !self.tickets.is_empty()
    }

    fn enqueue_bulk(&mut self, lane: String, id: u64) {
        let now = Instant::now();
        let catchup_floor = self
            .virtual_clock
            .saturating_sub(self.burst_bytes.max(self.slice_bytes) as u64);
        let vclock = self.virtual_clock;
        if self.lanes.len() > 64 {
            self.lanes.retain(|_, m| {
                !m.queue.is_empty()
                    || now.saturating_duration_since(m.last_served) < Duration::from_secs(1)
            });
        }
        let meta = self.lanes.entry(lane).or_insert(LaneMeta {
            queue: VecDeque::new(),
            vtime: vclock,
            last_served: now,
        });
        if meta.queue.is_empty() {
            if now.saturating_duration_since(meta.last_served) > Duration::from_millis(250) {
                meta.vtime = vclock;
            } else {
                meta.vtime = meta.vtime.max(catchup_floor);
            }
        }
        meta.queue.push_back(id);
    }

    fn peek_next_ticket(&mut self) -> Option<(u64, Option<String>)> {
        while let Some(&id) = self.interactive_queue.front() {
            if self.tickets.contains_key(&id) {
                break;
            }
            self.interactive_queue.pop_front();
        }
        let first_interactive = self.interactive_queue.front().copied();
        let bulk_pick = self.peek_bulk_lane();
        if let Some(id) = first_interactive {
            if bulk_pick.is_none() || self.interactive_streak < MAX_INTERACTIVE_STREAK {
                return Some((id, None));
            }
        }
        if let Some((lane, id)) = bulk_pick {
            return Some((id, Some(lane)));
        }
        first_interactive.map(|id| (id, None))
    }

    fn peek_bulk_lane(&mut self) -> Option<(String, u64)> {
        let mut best: Option<(u64, String, u64)> = None;
        for (lane, meta) in self.lanes.iter_mut() {
            while let Some(&id) = meta.queue.front() {
                if self.tickets.contains_key(&id) {
                    break;
                }
                meta.queue.pop_front();
            }
            if let Some(&id) = meta.queue.front() {
                match &best {
                    None => best = Some((meta.vtime, lane.clone(), id)),
                    Some((best_v, best_l, _)) => {
                        if (meta.vtime, lane.as_str()) < (*best_v, best_l.as_str()) {
                            best = Some((meta.vtime, lane.clone(), id));
                        }
                    }
                }
            }
        }
        best.map(|(_, l, id)| (l, id))
    }

    fn pop_next_ticket(&mut self, bulk_lane: Option<&str>, granted: usize) -> Option<Ticket> {
        let Some(lane) = bulk_lane else {
            let id = self.interactive_queue.pop_front()?;
            self.interactive_streak = self.interactive_streak.saturating_add(1);
            return self.tickets.remove(&id);
        };
        let now = Instant::now();
        let (id, new_vtime) = {
            let meta = self.lanes.get_mut(lane)?;
            let id = meta.queue.pop_front()?;
            meta.vtime = meta
                .vtime
                .max(self.virtual_clock.saturating_sub(self.burst_bytes as u64))
                .saturating_add(granted as u64);
            meta.last_served = now;
            (id, meta.vtime)
        };
        if new_vtime > self.virtual_clock {
            let min_active = self
                .lanes
                .values()
                .filter(|m| !m.queue.is_empty())
                .map(|m| m.vtime)
                .min()
                .unwrap_or(new_vtime);
            self.virtual_clock = self.virtual_clock.max(min_active);
        }
        self.interactive_streak = 0;
        self.tickets.remove(&id)
    }

    fn drain_all(&mut self, grant_full: bool) -> Vec<(Arc<WaitSlot>, usize)> {
        let mut ready = Vec::with_capacity(self.tickets.len());
        self.interactive_queue.clear();
        self.lanes.clear();
        self.interactive_streak = 0;
        for (_, t) in self.tickets.drain() {
            let amount = if grant_full { t.requested } else { 0 };
            ready.push((t.slot, amount));
        }
        ready
    }
}

pub struct LimiterConfigSnapshot {
    pub upload_kbps: u64,
    pub burst_bytes: usize,
    pub slice_bytes: usize,
    pub paused: bool,
    pub queued_waiters: usize,
}

pub struct FlowState {
    lane: String,
    fast_track_bytes: usize,
    fast_track_idle: Duration,
    fast_remaining: usize,
    last_active: Instant,
    initialized: bool,
}

impl FlowState {
    pub fn new(lane: String, fast_track_bytes: usize, fast_track_idle: Duration) -> Self {
        Self {
            lane,
            fast_track_bytes,
            fast_track_idle,
            fast_remaining: fast_track_bytes,
            last_active: Instant::now(),
            initialized: false,
        }
    }

    fn prepare(&mut self, now: Instant) -> bool {
        if !self.initialized
            || now.saturating_duration_since(self.last_active) >= self.fast_track_idle
        {
            self.fast_remaining = self.fast_track_bytes;
            self.initialized = true;
        }
        self.fast_remaining > 0
    }

    fn consume(&mut self, granted: usize, now: Instant) {
        self.fast_remaining = self.fast_remaining.saturating_sub(granted);
        self.last_active = now;
    }
}

pub struct RampLimiter {
    shared: Arc<(Mutex<SchedulerState>, Condvar)>,
    fast_track_bytes: usize,
    fast_track_idle: Duration,
    pacer: Mutex<Option<JoinHandle<()>>>,
}

impl RampLimiter {
    pub fn new(cfg: &Config) -> Arc<Self> {
        let shared = Arc::new((Mutex::new(SchedulerState::new(cfg)), Condvar::new()));
        let pacer_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("netramp-pacer".to_string())
            .spawn(move || pacer_loop(pacer_shared))
            .expect("failed to spawn pacer thread");
        Arc::new(Self {
            shared,
            fast_track_bytes: cfg.fast_track_bytes,
            fast_track_idle: cfg.fast_track_idle,
            pacer: Mutex::new(Some(handle)),
        })
    }

    pub fn new_flow(&self, lane: &str) -> FlowState {
        FlowState::new(lane.to_string(), self.fast_track_bytes, self.fast_track_idle)
    }

    pub fn acquire(&self, flow: &mut FlowState, requested: usize) -> usize {
        if requested == 0 {
            return 0;
        }
        let interactive = flow.prepare(Instant::now());
        let slot = Arc::new(WaitSlot::new());
        {
            let (lock, cv) = &*self.shared;
            let mut state = lock_unpoison(lock);
            if state.shutdown {
                return 0;
            }
            if !state.paused && state.rate_bps <= 0.0 && !state.has_waiters() {
                flow.consume(requested, Instant::now());
                return requested;
            }
            let slice_cap = if interactive {
                state.interactive_slice.min(flow.fast_remaining.max(1))
            } else {
                state.slice_bytes
            };
            let clamped = requested.min(slice_cap).min(state.burst_bytes).max(1);
            let id = state.next_ticket_id;
            state.next_ticket_id = state.next_ticket_id.wrapping_add(1).max(1);
            state.tickets.insert(
                id,
                Ticket {
                    requested: clamped,
                    slot: Arc::clone(&slot),
                },
            );
            if interactive {
                state.interactive_queue.push_back(id);
                state.bump_epoch();
            } else {
                state.enqueue_bulk(flow.lane.clone(), id);
            }
            cv.notify_one();
        }
        let granted = slot.wait();
        if granted > 0 {
            flow.consume(granted, Instant::now());
        }
        granted
    }

    pub fn set_upload_kbps(&self, kbps: u64) {
        let (lock, cv) = &*self.shared;
        let mut state = lock_unpoison(lock);
        let now = Instant::now();
        state.upload_kbps = kbps;
        state.apply_rate_params(now);
        cv.notify_one();
    }

    pub fn set_burst_bytes(&self, burst_bytes: usize) {
        let (lock, cv) = &*self.shared;
        let mut state = lock_unpoison(lock);
        let now = Instant::now();
        state.configured_burst = burst_bytes;
        state.apply_rate_params(now);
        cv.notify_one();
    }

    pub fn set_slice_bytes(&self, slice_bytes: usize) {
        let (lock, cv) = &*self.shared;
        let mut state = lock_unpoison(lock);
        let now = Instant::now();
        state.configured_slice = slice_bytes;
        state.apply_rate_params(now);
        cv.notify_one();
    }

    pub fn set_paused(&self, paused: bool) {
        let (lock, cv) = &*self.shared;
        let mut state = lock_unpoison(lock);
        state.paused = paused;
        if !paused {
            state.last_refill = Instant::now();
        }
        state.bump_epoch();
        cv.notify_one();
    }

    pub fn config_snapshot(&self) -> LimiterConfigSnapshot {
        let (lock, _) = &*self.shared;
        let state = lock_unpoison(lock);
        LimiterConfigSnapshot {
            upload_kbps: state.upload_kbps,
            burst_bytes: state.burst_bytes,
            slice_bytes: state.slice_bytes,
            paused: state.paused,
            queued_waiters: state.tickets.len(),
        }
    }

    pub fn shutdown(&self) {
        let drained = {
            let (lock, cv) = &*self.shared;
            let mut state = lock_unpoison(lock);
            state.shutdown = true;
            state.bump_epoch();
            let drained = state.drain_all(false);
            cv.notify_all();
            drained
        };
        for (slot, amount) in drained {
            slot.resolve(amount);
        }
        let mut pacer = lock_unpoison(&self.pacer);
        if let Some(handle) = pacer.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RampLimiter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct PacerExitGuard<'a> {
    shared: &'a (Mutex<SchedulerState>, Condvar),
}

impl Drop for PacerExitGuard<'_> {
    fn drop(&mut self) {
        let drained = {
            let (lock, cv) = self.shared;
            let mut state = lock_unpoison(lock);
            state.shutdown = true;
            state.bump_epoch();
            let drained = state.drain_all(false);
            cv.notify_all();
            drained
        };
        for (slot, amount) in drained {
            slot.resolve(amount);
        }
    }
}

fn pacer_loop(shared: Arc<(Mutex<SchedulerState>, Condvar)>) {
    let _exit_guard = PacerExitGuard { shared: &shared };
    let (lock, cv) = &*shared;
    loop {
        let mut to_wake: Vec<(Arc<WaitSlot>, usize)> = Vec::new();
        let sleep_dur: Option<Duration>;
        let seen_epoch: u64;
        let wait_base: Instant;
        {
            let mut state = lock_unpoison(lock);
            loop {
                if state.shutdown {
                    to_wake = state.drain_all(false);
                    sleep_dur = None;
                    seen_epoch = state.notify_epoch;
                    wait_base = Instant::now();
                    break;
                }
                if !state.has_waiters() || state.paused {
                    state = wait_unpoison(cv, state);
                    continue;
                }
                let now = Instant::now();
                let st = &mut *state;
                refill_tokens(
                    &mut st.available_tokens,
                    &mut st.last_refill,
                    now,
                    st.rate_bps,
                    st.burst_bytes as f64,
                );
                if state.rate_bps <= 0.0 {
                    to_wake = state.drain_all(true);
                    sleep_dur = None;
                    seen_epoch = state.notify_epoch;
                    wait_base = now;
                    break;
                }
                let mut wait_needed = None;
                while let Some((id, bulk_lane)) = state.peek_next_ticket() {
                    let cap = if bulk_lane.is_none() {
                        state.interactive_slice
                    } else {
                        state.slice_bytes
                    };
                    let req = match state.tickets.get(&id) {
                        Some(t) => t.requested.min(cap).min(state.burst_bytes).max(1),
                        None => continue,
                    };
                    let need = req as f64;
                    if state.available_tokens >= need {
                        state.available_tokens -= need;
                        if let Some(ticket) = state.pop_next_ticket(bulk_lane.as_deref(), req) {
                            to_wake.push((ticket.slot, req));
                        }
                    } else {
                        let deficit = need - state.available_tokens;
                        let secs = (deficit / state.rate_bps).clamp(0.0005, 0.05);
                        wait_needed = Some(Duration::from_secs_f64(secs).min(MAX_PACER_SLEEP));
                        break;
                    }
                }
                sleep_dur = wait_needed;
                seen_epoch = state.notify_epoch;
                wait_base = now;
                break;
            }
            if state.shutdown {
                drop(state);
                for (slot, amount) in to_wake {
                    slot.resolve(amount);
                }
                return;
            }
        }
        for (slot, amount) in to_wake {
            slot.resolve(amount);
        }
        if let Some(dur) = sleep_dur {
            if dur <= Duration::from_millis(20) {
                thread::sleep(dur);
            } else {
                let mut state = lock_unpoison(lock);
                let target = wait_base + dur;
                while !state.shutdown && !state.paused && state.notify_epoch == seen_epoch {
                    let now = Instant::now();
                    if now >= target {
                        break;
                    }
                    let remaining = target - now;
                    if remaining <= Duration::from_millis(20) {
                        drop(state);
                        thread::sleep(remaining);
                        break;
                    }
                    let (next_state, timeout_res) =
                        wait_timeout_unpoison(cv, state, remaining - Duration::from_millis(16));
                    state = next_state;
                    if !timeout_res.timed_out() {
                        break;
                    }
                }
            }
        }
    }
}
