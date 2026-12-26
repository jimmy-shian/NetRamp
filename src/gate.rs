use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::config::{Config, MAX_CONNECT_PER_SEC, MIN_POSITIVE_CONNECT_PER_SEC};
use crate::net_util::{lock_unpoison, refill_tokens, wait_timeout_unpoison};

struct GateState {
    active_total: usize,
    active_by_host: HashMap<String, usize>,
    max_conns: usize,
    max_conns_per_host: usize,
    connect_per_sec: f64,
    connect_burst: f64,
    tokens: f64,
    last_refill: Instant,
    waiting: usize,
    shutdown: bool,
}

impl GateState {
    fn has_capacity(&self, host: &str) -> bool {
        if self.max_conns > 0 && self.active_total >= self.max_conns {
            return false;
        }
        if self.max_conns_per_host > 0 {
            let host_active = self.active_by_host.get(host).copied().unwrap_or(0);
            if host_active >= self.max_conns_per_host {
                return false;
            }
        }
        true
    }
}

pub struct ConnectionGate {
    shared: Arc<(Mutex<GateState>, Condvar)>,
    timeout: Duration,
}

pub struct GateLease {
    shared: Arc<(Mutex<GateState>, Condvar)>,
    host: String,
    active: bool,
}

fn sanitize_connect_rate(rate: f64) -> f64 {
    if !rate.is_finite() || rate <= 0.0 {
        0.0
    } else if rate < MIN_POSITIVE_CONNECT_PER_SEC {
        MIN_POSITIVE_CONNECT_PER_SEC
    } else {
        rate.min(MAX_CONNECT_PER_SEC)
    }
}

struct WaitingGuard {
    shared: Arc<(Mutex<GateState>, Condvar)>,
    active: bool,
}

impl Drop for WaitingGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let (lock, _) = &*self.shared;
        let mut state = lock_unpoison(lock);
        state.waiting = state.waiting.saturating_sub(1);
    }
}

impl Drop for GateLease {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let (lock, cv) = &*self.shared;
        let mut state = lock_unpoison(lock);
        state.active_total = state.active_total.saturating_sub(1);
        if let Some(cnt) = state.active_by_host.get_mut(&self.host) {
            if *cnt <= 1 {
                state.active_by_host.remove(&self.host);
            } else {
                *cnt -= 1;
            }
        }
        cv.notify_all();
    }
}

impl ConnectionGate {
    pub fn new(cfg: &Config) -> Arc<Self> {
        let burst = if cfg.connect_burst.is_finite() && cfg.connect_burst >= 1.0 {
            cfg.connect_burst.min(MAX_CONNECT_PER_SEC)
        } else {
            1.0
        };
        let connect_per_sec = sanitize_connect_rate(cfg.connect_per_sec);
        Arc::new(Self {
            shared: Arc::new((
                Mutex::new(GateState {
                    active_total: 0,
                    active_by_host: HashMap::new(),
                    max_conns: cfg.max_conns,
                    max_conns_per_host: cfg.max_conns_per_host,
                    connect_per_sec,
                    connect_burst: burst,
                    tokens: burst,
                    last_refill: Instant::now(),
                    waiting: 0,
                    shutdown: false,
                }),
                Condvar::new(),
            )),
            timeout: cfg.gate_timeout,
        })
    }

    pub fn acquire(&self, host: &str) -> Result<GateLease, &'static str> {
        let deadline = Instant::now() + self.timeout;
        let mut _waiting_guard = WaitingGuard {
            shared: Arc::clone(&self.shared),
            active: false,
        };
        let (lock, cv) = &*self.shared;
        let mut state = lock_unpoison(lock);
        state.waiting = state.waiting.saturating_add(1);
        _waiting_guard.active = true;
        loop {
            if state.shutdown {
                return Err("shutting down");
            }
            let now = Instant::now();
            let gs = &mut *state;
            refill_tokens(
                &mut gs.tokens,
                &mut gs.last_refill,
                now,
                gs.connect_per_sec,
                gs.connect_burst,
            );
            let rate_ok = state.connect_per_sec <= 0.0 || state.tokens >= 1.0;
            if rate_ok && state.has_capacity(host) {
                if state.connect_per_sec > 0.0 {
                    state.tokens -= 1.0;
                }
                state.active_total = state.active_total.saturating_add(1);
                *state.active_by_host.entry(host.to_string()).or_insert(0) += 1;
                return Ok(GateLease {
                    shared: Arc::clone(&self.shared),
                    host: host.to_string(),
                    active: true,
                });
            }
            if now >= deadline {
                return Err("ramp gate timeout");
            }
            let max_wait = deadline.saturating_duration_since(now);
            let wait_dur = if !rate_ok && state.connect_per_sec > 0.0 {
                let deficit = (1.0 - state.tokens).max(0.01);
                let secs = deficit / state.connect_per_sec;
                let raw = if secs.is_finite() {
                    Duration::from_secs_f64(secs.clamp(0.0, 0.12))
                } else {
                    Duration::from_millis(120)
                };
                raw.max(Duration::from_millis(2)).min(max_wait)
            } else {
                max_wait.min(Duration::from_millis(100))
            };
            let (next_state, _) = wait_timeout_unpoison(cv, state, wait_dur);
            state = next_state;
        }
    }

    pub fn set_connect_per_sec(&self, rate: f64) {
        if !rate.is_finite() || rate < 0.0 {
            return;
        }
        let (lock, cv) = &*self.shared;
        let mut state = lock_unpoison(lock);
        let now = Instant::now();
        let gs = &mut *state;
        refill_tokens(
            &mut gs.tokens,
            &mut gs.last_refill,
            now,
            gs.connect_per_sec,
            gs.connect_burst,
        );
        state.connect_per_sec = sanitize_connect_rate(rate);
        if state.connect_per_sec <= 0.0 {
            state.tokens = state.connect_burst;
        }
        cv.notify_all();
    }

    pub fn connect_per_sec(&self) -> f64 {
        let (lock, _) = &*self.shared;
        lock_unpoison(lock).connect_per_sec
    }

    pub fn waiting(&self) -> usize {
        let (lock, _) = &*self.shared;
        lock_unpoison(lock).waiting
    }

    pub fn shutdown(&self) {
        let (lock, cv) = &*self.shared;
        let mut state = lock_unpoison(lock);
        state.shutdown = true;
        cv.notify_all();
    }
}
