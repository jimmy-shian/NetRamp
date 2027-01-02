#![windows_subsystem = "windows"]

use std::env;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use netramp::config::{
    Config, RunMode, MAX_BURST_BYTES, MAX_CONNECT_PER_SEC, MAX_SLICE_BYTES, MAX_UPLOAD_KBPS,
    MIN_POSITIVE_CONNECT_PER_SEC,
};
use netramp::control;
use netramp::env_proxy::EnvProxyManager;
use netramp::gate::ConnectionGate;
use netramp::gui;
use netramp::limiter::RampLimiter;
use netramp::net_util::{canonical_ip, lock_unpoison, wait_timeout_unpoison, wide};
use netramp::proc_lookup::ProcessClassifier;
use netramp::proxy::{handle_client, ProxyContext};
use netramp::stats::Stats;
use netramp::windivert::WinDivertEngine;

const ERROR_ALREADY_EXISTS: u32 = 183;
const ATTACH_PARENT_PROCESS: u32 = 0xffff_ffff;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const INVALID_HANDLE_VALUE: isize = -1;
const MB_ICONERROR: u32 = 0x10;
const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const CTRL_CLOSE_EVENT: u32 = 2;

static HEADLESS_SHUTDOWN: OnceLock<(Arc<AtomicBool>, Arc<(Mutex<bool>, Condvar)>)> =
    OnceLock::new();

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(lp_mutex_attributes: *const u8, b_initial_owner: i32, lp_name: *const u16) -> isize;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: isize) -> i32;
    fn AttachConsole(dw_process_id: u32) -> i32;
    fn GetStdHandle(n_std_handle: u32) -> isize;
    fn SetConsoleCtrlHandler(
        handler_routine: Option<extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    if matches!(ctrl_type, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT) {
        if let Some((shutdown, wake)) = HEADLESS_SHUTDOWN.get() {
            shutdown.store(true, Ordering::SeqCst);
            let (lock, cv) = &**wake;
            let mut stop = lock_unpoison(lock);
            *stop = true;
            cv.notify_all();
            return 1;
        }
    }
    0
}

struct MutexHandleGuard(isize);

impl Drop for MutexHandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct WorkerSlot {
    tracker: Arc<(Mutex<usize>, Condvar)>,
}

impl Drop for WorkerSlot {
    fn drop(&mut self) {
        let (lock, cv) = &*self.tracker;
        let mut active = lock_unpoison(lock);
        *active = active.saturating_sub(1);
        cv.notify_all();
    }
}

#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(hwnd: isize, lp_text: *const u16, lp_caption: *const u16, u_type: u32) -> i32;
}

fn show_error_dialog(msg: &str) {
    let text = wide(msg);
    let title = wide("NetRamp");
    unsafe {
        MessageBoxW(0, text.as_ptr(), title.as_ptr(), MB_ICONERROR);
    }
}

fn ensure_console_if_needed() {
    let h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if h == 0 || h == INVALID_HANDLE_VALUE {
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn print_stdout(text: &str) {
    let _ = writeln!(io::stdout(), "{text}");
}

fn print_stderr(text: &str) {
    let _ = writeln!(io::stderr(), "{text}");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let is_cli = args
        .iter()
        .any(|a| matches!(a.as_str(), "--headless" | "-h" | "--help" | "help"));
    if is_cli {
        ensure_console_if_needed();
    }
    if let Err(err) = dispatch(&args) {
        if is_cli || !args.is_empty() {
            ensure_console_if_needed();
            print_stderr(&format!("error: {err}"));
        } else {
            show_error_dialog(&err);
        }
        process::exit(1);
    }
}

fn dispatch(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return run_app(Config::default());
    }
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print_usage();
        return Ok(());
    }
    match args[0].as_str() {
        "run" => run_app(parse_run_config(&args[1..])?),
        "help" => {
            print_usage();
            Ok(())
        }
        first if first.starts_with('-') => run_app(parse_run_config(args)?),
        other => Err(format!("unknown command: {other}")),
    }
}

fn parse_run_config(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" | "--addr" => {
                i += 1;
                let v = args.get(i).ok_or("missing --listen value")?;
                let parsed: SocketAddr =
                    v.parse().map_err(|_| format!("invalid listen addr: {v}"))?;
                if !canonical_ip(parsed.ip()).is_loopback() {
                    return Err(format!("listen addr must be loopback: {v}"));
                }
                cfg.listen = parsed;
            }
            "--upload-kbps" => {
                i += 1;
                let v = args.get(i).ok_or("missing --upload-kbps value")?;
                let kbps = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid upload_kbps: {v}"))?;
                if kbps > MAX_UPLOAD_KBPS {
                    return Err(format!("upload_kbps must be <= {MAX_UPLOAD_KBPS}"));
                }
                cfg.upload_kbps = kbps;
            }
            "--burst-bytes" => {
                i += 1;
                let v = args.get(i).ok_or("missing --burst-bytes value")?;
                let burst = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid burst_bytes: {v}"))?;
                if burst > MAX_BURST_BYTES {
                    return Err(format!("burst_bytes must be <= {MAX_BURST_BYTES}"));
                }
                cfg.burst_bytes = burst;
            }
            "--slice-bytes" => {
                i += 1;
                let v = args.get(i).ok_or("missing --slice-bytes value")?;
                let slice = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid slice_bytes: {v}"))?;
                if slice > MAX_SLICE_BYTES {
                    return Err(format!("slice_bytes must be <= {MAX_SLICE_BYTES}"));
                }
                cfg.slice_bytes = slice;
            }
            "--fast-track-kb" => {
                i += 1;
                let v = args.get(i).ok_or("missing --fast-track-kb value")?;
                let kb = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid fast_track_kb: {v}"))?;
                cfg.fast_track_bytes = kb
                    .checked_mul(1024)
                    .ok_or_else(|| format!("fast_track_kb overflow: {v}"))?;
            }
            "--connect-per-sec" => {
                i += 1;
                let v = args.get(i).ok_or("missing --connect-per-sec value")?;
                let rate = v
                    .parse::<f64>()
                    .map_err(|_| format!("invalid connect_per_sec: {v}"))?;
                if !rate.is_finite()
                    || rate < 0.0
                    || rate > MAX_CONNECT_PER_SEC
                    || (rate > 0.0 && rate < MIN_POSITIVE_CONNECT_PER_SEC)
                {
                    return Err(format!("invalid connect_per_sec: {v}"));
                }
                cfg.connect_per_sec = if rate == 0.0 { 0.0 } else { rate };
            }
            "--connect-burst" => {
                i += 1;
                let v = args.get(i).ok_or("missing --connect-burst value")?;
                let burst = v
                    .parse::<f64>()
                    .map_err(|_| format!("invalid connect_burst: {v}"))?;
                if !burst.is_finite() || burst < 1.0 || burst > MAX_CONNECT_PER_SEC {
                    return Err(format!("invalid connect_burst: {v}"));
                }
                cfg.connect_burst = burst;
            }
            "--max-conns" => {
                i += 1;
                let v = args.get(i).ok_or("missing --max-conns value")?;
                cfg.max_conns = v.parse().map_err(|_| format!("invalid max_conns: {v}"))?;
            }
            "--max-conns-per-host" => {
                i += 1;
                let v = args.get(i).ok_or("missing --max-conns-per-host value")?;
                cfg.max_conns_per_host = v
                    .parse()
                    .map_err(|_| format!("invalid max_conns_per_host: {v}"))?;
            }
            "--bypass" => {
                i += 1;
                let v = args.get(i).ok_or("missing --bypass value")?;
                cfg.bypass_hosts.extend(
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            "--mode" => {
                i += 1;
                let v = args.get(i).ok_or("missing --mode value")?;
                cfg.mode = match v.to_ascii_lowercase().as_str() {
                    "proxy" => RunMode::Proxy,
                    "windivert" => RunMode::WinDivert,
                    _ => return Err(format!("invalid mode: {v}")),
                };
            }
            "--no-mount-env" => cfg.mount_env = false,
            "--headless" => cfg.headless = true,
            "--hidden" => cfg.start_hidden = true,
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    Ok(cfg)
}

fn acquire_single_instance(headless: bool) -> Result<Option<MutexHandleGuard>, String> {
    if headless {
        return Ok(None);
    }
    let name = wide("Local\\NetRampDesktopMutex");
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    let err = unsafe { GetLastError() };
    if handle == 0 {
        if err == 5 {
            for _ in 0..10 {
                if gui::notify_existing_instance() {
                    process::exit(0);
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
        return Err(format!("CreateMutexW failed (error {err})"));
    }
    if err == ERROR_ALREADY_EXISTS {
        for _ in 0..10 {
            if gui::notify_existing_instance() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        unsafe { CloseHandle(handle) };
        process::exit(0);
    }
    Ok(Some(MutexHandleGuard(handle)))
}

fn wait_workers(tracker: &(Mutex<usize>, Condvar), timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let (lock, cv) = tracker;
    let mut active = lock_unpoison(lock);
    while *active > 0 {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let (next, res) = wait_timeout_unpoison(cv, active, deadline - now);
        active = next;
        if res.timed_out() {
            break;
        }
    }
}

fn run_app(cfg: Config) -> Result<(), String> {
    let _mutex = acquire_single_instance(cfg.headless)?;
    let listener = TcpListener::bind(cfg.listen)
        .map_err(|e| format!("bind {} failed: {e}", cfg.listen))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {e}"))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let proxy_url = format!("http://{listen_addr}");
    let env_mgr = Arc::new(EnvProxyManager::new(proxy_url));
    let limiter = RampLimiter::new(&cfg);
    let gate = ConnectionGate::new(&cfg);
    let stats = Arc::new(Stats::new());
    let classifier = Arc::new(ProcessClassifier::new());
    let _ = classifier.load_settings();
    let windivert = if cfg.mode == RunMode::WinDivert {
        let _ = env_mgr.unmount();
        Some(WinDivertEngine::start(&cfg, Arc::clone(&stats), Arc::clone(&classifier))?)
    } else {
        if cfg.mount_env {
            env_mgr.mount()?;
        }
        None
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let sampler_wake = Arc::new((Mutex::new(false), Condvar::new()));
    let workers = Arc::new((Mutex::new(0usize), Condvar::new()));
    let max_workers = cfg.max_conns.saturating_mul(2).clamp(256, 2048);

    if cfg.headless {
        let _ = HEADLESS_SHUTDOWN.set((Arc::clone(&shutdown), Arc::clone(&sampler_wake)));
        unsafe {
            SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
        }
    }

    let ctx = Arc::new(ProxyContext {
        config: cfg.clone(),
        listen: listen_addr,
        limiter,
        gate,
        stats,
        env_mgr,
        classifier,
        windivert,
        shutdown,
    });

    let sampler_ctx = Arc::clone(&ctx);
    let sampler_sig = Arc::clone(&sampler_wake);
    let sampler = thread::Builder::new()
        .name("netramp-sampler".to_string())
        .spawn(move || {
            let (lock, cv) = &*sampler_sig;
            let mut stop = lock_unpoison(lock);
            while !*stop && !sampler_ctx.shutdown.load(Ordering::SeqCst) {
                let (next, _) = wait_timeout_unpoison(cv, stop, Duration::from_secs(1));
                stop = next;
                if *stop || sampler_ctx.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                sampler_ctx.stats.record_sample();
            }
        })
        .map_err(|e| {
            control::trigger_shutdown(&ctx);
            ctx.env_mgr.force_clear_stale();
            format!("failed to spawn sampler: {e}")
        })?;

    let accept_ctx = Arc::clone(&ctx);
    let accept_workers = Arc::clone(&workers);
    let accept_thread = match thread::Builder::new()
        .name("netramp-accept".to_string())
        .spawn(move || {
            while !accept_ctx.shutdown.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        if accept_ctx.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let slot = {
                            let (lock, _) = &*accept_workers;
                            let mut active = lock_unpoison(lock);
                            if *active >= max_workers {
                                accept_ctx.stats.on_rejected();
                                None
                            } else {
                                *active += 1;
                                Some(WorkerSlot {
                                    tracker: Arc::clone(&accept_workers),
                                })
                            }
                        };
                        let Some(slot) = slot else {
                            continue;
                        };
                        let cctx = Arc::clone(&accept_ctx);
                        if thread::Builder::new()
                            .stack_size(512 * 1024)
                            .spawn(move || {
                                let _slot = slot;
                                handle_client(stream, peer, cctx);
                            })
                            .is_err()
                        {
                            accept_ctx.stats.on_rejected();
                        }
                    }
                    Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => {
                        if accept_ctx.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        }) {
        Ok(h) => h,
        Err(e) => {
            ctx.shutdown.store(true, Ordering::SeqCst);
            {
                let (lock, cv) = &*sampler_wake;
                *lock_unpoison(lock) = true;
                cv.notify_all();
            }
            control::trigger_shutdown(&ctx);
            let _ = sampler.join();
            ctx.env_mgr.force_clear_stale();
            return Err(format!("failed to spawn accept thread: {e}"));
        }
    };

    let gui_res = if cfg.headless {
        let _ = accept_thread.join();
        Ok(())
    } else {
        let r = gui::run_gui(Arc::clone(&ctx), cfg.start_hidden);
        ctx.shutdown.store(true, Ordering::SeqCst);
        let _ = accept_thread.join();
        r
    };

    {
        let (lock, cv) = &*sampler_wake;
        *lock_unpoison(lock) = true;
        cv.notify_all();
    }
    control::trigger_shutdown(&ctx);
    wait_workers(&workers, Duration::from_secs(2));
    let _ = sampler.join();
    ctx.env_mgr.force_clear_stale();
    gui_res
}

fn print_usage() {
    print_stdout(
        "NetRampApp [run] [flags]\n\
         flags: --mode proxy|windivert --listen --upload-kbps --burst-bytes --slice-bytes\n\
                --fast-track-kb --connect-per-sec --connect-burst --max-conns\n\
                --max-conns-per-host --bypass --no-mount-env --headless --hidden",
    );
}
