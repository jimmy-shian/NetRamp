#![cfg_attr(not(test), windows_subsystem = "windows")]

mod config;
mod control;
mod env_proxy;
mod gate;
mod gui;
mod limiter;
mod net_util;
mod packet;
mod proc_lookup;
mod proxy;
mod stats;
mod tray;
mod windivert;
#[cfg(test)]
mod tests;

use std::env;
use std::net::{SocketAddr, TcpListener};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use config::{Config, RunMode};
use env_proxy::EnvProxyManager;
use gate::ConnectionGate;
use limiter::RampLimiter;
use net_util::wide;
use proc_lookup::ProcessClassifier;
use proxy::{handle_client, ProxyContext};
use stats::Stats;
use windivert::WinDivertEngine;

const ERROR_ALREADY_EXISTS: u32 = 183;
const ATTACH_PARENT_PROCESS: u32 = 0xffff_ffff;
const MB_ICONERROR: u32 = 0x10;

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(lp_mutex_attributes: *const u8, b_initial_owner: i32, lp_name: *const u16) -> isize;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: isize) -> i32;
    fn AttachConsole(dw_process_id: u32) -> i32;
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

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let is_cli = args
        .first()
        .map(|s| {
            matches!(
                s.as_str(),
                "status" | "rate" | "pause" | "resume" | "stop" | "clear-proxy" | "help" | "-h" | "--help"
            )
        })
        .unwrap_or(false);
    if is_cli {
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
    if let Err(err) = dispatch(&args) {
        if is_cli {
            eprintln!("error: {err}");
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
    match args[0].as_str() {
        "run" => run_app(parse_run_config(&args[1..])?),
        "status" => {
            let addr = parse_addr_flag(&args[1..])?;
            let body = control::send_control_request(addr, "GET", "/__ramp/status")?;
            println!("{body}");
            Ok(())
        }
        "rate" => {
            if args.len() < 2 {
                return Err("usage: netramp rate <kbps> [--addr host:port]".to_string());
            }
            let kbps = args[1]
                .parse::<u64>()
                .map_err(|_| "invalid kbps value".to_string())?;
            let addr = parse_addr_flag(&args[2..])?;
            let path = format!("/__ramp/set?upload_kbps={kbps}");
            let body = control::send_control_request(addr, "POST", &path)?;
            println!("{body}");
            Ok(())
        }
        "pause" => {
            let addr = parse_addr_flag(&args[1..])?;
            let body = control::send_control_request(addr, "POST", "/__ramp/pause")?;
            println!("{body}");
            Ok(())
        }
        "resume" => {
            let addr = parse_addr_flag(&args[1..])?;
            let body = control::send_control_request(addr, "POST", "/__ramp/resume")?;
            println!("{body}");
            Ok(())
        }
        "stop" => {
            let addr = parse_addr_flag(&args[1..])?;
            let body = control::send_control_request(addr, "POST", "/__ramp/shutdown")?;
            println!("{body}");
            Ok(())
        }
        "clear-proxy" => {
            let addr = parse_addr_flag(&args[1..])?;
            let mgr = EnvProxyManager::new(format!("http://{addr}"));
            mgr.unmount()?;
            println!("proxy env cleared");
            Ok(())
        }
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        first if first.starts_with('-') => run_app(parse_run_config(args)?),
        other => Err(format!("unknown command: {other}")),
    }
}

fn parse_addr_flag(args: &[String]) -> Result<SocketAddr, String> {
    let mut addr: SocketAddr = Config::default().listen;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--addr" | "--listen" => {
                i += 1;
                let v = args.get(i).ok_or("missing --addr value")?;
                addr = v.parse().map_err(|_| format!("invalid addr: {v}"))?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    Ok(addr)
}

fn parse_run_config(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" | "--addr" => {
                i += 1;
                let v = args.get(i).ok_or("missing --listen value")?;
                cfg.listen = v.parse().map_err(|_| format!("invalid listen addr: {v}"))?;
            }
            "--upload-kbps" => {
                i += 1;
                let v = args.get(i).ok_or("missing --upload-kbps value")?;
                cfg.upload_kbps = v.parse().map_err(|_| format!("invalid upload_kbps: {v}"))?;
            }
            "--burst-bytes" => {
                i += 1;
                let v = args.get(i).ok_or("missing --burst-bytes value")?;
                cfg.burst_bytes = v.parse().map_err(|_| format!("invalid burst_bytes: {v}"))?;
            }
            "--slice-bytes" => {
                i += 1;
                let v = args.get(i).ok_or("missing --slice-bytes value")?;
                cfg.slice_bytes = v.parse().map_err(|_| format!("invalid slice_bytes: {v}"))?;
            }
            "--fast-track-kb" => {
                i += 1;
                let v = args.get(i).ok_or("missing --fast-track-kb value")?;
                let kb = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid fast_track_kb: {v}"))?;
                cfg.fast_track_bytes = kb.saturating_mul(1024);
            }
            "--connect-per-sec" => {
                i += 1;
                let v = args.get(i).ok_or("missing --connect-per-sec value")?;
                let rate = v
                    .parse::<f64>()
                    .map_err(|_| format!("invalid connect_per_sec: {v}"))?;
                if !rate.is_finite() || rate < 0.0 {
                    return Err(format!("invalid connect_per_sec: {v}"));
                }
                cfg.connect_per_sec = rate;
            }
            "--connect-burst" => {
                i += 1;
                let v = args.get(i).ok_or("missing --connect-burst value")?;
                let burst = v
                    .parse::<f64>()
                    .map_err(|_| format!("invalid connect_burst: {v}"))?;
                if !burst.is_finite() || burst < 1.0 {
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
                cfg.bypass_hosts = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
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

fn acquire_single_instance(headless: bool) -> Option<isize> {
    if headless {
        return None;
    }
    let name = wide("Local\\NetRampDesktopMutex");
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle != 0 && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        gui::notify_existing_instance();
        unsafe { CloseHandle(handle) };
        process::exit(0);
    }
    Some(handle)
}

fn run_app(cfg: Config) -> Result<(), String> {
    let mutex = acquire_single_instance(cfg.headless);
    let listener = TcpListener::bind(cfg.listen)
        .map_err(|e| format!("bind {} failed: {e}", cfg.listen))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let proxy_url = format!("http://{listen_addr}");
    let env_mgr = Arc::new(EnvProxyManager::new(proxy_url));
    let limiter = RampLimiter::new(&cfg);
    let gate = ConnectionGate::new(&cfg);
    let stats = Arc::new(Stats::new());
    let classifier = Arc::new(ProcessClassifier::new());
    let windivert = if cfg.mode == RunMode::WinDivert {
        let _ = env_mgr.unmount();
        Some(WinDivertEngine::start(&cfg, Arc::clone(&stats), Arc::clone(&classifier))?)
    } else {
        if cfg.mount_env {
            let _ = env_mgr.mount();
        }
        None
    };
    let shutdown = Arc::new(AtomicBool::new(false));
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
    let sampler = thread::Builder::new()
        .name("netramp-sampler".to_string())
        .spawn(move || {
            while !sampler_ctx.shutdown.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_secs(1));
                if sampler_ctx.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                sampler_ctx.stats.record_sample();
            }
        })
        .expect("failed to spawn sampler");

    let accept_ctx = Arc::clone(&ctx);
    let accept_thread = thread::Builder::new()
        .name("netramp-accept".to_string())
        .spawn(move || {
            for incoming in listener.incoming() {
                if accept_ctx.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                match incoming {
                    Ok(stream) => {
                        if accept_ctx.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        let peer = match stream.peer_addr() {
                            Ok(a) => a,
                            Err(_) => continue,
                        };
                        let cctx = Arc::clone(&accept_ctx);
                        let _ = thread::Builder::new()
                            .stack_size(512 * 1024)
                            .spawn(move || handle_client(stream, peer, cctx));
                    }
                    Err(_) => {
                        if accept_ctx.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        })
        .expect("failed to spawn accept thread");

    let gui_res = if cfg.headless {
        let _ = accept_thread.join();
        Ok(())
    } else {
        let r = gui::run_gui(Arc::clone(&ctx), cfg.start_hidden);
        ctx.env_mgr.force_clear_stale();
        control::trigger_shutdown(&ctx);
        let _ = accept_thread.join();
        r
    };

    ctx.env_mgr.force_clear_stale();
    if let Some(wd) = &ctx.windivert {
        wd.shutdown();
    }
    ctx.limiter.shutdown();
    ctx.gate.shutdown();
    let _ = sampler.join();
    if let Some(h) = mutex {
        unsafe { CloseHandle(h) };
    }
    gui_res
}

fn print_usage() {
    println!(
        "netramp [run] [flags]\n\
         netramp status [--addr 127.0.0.1:18888]\n\
         netramp rate <kbps> [--addr 127.0.0.1:18888]\n\
         netramp pause [--addr 127.0.0.1:18888]\n\
         netramp resume [--addr 127.0.0.1:18888]\n\
         netramp stop [--addr 127.0.0.1:18888]\n\
         netramp clear-proxy [--addr 127.0.0.1:18888]\n\
         flags: --mode proxy|windivert --listen --upload-kbps --burst-bytes --slice-bytes\n\
                --fast-track-kb --connect-per-sec --connect-burst --max-conns\n\
                --max-conns-per-host --bypass --no-mount-env --headless --hidden"
    );
}
