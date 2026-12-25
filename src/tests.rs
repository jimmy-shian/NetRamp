use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::gate::ConnectionGate;
use crate::limiter::RampLimiter;
use crate::net_util::{is_bypass_host, is_self_addr, parse_host_port};
use crate::packet::{extract_tls_sni, parse_ip_packet};
use crate::proc_lookup::{classify_exe, AiGroup};
use crate::stats::Stats;
use crate::windivert::{ensure_file_bytes, fnv1a64, verify_filters_with_dll, verify_lso_debt_cap};

#[test]
fn classify_and_bypass_cases() {
    assert_eq!(classify_exe("agy.exe"), AiGroup::Agy);
    assert_eq!(classify_exe("language_server.exe"), AiGroup::Agy);
    assert_eq!(classify_exe("Antigravity.exe"), AiGroup::Agy);
    assert_eq!(classify_exe("claude.exe"), AiGroup::Claude);
    assert_eq!(classify_exe("codex.exe"), AiGroup::Codex);
    assert_eq!(classify_exe("ChatGPT.exe"), AiGroup::Codex);
    assert_eq!(classify_exe("python.exe"), AiGroup::Other);

    let t1 = parse_host_port("api.anthropic.com:443", 443).unwrap();
    assert_eq!(t1.key, "api.anthropic.com");
    assert_eq!(t1.port, 443);

    assert!(is_bypass_host("localhost", &[]));
    assert!(is_bypass_host("127.0.0.1", &[]));
    assert!(is_bypass_host("192.168.0.1", &[]));
    assert!(!is_bypass_host("api.anthropic.com", &[]));

    let listen = "127.0.0.1:18888".parse().unwrap();
    assert!(is_self_addr("127.0.0.1:18888".parse().unwrap(), listen));
    assert!(!is_self_addr("127.0.0.1:18889".parse().unwrap(), listen));
}

#[test]
fn limiter_enforces_3mbps_safe_cap() {
    let mut cfg = Config::default();
    cfg.upload_kbps = 1800;
    cfg.fast_track_bytes = 0;
    let limiter = RampLimiter::new(&cfg);

    let start = Instant::now();
    let per_worker = 60_000usize;
    let mut handles = Vec::new();
    for lane in ["agy", "claude", "codex"] {
        let lim = Arc::clone(&limiter);
        handles.push(thread::spawn(move || {
            let mut flow = lim.new_flow(lane);
            let mut sent = 0usize;
            while sent < per_worker {
                let g = lim.acquire(&mut flow, per_worker - sent);
                assert!(g > 0);
                sent += g;
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let expected = (180_000.0 - 9_000.0) / 225_000.0;
    assert!(elapsed >= expected * 0.85, "elapsed={elapsed:.3} expected={expected:.3}");
    assert!(elapsed <= expected * 1.45, "elapsed={elapsed:.3} expected={expected:.3}");
    limiter.shutdown();
}

#[test]
fn limiter_balances_ai_groups_fairly() {
    let mut cfg = Config::default();
    cfg.upload_kbps = 1600;
    cfg.burst_bytes = 4096;
    cfg.slice_bytes = 1024;
    cfg.fast_track_bytes = 0;
    let limiter = RampLimiter::new(&cfg);

    let agy_bytes = Arc::new(Mutex::new(0usize));
    let claude_bytes = Arc::new(Mutex::new(0usize));
    let stop_at = Instant::now() + Duration::from_millis(600);
    let mut handles = Vec::new();

    for _ in 0..8 {
        let lim = Arc::clone(&limiter);
        let acc = Arc::clone(&agy_bytes);
        handles.push(thread::spawn(move || {
            let mut flow = lim.new_flow("agy");
            while Instant::now() < stop_at {
                let g = lim.acquire(&mut flow, 4096);
                if g == 0 {
                    break;
                }
                *acc.lock().unwrap() += g;
            }
        }));
    }

    let lim = Arc::clone(&limiter);
    let acc = Arc::clone(&claude_bytes);
    handles.push(thread::spawn(move || {
        let mut flow = lim.new_flow("claude");
        while Instant::now() < stop_at {
            let g = lim.acquire(&mut flow, 4096);
            if g == 0 {
                break;
            }
            *acc.lock().unwrap() += g;
        }
    }));

    for h in handles {
        h.join().unwrap();
    }
    let agy = *agy_bytes.lock().unwrap();
    let claude = *claude_bytes.lock().unwrap();
    let ratio = claude as f64 / agy.max(1) as f64;
    assert!(
        ratio > 0.6 && ratio < 1.6,
        "ai fairness violated: claude={claude} agy={agy} ratio={ratio:.2}"
    );
    limiter.shutdown();
}

#[test]
fn limiter_interactive_lane_jumps_ahead_of_bulk() {
    let mut cfg = Config::default();
    cfg.upload_kbps = 400;
    cfg.burst_bytes = 2048;
    cfg.slice_bytes = 1024;
    cfg.fast_track_bytes = 8192;
    cfg.fast_track_idle = Duration::from_millis(200);
    let limiter = RampLimiter::new(&cfg);

    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut bulk = Vec::new();
    for lane in ["agy", "claude"] {
        let lim = Arc::clone(&limiter);
        let flag = Arc::clone(&done);
        bulk.push(thread::spawn(move || {
            let mut flow = lim.new_flow(lane);
            let _ = lim.acquire(&mut flow, 16384);
            while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                if lim.acquire(&mut flow, 4096) == 0 {
                    break;
                }
            }
        }));
    }
    thread::sleep(Duration::from_millis(120));
    let t0 = Instant::now();
    let mut interactive = limiter.new_flow("codex");
    assert!(limiter.acquire(&mut interactive, 1024) > 0);
    assert!(t0.elapsed().as_millis() < 250);
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    limiter.shutdown();
    for h in bulk {
        h.join().unwrap();
    }
}

#[test]
fn stats_tracks_group_counts_and_history() {
    let stats = Stats::new();
    stats.on_connection_start(AiGroup::Agy, "agy.exe", "a.googleapis.com:443", false);
    stats.on_upload(AiGroup::Agy, "agy.exe", "a.googleapis.com:443", 4096, false);
    stats.on_connection_start(AiGroup::Claude, "claude.exe", "api.anthropic.com:443", false);
    stats.on_upload(AiGroup::Claude, "claude.exe", "api.anthropic.com:443", 2048, false);
    stats.record_sample();
    let snap = stats.snapshot();
    assert_eq!(snap.total_connections, 2);
    assert_eq!(snap.req_per_min, 2);
    assert_eq!(snap.groups[AiGroup::Agy.idx()].upload_bytes, 4096);
    assert_eq!(snap.groups[AiGroup::Claude.idx()].upload_bytes, 2048);
    let last = snap.history.last().unwrap();
    assert_eq!(last.reqs[AiGroup::Agy.idx()], 1);
    assert_eq!(last.reqs[AiGroup::Claude.idx()], 1);
    stats.on_connection_end(AiGroup::Agy, "a.googleapis.com:443");
    assert_eq!(stats.snapshot().active_tunnels, 1);
}

#[test]
fn gate_paces_new_connections() {
    let mut cfg = Config::default();
    cfg.connect_per_sec = 10.0;
    cfg.connect_burst = 2.0;
    cfg.max_conns = 10;
    cfg.max_conns_per_host = 10;
    cfg.gate_timeout = Duration::from_secs(3);
    let gate = ConnectionGate::new(&cfg);

    let start = Instant::now();
    let mut leases = Vec::new();
    for _ in 0..5 {
        leases.push(gate.acquire("api.example.com").unwrap());
    }
    assert!(start.elapsed().as_millis() >= 220);
}

#[test]
fn packet_parser_and_tls_sni_extraction() {
    let mut pkt = vec![0u8; 40 + 4];
    pkt[0] = 0x45;
    let total = pkt.len() as u16;
    pkt[2..4].copy_from_slice(&total.to_be_bytes());
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[192, 168, 0, 10]);
    pkt[16..20].copy_from_slice(&[160, 79, 104, 10]);
    pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[32] = 0x50;
    let parsed = parse_ip_packet(&pkt).unwrap();
    assert!(parsed.is_tcp);
    assert!(!parsed.is_v6);
    assert_eq!(parsed.src_port, 51234);
    assert_eq!(parsed.dst_port, 443);
    assert_eq!(parsed.payload_len, 4);

    let host = b"api.anthropic.com";
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    let ext_len = (2 + 1 + 2 + host.len()) as u16;
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    let list_len = (1 + 2 + host.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0x11; 32]);
    ch.push(0);
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&[0x13, 0x01]);
    ch.push(1);
    ch.push(0);
    ch.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    ch.extend_from_slice(&sni_ext);

    let mut tls = Vec::new();
    tls.push(0x16);
    tls.extend_from_slice(&[0x03, 0x01]);
    let rec_len = (4 + ch.len()) as u16;
    tls.extend_from_slice(&rec_len.to_be_bytes());
    tls.push(0x01);
    let ch_len = ch.len() as u32;
    tls.extend_from_slice(&[(ch_len >> 16) as u8, (ch_len >> 8) as u8, ch_len as u8]);
    tls.extend_from_slice(&ch);

    assert_eq!(extract_tls_sni(&tls).as_deref(), Some("api.anthropic.com"));
}

#[test]
fn windivert_lso_jumbo_packet_respects_cap() {
    verify_lso_debt_cap();
}

#[test]
fn windivert_filters_compile_with_real_dll() {
    verify_filters_with_dll().unwrap();
}

#[test]
fn embedded_driver_sync_skips_identical_rewrite() {
    let dir = std::env::temp_dir().join("netramp_test_sync");
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join("sample.bin");
    let data = b"netramp-driver-payload-check";
    assert_ne!(fnv1a64(data), 0);
    ensure_file_bytes(&file, data).unwrap();
    let m1 = std::fs::metadata(&file).unwrap().modified().unwrap();
    thread::sleep(Duration::from_millis(30));
    ensure_file_bytes(&file, data).unwrap();
    let m2 = std::fs::metadata(&file).unwrap().modified().unwrap();
    assert_eq!(m1, m2);
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir(&dir);
}
