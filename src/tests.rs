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

#[test]
fn gate_handles_tiny_and_invalid_rates_without_panic() {
    let mut cfg = Config::default();
    cfg.connect_per_sec = 1e-25;
    cfg.connect_burst = 1.0;
    cfg.gate_timeout = Duration::from_millis(80);
    let gate = ConnectionGate::new(&cfg);
    let _lease = gate.acquire("a.example.com").unwrap();
    assert!(gate.acquire("b.example.com").is_err());
    assert_eq!(gate.waiting(), 0);
    gate.set_connect_per_sec(f64::NAN);
    assert!(gate.connect_per_sec().is_finite());
    gate.set_connect_per_sec(0.0);
    assert_eq!(gate.connect_per_sec(), 0.0);
    let _lease2 = gate.acquire("c.example.com").unwrap();
}

#[test]
fn packet_rejects_fragments_bad_udp_and_strict_tls_sni() {
    let mut ipv4_frag = vec![0u8; 40];
    ipv4_frag[0] = 0x45;
    ipv4_frag[2..4].copy_from_slice(&40u16.to_be_bytes());
    ipv4_frag[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
    ipv4_frag[9] = 6;
    assert!(parse_ip_packet(&ipv4_frag).is_none());

    let mut ipv6_frag = vec![0u8; 68];
    ipv6_frag[0] = 0x60;
    ipv6_frag[4..6].copy_from_slice(&28u16.to_be_bytes());
    ipv6_frag[6] = 44;
    ipv6_frag[40] = 6;
    ipv6_frag[42..44].copy_from_slice(&0x0008u16.to_be_bytes());
    assert!(parse_ip_packet(&ipv6_frag).is_none());

    let mut bad_udp = vec![0u8; 28];
    bad_udp[0] = 0x45;
    bad_udp[2..4].copy_from_slice(&28u16.to_be_bytes());
    bad_udp[9] = 17;
    bad_udp[24..26].copy_from_slice(&4u16.to_be_bytes());
    assert!(parse_ip_packet(&bad_udp).is_none());

    let mut lso = vec![0u8; 44];
    lso[0] = 0x45;
    lso[2..4].copy_from_slice(&0u16.to_be_bytes());
    lso[9] = 6;
    lso[32] = 0x50;
    let parsed = parse_ip_packet(&lso).unwrap();
    assert_eq!(parsed.payload_len, 4);

    let bad_host = b"bad/host:name";
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    let ext_len = (2 + 1 + 2 + bad_host.len()) as u16;
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    sni_ext.extend_from_slice(&((1 + 2 + bad_host.len()) as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(bad_host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(bad_host);
    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0x22; 32]);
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
    tls.extend_from_slice(&((4 + ch.len()) as u16).to_be_bytes());
    tls.push(0x01);
    let ch_len = ch.len() as u32;
    tls.extend_from_slice(&[(ch_len >> 16) as u8, (ch_len >> 8) as u8, ch_len as u8]);
    tls.extend_from_slice(&ch);
    assert!(extract_tls_sni(&tls).is_none());
}

#[test]
fn net_util_and_config_edge_cases() {
    use crate::config::{resolve_burst_bytes, resolve_slice_bytes, MAX_BURST_BYTES, MAX_SLICE_BYTES};
    use crate::net_util::{is_private_ip, refill_tokens};

    assert!(is_self_addr(
        "[::ffff:127.0.0.1]:18888".parse().unwrap(),
        "127.0.0.1:18888".parse().unwrap()
    ));
    assert!(is_private_ip("100.64.0.1".parse().unwrap()));
    assert!(parse_host_port("example.com:+80", 80).is_err());
    assert!(parse_host_port("[example.com]:80", 80).is_err());
    assert!(parse_host_port("a:b:c", 80).is_err());

    let now = Instant::now();
    let mut tokens = 0.0;
    let mut last = now;
    refill_tokens(&mut tokens, &mut last, now, f64::NAN, 100.0);
    assert_eq!(tokens, 100.0);
    refill_tokens(&mut tokens, &mut last, now, f64::INFINITY, 100.0);
    assert_eq!(tokens, 100.0);

    assert_eq!(resolve_burst_bytes(f64::NAN, 0), 64 * 1024);
    assert_eq!(resolve_burst_bytes(1000.0, usize::MAX), MAX_BURST_BYTES);
    assert_eq!(resolve_slice_bytes(1000.0, MAX_BURST_BYTES, usize::MAX), MAX_SLICE_BYTES);
}

#[test]
fn stats_saturating_and_target_cap() {
    let stats = Stats::new();
    stats.on_connection_end(AiGroup::Agy, "missing:443");
    assert_eq!(stats.snapshot().active_tunnels, 0);
    for i in 0..300 {
        stats.on_connection_start(AiGroup::Agy, "agy.exe", &format!("h{i}.example:443"), false);
    }
    let snap = stats.snapshot();
    assert_eq!(snap.active_tunnels, 300);
    assert!(snap.targets.len() <= 24);
}

#[test]
fn limiter_unlimited_paused_and_concurrent_shutdown() {
    let mut cfg = Config::default();
    cfg.upload_kbps = 0;
    let lim = RampLimiter::new(&cfg);
    let mut flow = lim.new_flow("agy");
    assert_eq!(lim.acquire(&mut flow, 128 * 1024), 128 * 1024);

    let l1 = Arc::clone(&lim);
    let l2 = Arc::clone(&lim);
    let t1 = thread::spawn(move || l1.shutdown());
    let t2 = thread::spawn(move || l2.shutdown());
    t1.join().unwrap();
    t2.join().unwrap();
    assert_eq!(lim.acquire(&mut flow, 1024), 0);
}

#[test]
fn env_backup_encoding_roundtrip() {
    crate::env_proxy::test_backup_roundtrip();
}

#[test]
fn external_browsers_do_not_inherit_ai_group() {
    use crate::proc_lookup::{is_excluded_browser, resolve_group_for_test};

    let parents = [(10u32, 0u32, "agy.exe"), (11, 0, "Antigravity.exe"), (12, 0, "language_server.exe")];
    let browsers = [
        "chrome.exe",
        "Chrome.EXE",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
    ];
    for (pi, &(parent_pid, parent_ppid, parent_name)) in parents.iter().enumerate() {
        for (bi, &browser) in browsers.iter().enumerate() {
            assert!(is_excluded_browser(browser));
            let pid = 1000 + (pi as u32) * 20 + bi as u32;
            let entries = [(parent_pid, parent_ppid, parent_name), (pid, parent_pid, browser)];
            assert_eq!(
                resolve_group_for_test(&entries, pid),
                AiGroup::Other,
                "{browser} under {parent_name}"
            );
        }
    }

    assert_eq!(
        resolve_group_for_test(&[(10, 0, "agy.exe"), (20, 10, "node.exe")], 20),
        AiGroup::Agy
    );
    assert_eq!(
        resolve_group_for_test(&[(10, 0, "claude.exe"), (20, 10, "python.exe")], 20),
        AiGroup::Claude
    );
    assert_eq!(
        resolve_group_for_test(&[(10, 0, "codex.exe"), (20, 10, "powershell.exe")], 20),
        AiGroup::Codex
    );
    assert_eq!(
        resolve_group_for_test(&[(1, 2, "a.exe"), (2, 1, "b.exe")], 1),
        AiGroup::Other
    );
}

#[test]
fn stats_brief_snapshot_matches_full_snapshot() {
    let stats = Stats::new();
    stats.on_connection_start(AiGroup::Agy, "agy.exe", "a.example:443", false);
    stats.on_upload(AiGroup::Agy, "agy.exe", "a.example:443", 4096, false);
    stats.on_download(AiGroup::Agy, "agy.exe", "a.example:443", 8192, false);
    let (up, dl, tunnels) = stats.brief_snapshot();
    let full = stats.snapshot();
    assert_eq!(up, full.current_upload_bps);
    assert_eq!(dl, full.current_download_bps);
    assert_eq!(tunnels, full.active_tunnels);
    assert_eq!(tunnels, 1);
}

#[test]
fn custom_rate_parser_and_formatter() {
    use crate::config::{format_rate_input_mbps, parse_custom_rate_kbps, MAX_UPLOAD_KBPS};

    assert_eq!(parse_custom_rate_kbps("0").unwrap(), 0);
    assert_eq!(parse_custom_rate_kbps("1.5").unwrap(), 1500);
    assert_eq!(parse_custom_rate_kbps(" 3 ").unwrap(), 3000);
    assert_eq!(parse_custom_rate_kbps("0.8m").unwrap(), 800);
    assert_eq!(parse_custom_rate_kbps("2.25Mbps").unwrap(), 2250);
    assert_eq!(parse_custom_rate_kbps("950k").unwrap(), 950);
    assert_eq!(parse_custom_rate_kbps("1200 kbps").unwrap(), 1200);
    assert!(parse_custom_rate_kbps("").is_err());
    assert!(parse_custom_rate_kbps("-1").is_err());
    assert!(parse_custom_rate_kbps("abc").is_err());
    assert!(parse_custom_rate_kbps("0.0001").is_err());
    assert!(parse_custom_rate_kbps("NaN").is_err());
    assert!(parse_custom_rate_kbps("inf").is_err());
    assert!(parse_custom_rate_kbps(&(MAX_UPLOAD_KBPS / 1000 + 1).to_string()).is_err());

    assert_eq!(format_rate_input_mbps(0), "0");
    assert_eq!(format_rate_input_mbps(1000), "1");
    assert_eq!(format_rate_input_mbps(1800), "1.8");
    assert_eq!(format_rate_input_mbps(2250), "2.25");
    assert_eq!(format_rate_input_mbps(850), "0.85");
    assert_eq!(format_rate_input_mbps(1234), "1.234");
}

#[test]
fn speedtest_probe_and_rate_helpers() {
    use crate::speedtest::{
        classify_winhttp_error, compute_rolling_bps, evaluate_http_probe, ConnectivityStatus,
        SpeedTestController, SpeedTestPhase, StepStatus,
    };
    use std::collections::VecDeque;

    let ctrl = SpeedTestController::new();
    let snap = ctrl.snapshot();
    assert!(!snap.running);
    assert_eq!(snap.phase, SpeedTestPhase::Idle);
    assert_eq!(snap.connectivity, ConnectivityStatus::Unknown);
    assert!(snap.samples.is_empty());

    assert_eq!(
        evaluate_http_probe(204, &[], true).0,
        ConnectivityStatus::Online
    );
    assert_eq!(
        evaluate_http_probe(302, &[], true).0,
        ConnectivityStatus::CaptivePortal
    );
    assert_eq!(
        evaluate_http_probe(200, b"<html>login</html>", true).1,
        StepStatus::Warn
    );
    assert_eq!(
        evaluate_http_probe(200, b"Microsoft Connect Test", false).0,
        ConnectivityStatus::Online
    );
    assert_eq!(
        evaluate_http_probe(200, b"wifi portal", false).0,
        ConnectivityStatus::CaptivePortal
    );
    assert_eq!(
        evaluate_http_probe(503, &[], true).0,
        ConnectivityStatus::Offline
    );

    assert_eq!(classify_winhttp_error(12007).0, ConnectivityStatus::DnsError);
    assert_eq!(classify_winhttp_error(12002).0, ConnectivityStatus::Timeout);
    assert_eq!(
        classify_winhttp_error(12175).0,
        ConnectivityStatus::CaptivePortal
    );
    assert_eq!(classify_winhttp_error(12029).0, ConnectivityStatus::Offline);

    let t0 = Instant::now();
    let mut win = VecDeque::new();
    assert_eq!(compute_rolling_bps(&win, t0), 0);
    win.push_back((t0, 50_000));
    win.push_back((t0 + Duration::from_millis(500), 50_000));
    let bps = compute_rolling_bps(&win, t0 + Duration::from_millis(500));
    assert_eq!(bps, 200_000);
}

#[test]
#[ignore]
fn live_speedtest_end_to_end() {
    use crate::speedtest::{ConnectivityStatus, SpeedTestController, SpeedTestMode, StepStatus};

    let ctrl = SpeedTestController::new();
    assert!(ctrl.start(SpeedTestMode::ConnectivityOnly));
    let deadline = Instant::now() + Duration::from_secs(15);
    while ctrl.is_running() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    let probe = ctrl.snapshot();
    println!(
        "PROBE conn={:?} rtt={:?}ms steps={:?}",
        probe.connectivity,
        probe.latency_ms,
        probe
            .steps
            .iter()
            .map(|s| format!("{}:{:?}:{}:{}", s.label, s.status, s.metric, s.detail))
            .collect::<Vec<_>>()
    );
    assert!(!probe.running);
    assert_eq!(probe.connectivity, ConnectivityStatus::Online);
    assert!(probe.latency_ms.is_some());

    assert!(ctrl.start(SpeedTestMode::Full));
    let deadline = Instant::now() + Duration::from_secs(30);
    while ctrl.is_running() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(200));
    }
    let full = ctrl.snapshot();
    println!(
        "FULL conn={:?} rtt={:?}ms down_avg={}B/s down_peak={}B/s down_bytes={} up_avg={}B/s up_peak={}B/s up_bytes={} samples={}",
        full.connectivity,
        full.latency_ms,
        full.avg_down_bps,
        full.peak_down_bps,
        full.down_bytes,
        full.avg_up_bps,
        full.peak_up_bps,
        full.up_bytes,
        full.samples.len()
    );
    for s in &full.steps {
        println!("  STEP {} [{:?}] {} | {}", s.label, s.status, s.metric, s.detail);
    }
    assert!(!full.running);
    assert_eq!(full.connectivity, ConnectivityStatus::Online);
    assert_eq!(full.steps[2].status, StepStatus::Ok);
    assert_eq!(full.steps[3].status, StepStatus::Ok);
    assert!(full.avg_down_bps > 0);
    assert!(full.avg_up_bps > 0);
    assert!(full.samples.len() >= 5);
}

#[test]
fn agent_rules_classification_and_tsv_roundtrip() {
    use crate::proc_lookup::{
        classify_agent, normalize_custom_exe_name, resolve_identity_for_test, AgentId,
        MonitorRules,
    };

    assert_eq!(classify_agent("opencode.exe"), Some(AgentId::OpenCode));
    assert_eq!(classify_agent("opencode-cli.exe"), Some(AgentId::OpenCode));
    assert_eq!(classify_agent("cline.exe"), Some(AgentId::Cline));
    assert_eq!(classify_agent("Cursor.exe"), Some(AgentId::Cursor));
    assert_eq!(classify_agent("windsurf.exe"), Some(AgentId::Windsurf));
    assert_eq!(classify_agent("aider.exe"), Some(AgentId::Aider));
    assert_eq!(classify_agent("gemini.exe"), Some(AgentId::Gemini));
    assert_eq!(classify_agent("copilot.exe"), Some(AgentId::Copilot));
    assert_eq!(classify_agent("kilocode.exe"), Some(AgentId::Roo));
    assert_eq!(classify_agent("chrome.exe"), None);

    let mut rules = MonitorRules::default();
    assert!(rules.is_agent_enabled(AgentId::Agy));
    assert!(rules.is_agent_enabled(AgentId::OpenCode));
    assert!(rules.is_agent_enabled(AgentId::Cline));
    assert!(!rules.is_agent_enabled(AgentId::Cursor));

    let opencode_child = resolve_identity_for_test(
        &[(10, 0, "opencode.exe"), (20, 10, "node.exe")],
        20,
        &rules,
    );
    assert!(opencode_child.monitored);
    assert_eq!(opencode_child.group, AiGroup::Other);

    rules.enabled_agents[AgentId::Claude.idx()] = false;
    let disabled_claude_in_agy = resolve_identity_for_test(
        &[(1, 0, "Antigravity.exe"), (2, 1, "claude.exe"), (3, 2, "node.exe")],
        3,
        &rules,
    );
    assert!(!disabled_claude_in_agy.monitored);

    assert_eq!(normalize_custom_exe_name(" Python ").unwrap(), "python.exe");
    assert!(normalize_custom_exe_name("bad/path.exe").is_err());
    assert!(normalize_custom_exe_name("netrampapp.exe").is_err());

    rules.custom_exes.push("chrome.exe".to_string());
    let custom_chrome = resolve_identity_for_test(&[(50, 0, "chrome.exe")], 50, &rules);
    assert!(custom_chrome.monitored);
    assert_eq!(custom_chrome.group, AiGroup::Other);

    let encoded = format!("{}\ngarbage_line\n", rules.encode_tsv());
    let decoded = MonitorRules::decode_tsv(&encoded);
    assert_eq!(decoded, rules);
}

#[test]
fn app_usage_tracks_and_sorts_active_apps() {
    let stats = Stats::new();
    stats.record_app_upload("discord.exe", 5000);
    stats.record_app_download_try("chrome.exe", 40_000);
    stats.record_app_upload("steam.exe", 20_000);
    let snap = stats.app_usage_snapshot();
    assert_eq!(snap.len(), 3);
    assert_eq!(snap[0].exe_name, "steam.exe");
    assert_eq!(snap[1].exe_name, "discord.exe");
    assert_eq!(snap[2].exe_name, "chrome.exe");
    assert!(snap[0].active);
    assert_eq!(snap[2].download_bytes, 40_000);
    stats.clear_app_usage();
    assert!(stats.app_usage_snapshot().is_empty());
}

#[test]
fn stats_tracks_per_agent_lanes_and_custom_bucket() {
    use crate::proc_lookup::{AgentId, CUSTOM_BUCKET_IDX};

    let stats = Stats::new();
    stats.on_connection_start_agent(
        AiGroup::Other,
        Some(AgentId::OpenCode),
        "opencode.exe",
        "api.opencode.ai:443",
        false,
    );
    stats.on_upload_agent(
        AiGroup::Other,
        Some(AgentId::OpenCode),
        "opencode.exe",
        "api.opencode.ai:443",
        10_000,
        false,
    );
    stats.on_connection_start_agent(
        AiGroup::Other,
        None,
        "python.exe",
        "pypi.org:443",
        false,
    );
    stats.on_upload_agent(
        AiGroup::Other,
        None,
        "python.exe",
        "pypi.org:443",
        4_000,
        false,
    );
    stats.record_sample();
    let snap = stats.snapshot();
    assert_eq!(snap.lanes[AgentId::OpenCode.idx()].upload_bytes, 10_000);
    assert_eq!(snap.lanes[AgentId::OpenCode.idx()].active_tunnels, 1);
    assert_eq!(snap.lanes[CUSTOM_BUCKET_IDX].upload_bytes, 4_000);
    let last = snap.history.last().unwrap();
    assert_eq!(last.lane_reqs[AgentId::OpenCode.idx()], 1);
    assert_eq!(last.lane_reqs[CUSTOM_BUCKET_IDX], 1);
    assert_eq!(snap.targets.iter().find(|t| t.exe_name == "opencode.exe").unwrap().agent, Some(AgentId::OpenCode));
    assert_eq!(snap.targets.iter().find(|t| t.exe_name == "python.exe").unwrap().agent, None);
}
