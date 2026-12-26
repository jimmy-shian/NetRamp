use std::env;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::process;

use netramp::config::{Config, MAX_UPLOAD_KBPS};
use netramp::control;
use netramp::env_proxy::EnvProxyManager;

fn print_stdout(text: &str) {
    let _ = writeln!(io::stdout(), "{text}");
}

fn print_stderr(text: &str) {
    let _ = writeln!(io::stderr(), "{text}");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(err) = dispatch(&args) {
        print_stderr(&format!("error: {err}"));
        process::exit(1);
    }
}

fn dispatch(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print_usage();
        return Ok(());
    }
    match args[0].as_str() {
        "status" => {
            let addr = parse_addr_flag(&args[1..])?;
            let body = control::send_control_request(addr, "GET", "/__ramp/status")?;
            print_stdout(&body);
            Ok(())
        }
        "rate" => {
            if args.len() < 2 {
                return Err("usage: netramp rate <kbps> [--addr host:port]".to_string());
            }
            let kbps = args[1]
                .parse::<u64>()
                .map_err(|_| "invalid kbps value".to_string())?;
            if kbps > MAX_UPLOAD_KBPS {
                return Err(format!("upload_kbps must be <= {MAX_UPLOAD_KBPS}"));
            }
            let addr = parse_addr_flag(&args[2..])?;
            let path = format!("/__ramp/set?upload_kbps={kbps}");
            let body = control::send_control_request(addr, "POST", &path)?;
            print_stdout(&body);
            Ok(())
        }
        "pause" => {
            let addr = parse_addr_flag(&args[1..])?;
            let body = control::send_control_request(addr, "POST", "/__ramp/pause")?;
            print_stdout(&body);
            Ok(())
        }
        "resume" => {
            let addr = parse_addr_flag(&args[1..])?;
            let body = control::send_control_request(addr, "POST", "/__ramp/resume")?;
            print_stdout(&body);
            Ok(())
        }
        "stop" => {
            let addr = parse_addr_flag(&args[1..])?;
            let body = control::send_control_request(addr, "POST", "/__ramp/shutdown")?;
            print_stdout(&body);
            Ok(())
        }
        "clear-proxy" => {
            let addr = parse_addr_flag(&args[1..])?;
            let mgr = EnvProxyManager::new(format!("http://{addr}"));
            mgr.unmount()?;
            print_stdout("proxy env cleared");
            Ok(())
        }
        "help" => {
            print_usage();
            Ok(())
        }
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

fn print_usage() {
    print_stdout(
        "netramp status [--addr 127.0.0.1:18888]\n\
         netramp rate <kbps> [--addr 127.0.0.1:18888]\n\
         netramp pause [--addr 127.0.0.1:18888]\n\
         netramp resume [--addr 127.0.0.1:18888]\n\
         netramp stop [--addr 127.0.0.1:18888]\n\
         netramp clear-proxy [--addr 127.0.0.1:18888]",
    );
}
