use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if env::var_os("CARGO_FEATURE_PORTABLE").is_none() {
        return;
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("x86_64") {
        panic!("portable NetRampApp requires x86_64 windows target");
    }
    println!("cargo:rerun-if-changed=vendor/windivert/x64/WinDivert.dll");
    println!("cargo:rerun-if-changed=vendor/windivert/x64/WinDivert64.sys");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let ico_path = out_dir.join("netramp.ico");
    let manifest_path = out_dir.join("app.manifest");
    let rc_path = out_dir.join("app.rc");
    let res_path = out_dir.join("app.res");

    fs::write(&ico_path, build_ico_bytes()).expect("write netramp.ico failed");
    fs::write(&manifest_path, MANIFEST_XML).expect("write app.manifest failed");
    fs::write(
        &rc_path,
        "1 ICON \"netramp.ico\"\r\n1 24 \"app.manifest\"\r\n",
    )
    .expect("write app.rc failed");

    let rc_exe = find_rc_exe().expect("Windows SDK rc.exe not found");
    let status = Command::new(&rc_exe)
        .current_dir(&out_dir)
        .args(["/nologo", "/fo", "app.res", "app.rc"])
        .status()
        .expect("failed to execute rc.exe");
    assert!(status.success(), "rc.exe failed with status {status}");

    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bin=NetRampApp=/MANIFEST:NO");
    }
    println!(
        "cargo:rustc-link-arg-bin=NetRampApp={}",
        res_path.display()
    );
}

const MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="amd64" name="NetRamp.App" type="win32"/>
  <description>NetRamp Upload Ramp Meter</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#;

fn parse_sdk_version(p: &Path) -> Vec<u32> {
    p.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.split('.').filter_map(|x| x.parse::<u32>().ok()).collect())
        .unwrap_or_default()
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(sdk_dir) = env::var("WindowsSdkDir") {
        let sdk_ver = env::var("WindowsSDKVersion").unwrap_or_default();
        let trimmed = sdk_ver.trim_end_matches(|c| c == '\\' || c == '/');
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(&sdk_dir)
                .join("bin")
                .join(trimmed)
                .join("x64")
                .join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = fs::read_dir(kits_bin)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort_by_key(|p| parse_sdk_version(p));
    for ver in versions.into_iter().rev() {
        let candidate = ver.join("x64").join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if Command::new("rc.exe").arg("/?").output().is_ok_and(|o| !o.stdout.is_empty() || !o.stderr.is_empty()) {
        return Some(PathBuf::from("rc.exe"));
    }
    None
}

fn build_ico_bytes() -> Vec<u8> {
    let size: u32 = 32;
    let pixel_bytes = (size * size * 4) as usize;
    let mask_row = ((size + 31) / 32) * 4;
    let mask_bytes = (mask_row * size) as usize;
    let dib_size = 40 + pixel_bytes + mask_bytes;

    let mut out = Vec::with_capacity(6 + 16 + dib_size);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());

    out.push(size as u8);
    out.push(size as u8);
    out.push(0);
    out.push(0);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&(dib_size as u32).to_le_bytes());
    out.extend_from_slice(&22u32.to_le_bytes());

    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(size as i32).to_le_bytes());
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&((pixel_bytes + mask_bytes) as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let s = size as i32;
    for row in (0..s).rev() {
        for x in 0..s {
            let y = row;
            let dx = if x < 6 { 6 - x } else if x > 25 { x - 25 } else { 0 };
            let dy = if y < 6 { 6 - y } else if y > 25 { y - 25 } else { 0 };
            if dx * dx + dy * dy > 36 {
                out.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }
            let (mut r, mut g, mut b) = (0x0fu8, 0x17u8, 0x2au8);
            if x == 1 || x == 30 || y == 1 || y == 30 || (dx * dx + dy * dy) >= 24 {
                r = 0x33;
                g = 0x41;
                b = 0x55;
            }
            if (6..=10).contains(&x) && (17..=24).contains(&y) {
                r = 0x38;
                g = 0xbd;
                b = 0xf8;
            } else if (13..=17).contains(&x) && (12..=24).contains(&y) {
                r = 0xf5;
                g = 0x9e;
                b = 0x0b;
            } else if (20..=24).contains(&x) && (8..=24).contains(&y) {
                r = 0x10;
                g = 0xb9;
                b = 0x81;
            }
            let cdx = x - 25;
            let cdy = y - 7;
            if cdx * cdx + cdy * cdy <= 16 {
                r = 0x10;
                g = 0xb9;
                b = 0x81;
            }
            out.extend_from_slice(&[b, g, r, 255]);
        }
    }
    out.resize(out.len() + mask_bytes, 0);
    out
}
