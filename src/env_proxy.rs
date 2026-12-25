use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::net_util::wide;

const HKEY_CURRENT_USER: isize = -2147483647;
const KEY_READ: u32 = 0x20019;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const ERROR_SUCCESS: i32 = 0;
const HWND_BROADCAST: isize = 0xffff;
const WM_SETTINGCHANGE: u32 = 0x001a;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const ENV_VARS: [&str; 4] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];
const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12";

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> i32;
    fn RegQueryValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        reserved: u32,
        dw_type: u32,
        lp_data: *const u8,
        cb_data: u32,
    ) -> i32;
    fn RegDeleteValueW(h_key: isize, lp_value_name: *const u16) -> i32;
    fn RegCloseKey(h_key: isize) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn SendMessageTimeoutW(
        h_wnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
        fu_flags: u32,
        u_timeout: u32,
        lpdw_result: *mut usize,
    ) -> isize;
}

struct EnvBackup {
    values: Vec<(String, Option<String>)>,
}

pub struct EnvProxyManager {
    proxy_url: String,
    mounted: AtomicBool,
    backup: Mutex<Option<EnvBackup>>,
    backup_file: PathBuf,
}

impl EnvProxyManager {
    pub fn new(proxy_url: String) -> Self {
        let backup_file = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
            .join("proxy_backup.tsv");
        Self {
            proxy_url,
            mounted: AtomicBool::new(false),
            backup: Mutex::new(None),
            backup_file,
        }
    }

    pub fn is_mounted(&self) -> bool {
        self.mounted.load(Ordering::Relaxed)
    }

    pub fn mount(&self) -> Result<(), String> {
        let mut guard = self.backup.lock().unwrap();
        if guard.is_none() {
            let mut saved = Vec::new();
            let already_ours = read_env_var("HTTPS_PROXY")
                .map(|v| v == self.proxy_url)
                .unwrap_or(false);
            if already_ours && self.backup_file.exists() {
                saved = load_backup_file(&self.backup_file);
            } else {
                for name in ENV_VARS {
                    let cur = read_env_var(name);
                    let cleaned = match cur {
                        Some(v) if v == self.proxy_url => None,
                        other => other,
                    };
                    saved.push((name.to_string(), cleaned));
                }
                let _ = save_backup_file(&self.backup_file, &saved);
            }
            *guard = Some(EnvBackup { values: saved });
        }
        write_env_var("HTTP_PROXY", Some(&self.proxy_url))?;
        write_env_var("HTTPS_PROXY", Some(&self.proxy_url))?;
        write_env_var("ALL_PROXY", Some(&self.proxy_url))?;
        write_env_var("NO_PROXY", Some(DEFAULT_NO_PROXY))?;
        broadcast_env_change();
        self.mounted.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn unmount(&self) -> Result<(), String> {
        let mut guard = self.backup.lock().unwrap();
        let saved = guard
            .take()
            .map(|b| b.values)
            .unwrap_or_else(|| load_backup_file(&self.backup_file));
        if saved.is_empty() {
            for name in ENV_VARS {
                if read_env_var(name).as_deref() == Some(self.proxy_url.as_str())
                    || name == "NO_PROXY"
                        && read_env_var(name).as_deref() == Some(DEFAULT_NO_PROXY)
                {
                    let _ = write_env_var(name, None);
                }
            }
        } else {
            for (name, val) in saved {
                let _ = write_env_var(&name, val.as_deref());
            }
        }
        let _ = fs::remove_file(&self.backup_file);
        broadcast_env_change();
        self.mounted.store(false, Ordering::Relaxed);
        Ok(())
    }

    pub fn force_clear_stale(&self) {
        if self.is_mounted() {
            let _ = self.unmount();
        }
    }
}

fn read_env_var(name: &str) -> Option<String> {
    let subkey = wide("Environment");
    let mut hkey: isize = 0;
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let val_name = wide(name);
    let mut ty: u32 = 0;
    let mut byte_len: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS || (ty != REG_SZ && ty != REG_EXPAND_SZ) || byte_len == 0 {
        unsafe { RegCloseKey(hkey) };
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr(),
            &mut byte_len,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let u16_len = (byte_len as usize) / 2;
    let mut words = Vec::with_capacity(u16_len);
    for i in 0..u16_len {
        let w = u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]);
        if w == 0 {
            break;
        }
        words.push(w);
    }
    Some(String::from_utf16_lossy(&words))
}

fn write_env_var(name: &str, value: Option<&str>) -> Result<(), String> {
    let subkey = wide("Environment");
    let mut hkey: isize = 0;
    let rc =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW failed: {rc}"));
    }
    let val_name = wide(name);
    let op_rc = match value {
        Some(v) => {
            let w = wide(v);
            let bytes = unsafe {
                std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2)
            };
            unsafe {
                RegSetValueExW(
                    hkey,
                    val_name.as_ptr(),
                    0,
                    REG_SZ,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                )
            }
        }
        None => {
            let rc = unsafe { RegDeleteValueW(hkey, val_name.as_ptr()) };
            if rc == 2 {
                ERROR_SUCCESS
            } else {
                rc
            }
        }
    };
    unsafe { RegCloseKey(hkey) };
    if op_rc != ERROR_SUCCESS {
        return Err(format!("registry update {name} failed: {op_rc}"));
    }
    Ok(())
}

fn broadcast_env_change() {
    let env_name = wide("Environment");
    let mut result: usize = 0;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_name.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            400,
            &mut result,
        );
    }
}

fn save_backup_file(path: &PathBuf, saved: &[(String, Option<String>)]) -> std::io::Result<()> {
    let mut out = String::new();
    for (k, v) in saved {
        match v {
            Some(val) => out.push_str(&format!("{k}\t1\t{val}\n")),
            None => out.push_str(&format!("{k}\t0\t\n")),
        }
    }
    fs::write(path, out)
}

fn load_backup_file(path: &PathBuf) -> Vec<(String, Option<String>)> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(3, '\t');
        let Some(k) = parts.next() else { continue };
        let Some(flag) = parts.next() else { continue };
        let val = parts.next().unwrap_or("");
        if flag == "1" {
            out.push((k.to_string(), Some(val.to_string())));
        } else {
            out.push((k.to_string(), None));
        }
    }
    out
}
