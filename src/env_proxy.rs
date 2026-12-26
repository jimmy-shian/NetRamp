use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread;

use crate::net_util::{lock_unpoison, wide};

const HKEY_CURRENT_USER: isize = -2147483647;
const KEY_READ: u32 = 0x20019;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_MORE_DATA: i32 = 234;
const HWND_BROADCAST: isize = 0xffff;
const WM_SETTINGCHANGE: u32 = 0x001a;
const SMTO_ABORTIFHUNG: u32 = 0x0002;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0001;
const MOVEFILE_WRITE_THROUGH: u32 = 0x0008;
const ENV_VARS: [&str; 4] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];
const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12";

#[link(name = "kernel32")]
extern "system" {
    fn MoveFileExW(existing: *const u16, new_file: *const u16, flags: u32) -> i32;
}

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

struct EnvBackupEntry {
    name: String,
    value: Option<(u32, String)>,
}

struct EnvBackup {
    owner_url: String,
    values: Vec<EnvBackupEntry>,
}

pub struct EnvProxyManager {
    proxy_url: String,
    mounted: AtomicBool,
    backup: Mutex<Option<EnvBackup>>,
    backup_file: PathBuf,
}

impl EnvProxyManager {
    pub fn new(proxy_url: String) -> Self {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("NetRamp"))
            .unwrap_or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                    .unwrap_or_else(|| PathBuf::from("."))
            });
        let backup_file = base.join("proxy_backup.tsv");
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
        {
            let mut guard = lock_unpoison(&self.backup);
            let saved = if let Some(existing) = guard.as_ref() {
                existing.values.iter().map(|e| EnvBackupEntry {
                    name: e.name.clone(),
                    value: e.value.clone(),
                }).collect()
            } else {
                let loaded = load_backup_file(&self.backup_file).ok().flatten();
                let current_https = read_env_var("HTTPS_PROXY")?.map(|(_, v)| v);
                if let Some(b) = loaded {
                    if b.owner_url == self.proxy_url || current_https.as_deref() == Some(b.owner_url.as_str()) {
                        b.values
                    } else {
                        capture_env_values(&self.proxy_url)?
                    }
                } else {
                    capture_env_values(&self.proxy_url)?
                }
            };
            let new_backup = EnvBackup {
                owner_url: self.proxy_url.clone(),
                values: saved,
            };
            save_backup_file(&self.backup_file, &new_backup)
                .map_err(|e| format!("save backup failed: {e}"))?;
            let desired = [
                ("HTTP_PROXY", self.proxy_url.as_str()),
                ("HTTPS_PROXY", self.proxy_url.as_str()),
                ("ALL_PROXY", self.proxy_url.as_str()),
                ("NO_PROXY", DEFAULT_NO_PROXY),
            ];
            let mut written: Vec<&str> = Vec::with_capacity(4);
            for (name, val) in desired {
                if let Err(err) = write_env_var(name, Some((REG_SZ, val))) {
                    for prev in written.into_iter().rev() {
                        if let Some(orig) = new_backup.values.iter().find(|e| e.name == prev) {
                            let _ = write_env_var(
                                &orig.name,
                                orig.value.as_ref().map(|(ty, s)| (*ty, s.as_str())),
                            );
                        }
                    }
                    let _ = fs::remove_file(&self.backup_file);
                    return Err(err);
                }
                written.push(name);
            }
            *guard = Some(new_backup);
            self.mounted.store(true, Ordering::Relaxed);
        }
        spawn_broadcast_env_change();
        Ok(())
    }

    pub fn unmount(&self) -> Result<(), String> {
        self.unmount_inner(true)
    }

    fn unmount_inner(&self, broadcast: bool) -> Result<(), String> {
        let changed = {
            let mut guard = lock_unpoison(&self.backup);
            let backup_opt = if let Some(mem) = guard.as_ref() {
                Some(EnvBackup {
                    owner_url: mem.owner_url.clone(),
                    values: mem
                        .values
                        .iter()
                        .map(|e| EnvBackupEntry {
                            name: e.name.clone(),
                            value: e.value.clone(),
                        })
                        .collect(),
                })
            } else {
                load_backup_file(&self.backup_file)?
            };
            let mut first_err: Option<String> = None;
            let mut did_change = false;
            match backup_opt {
                Some(backup) => {
                    if !backup.owner_url.is_empty() && backup.owner_url != self.proxy_url {
                        return Err("proxy backup belongs to another instance".to_string());
                    }
                    for entry in &backup.values {
                        if let Err(err) = write_env_var(
                            &entry.name,
                            entry.value.as_ref().map(|(ty, s)| (*ty, s.as_str())),
                        ) {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        } else {
                            did_change = true;
                        }
                    }
                    if let Some(err) = first_err {
                        return Err(err);
                    }
                    if self.backup_file.exists() {
                        if let Err(err) = fs::remove_file(&self.backup_file) {
                            return Err(format!("remove backup failed: {err}"));
                        }
                    }
                    guard.take();
                    self.mounted.store(false, Ordering::Relaxed);
                }
                None => {
                    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
                        match read_env_var(name) {
                            Ok(Some((_, v))) if v == self.proxy_url => {
                                if let Err(err) = write_env_var(name, None) {
                                    if first_err.is_none() {
                                        first_err = Some(err);
                                    }
                                } else {
                                    did_change = true;
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                if first_err.is_none() {
                                    first_err = Some(err);
                                }
                            }
                        }
                    }
                    if let Some(err) = first_err {
                        return Err(err);
                    }
                    self.mounted.store(false, Ordering::Relaxed);
                }
            }
            did_change
        };
        if broadcast && changed {
            spawn_broadcast_env_change();
        }
        Ok(())
    }

    pub fn force_clear_stale(&self) {
        if self.is_mounted() {
            let _ = self.unmount_inner(true);
        }
    }

    pub fn force_clear_stale_no_broadcast(&self) {
        if self.is_mounted() {
            let _ = self.unmount_inner(false);
        }
    }
}

impl Drop for EnvProxyManager {
    fn drop(&mut self) {
        self.force_clear_stale_no_broadcast();
    }
}

fn capture_env_values(proxy_url: &str) -> Result<Vec<EnvBackupEntry>, String> {
    let mut saved = Vec::with_capacity(ENV_VARS.len());
    for name in ENV_VARS {
        let cur = read_env_var(name)?;
        let cleaned = match cur {
            Some((_, ref v)) if v == proxy_url => None,
            other => other,
        };
        saved.push(EnvBackupEntry {
            name: name.to_string(),
            value: cleaned,
        });
    }
    Ok(saved)
}

fn read_env_var(name: &str) -> Result<Option<(u32, String)>, String> {
    let subkey = wide("Environment");
    let mut hkey: isize = 0;
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW read {name} failed: {rc}"));
    }
    let res = read_env_var_from_key(hkey, name);
    unsafe { RegCloseKey(hkey) };
    res
}

fn read_env_var_from_key(hkey: isize, name: &str) -> Result<Option<(u32, String)>, String> {
    let val_name = wide(name);
    for _ in 0..4 {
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
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("RegQueryValueExW size {name} failed: {rc}"));
        }
        if ty != REG_SZ && ty != REG_EXPAND_SZ {
            return Err(format!("unexpected registry type {ty} for {name}"));
        }
        if byte_len == 0 {
            return Ok(Some((ty, String::new())));
        }
        if byte_len % 2 != 0 {
            return Err(format!("corrupt odd byte_len for {name}"));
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
        if rc == ERROR_MORE_DATA {
            continue;
        }
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("RegQueryValueExW read {name} failed: {rc}"));
        }
        if byte_len % 2 != 0 || (byte_len as usize) > buf.len() {
            return Err(format!("corrupt byte_len for {name}"));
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
        return Ok(Some((ty, String::from_utf16_lossy(&words))));
    }
    Err(format!("RegQueryValueExW retry exhausted for {name}"))
}

fn write_env_var(name: &str, value: Option<(u32, &str)>) -> Result<(), String> {
    let subkey = wide("Environment");
    let mut hkey: isize = 0;
    let rc =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW failed: {rc}"));
    }
    let val_name = wide(name);
    let op_rc = match value {
        Some((ty, v)) => {
            let reg_ty = if ty == REG_EXPAND_SZ {
                REG_EXPAND_SZ
            } else {
                REG_SZ
            };
            let w = wide(v);
            let bytes =
                unsafe { std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2) };
            unsafe {
                RegSetValueExW(
                    hkey,
                    val_name.as_ptr(),
                    0,
                    reg_ty,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                )
            }
        }
        None => {
            let rc = unsafe { RegDeleteValueW(hkey, val_name.as_ptr()) };
            if rc == ERROR_FILE_NOT_FOUND {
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

fn spawn_broadcast_env_change() {
    let _ = thread::Builder::new()
        .name("netramp-env-broadcast".to_string())
        .spawn(|| {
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
        });
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = from_hex(bytes[i]).ok_or_else(|| "invalid hex".to_string())?;
        let lo = from_hex(bytes[i + 1]).ok_or_else(|| "invalid hex".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_backup(backup: &EnvBackup) -> String {
    let mut out = String::new();
    out.push_str(&format!("OWNER\t{}\n", hex_encode(backup.owner_url.as_bytes())));
    for entry in &backup.values {
        match &entry.value {
            Some((ty, val)) => out.push_str(&format!(
                "{}\t{ty}\t1\t{}\n",
                entry.name,
                hex_encode(val.as_bytes())
            )),
            None => out.push_str(&format!("{}\t{REG_SZ}\t0\t\n", entry.name)),
        }
    }
    out
}

fn decode_backup(text: &str) -> Result<EnvBackup, String> {
    let mut owner_url = String::new();
    let mut values = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(hex) = line.strip_prefix("OWNER\t") {
            let bytes = hex_decode(hex)?;
            owner_url = String::from_utf8(bytes).map_err(|_| "invalid owner utf8".to_string())?;
            continue;
        }
        let mut parts = line.splitn(4, '\t');
        let k = parts.next().ok_or_else(|| "missing key".to_string())?;
        if !ENV_VARS.contains(&k) {
            return Err(format!("unexpected backup key: {k}"));
        }
        let ty_str = parts.next().ok_or_else(|| "missing type".to_string())?;
        let flag = parts.next().ok_or_else(|| "missing flag".to_string())?;
        let hex = parts.next().ok_or_else(|| "missing value".to_string())?;
        let ty = ty_str.parse::<u32>().map_err(|_| "invalid type".to_string())?;
        if ty != REG_SZ && ty != REG_EXPAND_SZ {
            return Err(format!("unsupported backup type: {ty}"));
        }
        match flag {
            "1" => {
                let bytes = hex_decode(hex)?;
                let val = String::from_utf8(bytes).map_err(|_| "invalid value utf8".to_string())?;
                values.push(EnvBackupEntry {
                    name: k.to_string(),
                    value: Some((ty, val)),
                });
            }
            "0" => values.push(EnvBackupEntry {
                name: k.to_string(),
                value: None,
            }),
            _ => return Err(format!("invalid backup flag: {flag}")),
        }
    }
    if values.is_empty() {
        return Err("empty backup file".to_string());
    }
    Ok(EnvBackup { owner_url, values })
}

fn save_backup_file(path: &Path, backup: &EnvBackup) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension(format!("tsv.{}.tmp", std::process::id()));
    let payload = encode_backup(backup);
    {
        let mut f = fs::File::create(&tmp)?;
        use std::io::Write;
        f.write_all(payload.as_bytes())?;
        f.sync_all()?;
    }
    let src_w = wide(&tmp.to_string_lossy());
    let dst_w = wide(&path.to_string_lossy());
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn load_backup_file(path: &Path) -> Result<Option<EnvBackup>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(path).map_err(|e| format!("read backup failed: {e}"))?;
    decode_backup(&text).map(Some)
}

#[cfg(test)]
pub(crate) fn test_backup_roundtrip() {
    let sample = EnvBackup {
        owner_url: "http://127.0.0.1:18888".to_string(),
        values: vec![
            EnvBackupEntry {
                name: "HTTP_PROXY".to_string(),
                value: Some((REG_EXPAND_SZ, "%MY_PROXY%\tline\n2".to_string())),
            },
            EnvBackupEntry {
                name: "HTTPS_PROXY".to_string(),
                value: None,
            },
        ],
    };
    let encoded = encode_backup(&sample);
    let decoded = decode_backup(&encoded).unwrap();
    assert_eq!(decoded.owner_url, "http://127.0.0.1:18888");
    assert_eq!(decoded.values.len(), 2);
    assert_eq!(
        decoded.values[0].value.as_ref().unwrap(),
        &(REG_EXPAND_SZ, "%MY_PROXY%\tline\n2".to_string())
    );
    assert!(decoded.values[1].value.is_none());
    assert!(decode_backup("EVIL\t1\t0\t\n").is_err());
}
