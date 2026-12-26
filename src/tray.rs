use crate::net_util::wide;

pub const WM_TRAY_CALLBACK: u32 = 0x8000 + 1;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_CONTEXTMENU: u32 = 0x007b;

pub const ID_MENU_SHOW: usize = 1001;
pub const ID_MENU_TOGGLE_PAUSE: usize = 1002;
pub const ID_MENU_TOGGLE_ENV: usize = 1003;
pub const ID_MENU_EXIT: usize = 1004;
pub const ID_MENU_RATE_600: usize = 1101;
pub const ID_MENU_RATE_1200: usize = 1102;
pub const ID_MENU_RATE_1800: usize = 1103;
pub const ID_MENU_RATE_2200: usize = 1104;
pub const ID_MENU_RATE_2500: usize = 1105;
pub const ID_MENU_RATE_UNLIM: usize = 1106;

const NIM_ADD: u32 = 0;
const NIM_MODIFY: u32 = 1;
const NIM_DELETE: u32 = 2;
const NIF_MESSAGE: u32 = 0x0001;
const NIF_ICON: u32 = 0x0002;
const NIF_TIP: u32 = 0x0004;

const MF_STRING: u32 = 0x0000;
const MF_CHECKED: u32 = 0x0008;
const MF_SEPARATOR: u32 = 0x0800;
const TPM_BOTTOMALIGN: u32 = 0x0020;
const TPM_RIGHTALIGN: u32 = 0x0008;
const TPM_LEFTBUTTON: u32 = 0x0000;

#[repr(C)]
struct NotifyIconDataW {
    cb_size: u32,
    h_wnd: isize,
    u_id: u32,
    u_flags: u32,
    u_callback_message: u32,
    h_icon: isize,
    sz_tip: [u16; 128],
    dw_state: u32,
    dw_state_mask: u32,
    sz_info: [u16; 256],
    u_timeout_or_version: u32,
    sz_info_title: [u16; 64],
    dw_info_flags: u32,
    guid_item: [u8; 16],
    h_balloon_icon: isize,
}

#[repr(C)]
struct BitmapInfoHeader {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    bmi_header: BitmapInfoHeader,
    bmi_colors: [u32; 1],
}

#[repr(C)]
struct IconInfo {
    f_icon: i32,
    x_hotspot: u32,
    y_hotspot: u32,
    hbm_mask: isize,
    hbm_color: isize,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateDIBSection(
        hdc: isize,
        pbmi: *const BitmapInfo,
        usage: u32,
        ppv_bits: *mut *mut u8,
        h_section: isize,
        offset: u32,
    ) -> isize;
    fn CreateBitmap(
        n_width: i32,
        n_height: i32,
        n_planes: u32,
        n_bit_count: u32,
        lp_bits: *const u8,
    ) -> isize;
    fn DeleteObject(ho: isize) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn CreateIconIndirect(piconinfo: *const IconInfo) -> isize;
    fn DestroyIcon(h_icon: isize) -> i32;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(
        h_menu: isize,
        u_flags: u32,
        u_id_new_item: usize,
        lp_new_item: *const u16,
    ) -> i32;
    fn TrackPopupMenu(
        h_menu: isize,
        u_flags: u32,
        x: i32,
        y: i32,
        n_reserved: i32,
        h_wnd: isize,
        prc_rect: *const u8,
    ) -> i32;
    fn DestroyMenu(h_menu: isize) -> i32;
    fn GetCursorPos(lp_point: *mut Point) -> i32;
    fn SetForegroundWindow(h_wnd: isize) -> i32;
    fn PostMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
}

pub struct TrayUpdate(NotifyIconDataW);

impl TrayUpdate {
    pub fn send(self) -> bool {
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &self.0) != 0 }
    }
}

pub struct TrayIcon {
    hwnd: isize,
    active_icon: isize,
    paused_icon: isize,
    added: bool,
}

impl TrayIcon {
    pub fn new(hwnd: isize, tooltip: &str) -> Self {
        let active_icon = create_ramp_icon(false);
        let paused_icon = create_ramp_icon(true);
        let mut tray = Self {
            hwnd,
            active_icon,
            paused_icon,
            added: false,
        };
        if active_icon != 0 {
            let nid = tray.build_nid(active_icon, tooltip);
            let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
            tray.added = ok != 0;
        }
        tray
    }

    pub fn icon_handle(&self) -> isize {
        self.active_icon
    }

    pub fn is_added(&self) -> bool {
        self.added
    }

    pub fn re_add(&mut self, paused: bool, tooltip: &str) -> bool {
        let icon = if paused && self.paused_icon != 0 {
            self.paused_icon
        } else {
            self.active_icon
        };
        if icon == 0 {
            self.added = false;
            return false;
        }
        let nid = self.build_nid(icon, tooltip);
        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
        self.added = ok != 0;
        self.added
    }

    pub fn prepare_update(&self, paused: bool, tooltip: &str) -> Option<TrayUpdate> {
        if !self.added {
            return None;
        }
        let icon = if paused {
            self.paused_icon
        } else {
            self.active_icon
        };
        if icon == 0 {
            return None;
        }
        Some(TrayUpdate(self.build_nid(icon, tooltip)))
    }

    fn build_nid(&self, icon: isize, tooltip: &str) -> NotifyIconDataW {
        let mut sz_tip = [0u16; 128];
        let mut pos = 0usize;
        for ch in tooltip.chars() {
            if ch == '\0' {
                continue;
            }
            let needed = ch.len_utf16();
            if pos + needed > 127 {
                break;
            }
            ch.encode_utf16(&mut sz_tip[pos..pos + needed]);
            pos += needed;
        }
        NotifyIconDataW {
            cb_size: std::mem::size_of::<NotifyIconDataW>() as u32,
            h_wnd: self.hwnd,
            u_id: 1,
            u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            u_callback_message: WM_TRAY_CALLBACK,
            h_icon: icon,
            sz_tip,
            dw_state: 0,
            dw_state_mask: 0,
            sz_info: [0; 256],
            u_timeout_or_version: 0,
            sz_info_title: [0; 64],
            dw_info_flags: 0,
            guid_item: [0; 16],
            h_balloon_icon: 0,
        }
    }
}

impl Drop for TrayIcon {
    fn drop(&mut self) {
        if self.added {
            let nid = self.build_nid(self.active_icon, "");
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
            self.added = false;
        }
        unsafe {
            if self.active_icon != 0 {
                DestroyIcon(self.active_icon);
            }
            if self.paused_icon != 0 {
                DestroyIcon(self.paused_icon);
            }
        }
    }
}

pub fn show_context_menu(
    hwnd: isize,
    paused: bool,
    is_windivert: bool,
    env_mounted: bool,
    current_kbps: u64,
) {
    let menu = unsafe { CreatePopupMenu() };
    if menu == 0 {
        return;
    }
    append_item(menu, MF_STRING, ID_MENU_SHOW, "顯示視窗");
    unsafe {
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    }
    append_item(
        menu,
        MF_STRING,
        ID_MENU_TOGGLE_PAUSE,
        if paused { "恢復限速" } else { "暫停限速" },
    );
    for (id, kbps, label) in [
        (ID_MENU_RATE_600, 600u64, "上限 0.6 Mbps"),
        (ID_MENU_RATE_1200, 1200, "上限 1.2 Mbps"),
        (ID_MENU_RATE_1800, 1800, "上限 1.8 Mbps"),
        (ID_MENU_RATE_2200, 2200, "上限 2.2 Mbps"),
        (ID_MENU_RATE_2500, 2500, "上限 2.5 Mbps"),
        (ID_MENU_RATE_UNLIM, 0, "不限速"),
    ] {
        let flags = if current_kbps == kbps {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        append_item(menu, flags, id, label);
    }
    if !is_windivert {
        unsafe {
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        }
        append_item(
            menu,
            if env_mounted {
                MF_STRING | MF_CHECKED
            } else {
                MF_STRING
            },
            ID_MENU_TOGGLE_ENV,
            if env_mounted {
                "解除系統代理"
            } else {
                "掛載系統代理"
            },
        );
    }
    unsafe {
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    }
    append_item(
        menu,
        MF_STRING,
        ID_MENU_EXIT,
        if is_windivert {
            "結束"
        } else {
            "結束並恢復直連"
        },
    );

    let mut pt = Point { x: 0, y: 0 };
    if unsafe { GetCursorPos(&mut pt) } == 0 {
        unsafe { DestroyMenu(menu) };
        return;
    }
    unsafe {
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            menu,
            TPM_RIGHTALIGN | TPM_BOTTOMALIGN | TPM_LEFTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        PostMessageW(hwnd, 0, 0, 0);
        DestroyMenu(menu);
    }
}

fn append_item(menu: isize, flags: u32, id: usize, text: &str) {
    let w = wide(text);
    unsafe {
        AppendMenuW(menu, flags, id, w.as_ptr());
    }
}

pub fn create_ramp_icon(paused: bool) -> isize {
    let size: i32 = 32;
    let bmi = BitmapInfo {
        bmi_header: BitmapInfoHeader {
            bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
            bi_width: size,
            bi_height: -size,
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0,
            bi_size_image: 0,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        },
        bmi_colors: [0],
    };
    let mut bits: *mut u8 = std::ptr::null_mut();
    let hbm_color = unsafe { CreateDIBSection(0, &bmi, 0, &mut bits, 0, 0) };
    if hbm_color == 0 || bits.is_null() {
        if hbm_color != 0 {
            unsafe { DeleteObject(hbm_color) };
        }
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts_mut(bits, (size * size * 4) as usize) };
    let dot_color = if paused {
        (0xf5u8, 0x9eu8, 0x0bu8)
    } else {
        (0x10u8, 0xb9u8, 0x81u8)
    };
    for y in 0..size {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            let dx = if x < 6 { 6 - x } else if x > 25 { x - 25 } else { 0 };
            let dy = if y < 6 { 6 - y } else if y > 25 { y - 25 } else { 0 };
            let in_bg = (dx * dx + dy * dy) <= 36;
            if !in_bg {
                slice[idx] = 0;
                slice[idx + 1] = 0;
                slice[idx + 2] = 0;
                slice[idx + 3] = 0;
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
                r = dot_color.0;
                g = dot_color.1;
                b = dot_color.2;
            }
            slice[idx] = b;
            slice[idx + 1] = g;
            slice[idx + 2] = r;
            slice[idx + 3] = 255;
        }
    }
    let mask_bytes = vec![0u8; ((size * size) / 8) as usize];
    let hbm_mask = unsafe { CreateBitmap(size, size, 1, 1, mask_bytes.as_ptr()) };
    if hbm_mask == 0 {
        unsafe { DeleteObject(hbm_color) };
        return 0;
    }
    let info = IconInfo {
        f_icon: 1,
        x_hotspot: 0,
        y_hotspot: 0,
        hbm_mask,
        hbm_color,
    };
    let hicon = unsafe { CreateIconIndirect(&info) };
    unsafe {
        DeleteObject(hbm_mask);
        DeleteObject(hbm_color);
    }
    hicon
}
