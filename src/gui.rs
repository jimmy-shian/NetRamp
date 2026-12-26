use std::cell::RefCell;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use crate::config::RunMode;
use crate::control::signal_shutdown;
use crate::net_util::{format_bytes, format_rate_bps, wide};
use crate::proc_lookup::AiGroup;
use crate::proxy::ProxyContext;
use crate::stats::{StatsSnapshot, FREQ_HISTORY_LEN};
use crate::tray::{
    show_context_menu, TrayIcon, ID_MENU_EXIT, ID_MENU_RATE_1200, ID_MENU_RATE_1800,
    ID_MENU_RATE_2200, ID_MENU_RATE_2500, ID_MENU_RATE_600, ID_MENU_RATE_UNLIM, ID_MENU_SHOW,
    ID_MENU_TOGGLE_ENV, ID_MENU_TOGGLE_PAUSE, WM_CONTEXTMENU, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_RBUTTONUP, WM_TRAY_CALLBACK,
};

pub const WINDOW_CLASS: &str = "NetRampDashboardClass";
pub const WM_APP_SHOW: u32 = 0x8000 + 2;
static TASKBAR_CREATED_MSG: AtomicU32 = AtomicU32::new(0);

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000f;
const WM_CLOSE: u32 = 0x0010;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_ENDSESSION: u32 = 0x0016;
const WM_SETCURSOR: u32 = 0x0020;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_SETICON: u32 = 0x0080;
const WM_COMMAND: u32 = 0x0111;
const WM_TIMER: u32 = 0x0113;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_MOUSELEAVE: u32 = 0x02a3;
const WM_DPICHANGED: u32 = 0x02e0;
const MSGFLT_ALLOW: u32 = 1;

const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;
const CW_USEDEFAULT: i32 = -2147483648;
const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const IDC_ARROW: usize = 32512;
const IDC_HAND: usize = 32649;
const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;
const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const TME_LEAVE: u32 = 0x0000_0002;
const TRANSPARENT_BK: i32 = 1;
const SRCCOPY: u32 = 0x00cc_0020;
const PS_SOLID: i32 = 0;
const PS_DOT: i32 = 2;
const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;
const DT_SINGLELINE: u32 = 0x0020;
const DT_END_ELLIPSIS: u32 = 0x8000;
const FW_NORMAL: i32 = 400;
const FW_SEMIBOLD: i32 = 600;
const FW_BOLD: i32 = 700;
const CLEARTYPE_QUALITY: u32 = 5;
const TIMER_REFRESH_ID: usize = 1;
const TIMER_REFRESH_MS: u32 = 500;
const HTCLIENT: isize = 1;

const C_BG: u32 = rgb(15, 23, 42);
const C_CARD: u32 = rgb(24, 34, 54);
const C_CARD_ALT: u32 = rgb(30, 41, 59);
const C_BORDER: u32 = rgb(51, 65, 85);
const C_GRID: u32 = rgb(38, 51, 71);
const C_TEXT: u32 = rgb(241, 245, 249);
const C_MUTED: u32 = rgb(148, 163, 184);
const C_DIM: u32 = rgb(100, 116, 139);
const C_AGY: u32 = rgb(56, 189, 248);
const C_CLAUDE: u32 = rgb(245, 158, 11);
const C_CODEX: u32 = rgb(16, 185, 129);
const C_OTHER: u32 = rgb(148, 163, 184);
const C_TOTAL: u32 = rgb(226, 232, 240);
const C_CAP: u32 = rgb(244, 63, 94);
const C_GREEN: u32 = rgb(16, 185, 129);
const C_BTN: u32 = rgb(36, 49, 71);
const C_BTN_HOVER: u32 = rgb(51, 68, 96);
const C_BTN_ACTIVE: u32 = rgb(14, 116, 144);
const C_BTN_WARN: u32 = rgb(180, 83, 9);

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

fn group_color(g: AiGroup) -> u32 {
    match g {
        AiGroup::Agy => C_AGY,
        AiGroup::Claude => C_CLAUDE,
        AiGroup::Codex => C_CODEX,
        AiGroup::Other => C_OTHER,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ButtonAction {
    TogglePause,
    ToggleEnv,
    HideToTray,
    SetRate(u64),
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl Rect {
    fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            left: x,
            top: y,
            right: x + w,
            bottom: y + h,
        }
    }

    fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }
}

#[derive(Clone, Copy)]
struct HitButton {
    rect: Rect,
    action: ButtonAction,
}

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: extern "system" fn(isize, u32, usize, isize) -> isize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: isize,
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: isize,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct MinMaxInfo {
    pt_reserved: Point,
    pt_max_size: Point,
    pt_max_position: Point,
    pt_min_track_size: Point,
    pt_max_track_size: Point,
}

#[repr(C)]
struct TrackMouseEventData {
    cb_size: u32,
    dw_flags: u32,
    hwnd_track: isize,
    dw_hover_time: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
}

#[link(name = "dwmapi")]
extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: isize,
        dw_attribute: u32,
        pv_attribute: *const u8,
        cb_attribute: u32,
    ) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    fn GetDpiForWindow(hwnd: isize) -> u32;
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: isize,
        h_menu: isize,
        h_instance: isize,
        lp_param: isize,
    ) -> isize;
    fn SetWindowPos(
        hwnd: isize,
        hwnd_insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        u_flags: u32,
    ) -> i32;
    fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
    fn UpdateWindow(hwnd: isize) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn DefWindowProcW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn GetMessageW(lp_msg: *mut Msg, h_wnd: isize, w_msg_filter_min: u32, w_msg_filter_max: u32) -> i32;
    fn TranslateMessage(lp_msg: *const Msg) -> i32;
    fn DispatchMessageW(lp_msg: *const Msg) -> isize;
    fn PostQuitMessage(n_exit_code: i32);
    fn DestroyWindow(hwnd: isize) -> i32;
    fn BeginPaint(hwnd: isize, lp_paint: *mut PaintStruct) -> isize;
    fn EndPaint(hwnd: isize, lp_paint: *const PaintStruct) -> i32;
    fn InvalidateRect(hwnd: isize, lp_rect: *const Rect, b_erase: i32) -> i32;
    fn GetClientRect(hwnd: isize, lp_rect: *mut Rect) -> i32;
    fn SetTimer(hwnd: isize, n_id_event: usize, u_elapse: u32, lp_timer_func: usize) -> usize;
    fn KillTimer(hwnd: isize, u_id_event: usize) -> i32;
    fn LoadCursorW(h_instance: isize, lp_cursor_name: usize) -> isize;
    fn SetCursor(h_cursor: isize) -> isize;
    fn DrawTextW(hdc: isize, lpch_text: *const u16, cch_text: i32, lprc: *mut Rect, format: u32) -> i32;
    fn FillRect(hdc: isize, lprc: *const Rect, hbr: isize) -> i32;
    fn SendMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn TrackMouseEvent(lp_event_track: *mut TrackMouseEventData) -> i32;
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
    fn PostMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn EndMenu() -> i32;
    fn RegisterWindowMessageW(lp_string: *const u16) -> u32;
    fn IsWindowVisible(hwnd: isize) -> i32;
    fn IsIconic(hwnd: isize) -> i32;
    fn SetCapture(hwnd: isize) -> isize;
    fn ReleaseCapture() -> i32;
    fn ChangeWindowMessageFilterEx(
        hwnd: isize,
        message: u32,
        action: u32,
        p_change_filter_struct: *mut u8,
    ) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
    fn SelectObject(hdc: isize, h: isize) -> isize;
    fn DeleteObject(ho: isize) -> i32;
    fn BitBlt(
        hdc: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdc_src: isize,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn CreatePen(i_style: i32, c_width: i32, color: u32) -> isize;
    fn RoundRect(hdc: isize, left: i32, top: i32, right: i32, bottom: i32, width: i32, height: i32) -> i32;
    fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut Point) -> i32;
    fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn CreateFontW(
        c_height: i32,
        c_width: i32,
        c_escapement: i32,
        c_orientation: i32,
        c_weight: i32,
        b_italic: u32,
        b_underline: u32,
        b_strike_out: u32,
        i_char_set: u32,
        i_out_precision: u32,
        i_clip_precision: u32,
        i_quality: u32,
        i_pitch_and_family: u32,
        psz_face_name: *const u16,
    ) -> isize;
}

struct UiState {
    ctx: Arc<ProxyContext>,
    hwnd: isize,
    dpi: u32,
    tray: Option<TrayIcon>,
    buttons: Vec<HitButton>,
    hovered: Option<ButtonAction>,
    pressed: Option<ButtonAction>,
    mouse_pos: Option<(i32, i32)>,
    upload_plot: Option<Rect>,
    freq_plot: Option<Rect>,
    tracking_leave: bool,
    menu_open: bool,
    exiting: bool,
    last_env_notice: Option<String>,
    last_tip_raw: Option<(bool, u64, u64, usize)>,
    last_tip_text: Option<String>,
}

thread_local! {
    static UI: RefCell<Option<UiState>> = const { RefCell::new(None) };
}

pub fn notify_existing_instance() -> bool {
    let class_w = wide(WINDOW_CLASS);
    let hwnd = unsafe { FindWindowW(class_w.as_ptr(), std::ptr::null()) };
    if hwnd != 0 {
        unsafe {
            PostMessageW(hwnd, WM_APP_SHOW, 0, 0);
        }
        return true;
    }
    false
}

pub fn run_gui(ctx: Arc<ProxyContext>, start_hidden: bool) -> Result<(), String> {
    unsafe {
        SetProcessDpiAwarenessContext(-4);
    }
    let taskbar_w = wide("TaskbarCreated");
    let taskbar_msg = unsafe { RegisterWindowMessageW(taskbar_w.as_ptr()) };
    TASKBAR_CREATED_MSG.store(taskbar_msg, Ordering::Relaxed);
    let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let class_w = wide(WINDOW_CLASS);
    let title_w = wide("NetRamp 網路匝道");
    let wc = WndClassExW {
        cb_size: std::mem::size_of::<WndClassExW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfn_wnd_proc: wnd_proc,
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: hinstance,
        h_icon: 0,
        h_cursor: unsafe { LoadCursorW(0, IDC_ARROW) },
        hbr_background: 0,
        lpsz_menu_name: std::ptr::null(),
        lpsz_class_name: class_w.as_ptr(),
        h_icon_sm: 0,
    };
    if unsafe { RegisterClassExW(&wc) } == 0 {
        return Err("RegisterClassExW failed".to_string());
    }
    UI.with(|slot| {
        *slot.borrow_mut() = Some(UiState {
            ctx,
            hwnd: 0,
            dpi: 96,
            tray: None,
            buttons: Vec::new(),
            hovered: None,
            pressed: None,
            mouse_pos: None,
            upload_plot: None,
            freq_plot: None,
            tracking_leave: false,
            menu_open: false,
            exiting: false,
            last_env_notice: None,
            last_tip_raw: None,
            last_tip_text: None,
        });
    });
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            940,
            670,
            0,
            0,
            hinstance,
            0,
        )
    };
    if hwnd == 0 {
        UI.with(|slot| {
            *slot.borrow_mut() = None;
        });
        return Err("CreateWindowExW failed".to_string());
    }
    unsafe {
        ChangeWindowMessageFilterEx(hwnd, WM_APP_SHOW, MSGFLT_ALLOW, std::ptr::null_mut());
        if taskbar_msg != 0 {
            ChangeWindowMessageFilterEx(hwnd, taskbar_msg, MSGFLT_ALLOW, std::ptr::null_mut());
        }
        let dpi = GetDpiForWindow(hwnd);
        if dpi > 96 {
            SetWindowPos(hwnd, 0, 0, 0, scale(940, dpi), scale(670, dpi), 0x0002 | 0x0004);
        }
        let dark: i32 = 1;
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark as *const i32) as *const u8,
            4,
        );
        ShowWindow(hwnd, if start_hidden { SW_HIDE } else { SW_SHOW });
        UpdateWindow(hwnd);
    }
    let mut msg = Msg {
        hwnd: 0,
        message: 0,
        w_param: 0,
        l_param: 0,
        time: 0,
        pt_x: 0,
        pt_y: 0,
    };
    while unsafe { GetMessageW(&mut msg, 0, 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    UI.with(|slot| {
        *slot.borrow_mut() = None;
    });
    Ok(())
}

extern "system" fn wnd_proc(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize {
    let taskbar_msg = TASKBAR_CREATED_MSG.load(Ordering::Relaxed);
    if taskbar_msg != 0 && msg == taskbar_msg {
        re_add_tray();
        return 0;
    }
    match msg {
        WM_CREATE => {
            let dpi = unsafe { GetDpiForWindow(hwnd) };
            let resolved_dpi = dpi.max(96);
            let tray = TrayIcon::new(hwnd, "NetRamp 運行中");
            let icon = tray.icon_handle();
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.hwnd = hwnd;
                    st.dpi = resolved_dpi;
                    st.tray = Some(tray);
                }
            });
            if icon != 0 {
                unsafe {
                    SendMessageW(hwnd, WM_SETICON, ICON_BIG, icon);
                    SendMessageW(hwnd, WM_SETICON, ICON_SMALL, icon);
                }
            }
            unsafe {
                SetTimer(hwnd, TIMER_REFRESH_ID, TIMER_REFRESH_MS, 0);
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_GETMINMAXINFO => {
            if l_param == 0 {
                return 0;
            }
            let dpi = UI.with(|s| s.borrow().as_ref().map(|st| st.dpi).unwrap_or(96));
            let info = unsafe { &mut *(l_param as *mut MinMaxInfo) };
            info.pt_min_track_size.x = scale(840, dpi);
            info.pt_min_track_size.y = scale(560, dpi);
            0
        }
        WM_DPICHANGED => {
            let new_dpi = ((w_param & 0xffff) as u32).max(96);
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.dpi = new_dpi;
                }
            });
            if l_param != 0 {
                let rc = unsafe { &*(l_param as *const Rect) };
                let w = (rc.right - rc.left).max(1);
                let h = (rc.bottom - rc.top).max(1);
                unsafe {
                    SetWindowPos(hwnd, 0, rc.left, rc.top, w, h, 0x0004 | 0x0010);
                }
            }
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_TIMER => {
            if w_param == TIMER_REFRESH_ID {
                let state = UI.with(|slot| {
                    slot.borrow().as_ref().map(|st| {
                        (
                            st.exiting,
                            st.menu_open,
                            st.ctx.shutdown.load(Ordering::SeqCst),
                        )
                    })
                });
                let Some((exiting, menu_open, shutdown)) = state else {
                    return 0;
                };
                if exiting {
                    return 0;
                }
                if shutdown {
                    if menu_open {
                        unsafe { EndMenu() };
                    } else {
                        begin_exit(hwnd);
                    }
                    return 0;
                }
                refresh_tray_tooltip();
                if unsafe { IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 } {
                    unsafe {
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                }
            }
            0
        }
        WM_SIZE => {
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_PAINT => {
            paint_window(hwnd);
            0
        }
        WM_MOUSEMOVE => {
            let x = (l_param & 0xffff) as i16 as i32;
            let y = ((l_param >> 16) & 0xffff) as i16 as i32;
            let (need_track, changed) = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let Some(st) = guard.as_mut() else {
                    return (false, false);
                };
                let need_track = !st.tracking_leave;
                let hit = st
                    .buttons
                    .iter()
                    .find(|b| b.rect.contains(x, y))
                    .map(|b| b.action);
                let prev_in_chart = st
                    .mouse_pos
                    .map(|(px, py)| {
                        st.upload_plot.map(|r| r.contains(px, py)).unwrap_or(false)
                            || st.freq_plot.map(|r| r.contains(px, py)).unwrap_or(false)
                    })
                    .unwrap_or(false);
                let now_in_chart = st.upload_plot.map(|r| r.contains(x, y)).unwrap_or(false)
                    || st.freq_plot.map(|r| r.contains(x, y)).unwrap_or(false);
                st.mouse_pos = Some((x, y));
                let changed = hit != st.hovered || prev_in_chart || now_in_chart;
                if changed {
                    st.hovered = hit;
                }
                (need_track, changed)
            });
            if need_track {
                let mut tme = TrackMouseEventData {
                    cb_size: std::mem::size_of::<TrackMouseEventData>() as u32,
                    dw_flags: TME_LEAVE,
                    hwnd_track: hwnd,
                    dw_hover_time: 0,
                };
                let ok = unsafe { TrackMouseEvent(&mut tme) } != 0;
                UI.with(|slot| {
                    if let Some(st) = slot.borrow_mut().as_mut() {
                        st.tracking_leave = ok;
                    }
                });
            }
            if changed {
                unsafe {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            }
            0
        }
        WM_LBUTTONDOWN => {
            let x = (l_param & 0xffff) as i16 as i32;
            let y = ((l_param >> 16) & 0xffff) as i16 as i32;
            let pressed = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let st = guard.as_mut()?;
                let hit = st
                    .buttons
                    .iter()
                    .find(|b| b.rect.contains(x, y))
                    .map(|b| b.action);
                st.pressed = hit;
                hit
            });
            if pressed.is_some() {
                unsafe { SetCapture(hwnd) };
            }
            0
        }
        WM_MOUSELEAVE => {
            let changed = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let Some(st) = guard.as_mut() else {
                    return false;
                };
                st.tracking_leave = false;
                let had_hover = st.hovered.is_some();
                let had_chart = st
                    .mouse_pos
                    .map(|(px, py)| {
                        st.upload_plot.map(|r| r.contains(px, py)).unwrap_or(false)
                            || st.freq_plot.map(|r| r.contains(px, py)).unwrap_or(false)
                    })
                    .unwrap_or(false);
                st.mouse_pos = None;
                if had_hover || had_chart {
                    st.hovered = None;
                    return true;
                }
                false
            });
            if changed {
                unsafe {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            }
            0
        }
        WM_SETCURSOR => {
            let ht = l_param & 0xffff;
            if ht == HTCLIENT {
                let over_btn = UI.with(|s| {
                    s.borrow()
                        .as_ref()
                        .map(|st| st.hovered.is_some())
                        .unwrap_or(false)
                });
                let cur = unsafe { LoadCursorW(0, if over_btn { IDC_HAND } else { IDC_ARROW }) };
                unsafe { SetCursor(cur) };
                return 1;
            }
            unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
        }
        WM_LBUTTONUP => {
            let x = (l_param & 0xffff) as i16 as i32;
            let y = ((l_param >> 16) & 0xffff) as i16 as i32;
            let (had_capture, action) = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let Some(st) = guard.as_mut() else {
                    return (false, None);
                };
                let pressed = st.pressed.take();
                let hit = st
                    .buttons
                    .iter()
                    .find(|b| b.rect.contains(x, y))
                    .map(|b| b.action);
                let matched = match (pressed, hit) {
                    (Some(p), Some(h)) if p == h => Some(p),
                    _ => None,
                };
                (pressed.is_some(), matched)
            });
            if had_capture {
                unsafe { ReleaseCapture() };
            }
            if let Some(act) = action {
                execute_action(hwnd, act);
            }
            0
        }
        WM_APP_SHOW => {
            restore_window(hwnd);
            0
        }
        WM_TRAY_CALLBACK => {
            let event = (l_param & 0xffff) as u32;
            match event {
                WM_LBUTTONDBLCLK | WM_LBUTTONUP => restore_window(hwnd),
                WM_RBUTTONUP | WM_CONTEXTMENU => {
                    let menu_args = UI.with(|slot| {
                        let mut guard = slot.borrow_mut();
                        let st = guard.as_mut()?;
                        if st.tray.is_none() || st.exiting || st.menu_open {
                            return None;
                        }
                        st.menu_open = true;
                        let lim = st.ctx.limiter.config_snapshot();
                        Some((
                            lim.paused,
                            st.ctx.config.mode == RunMode::WinDivert,
                            st.ctx.env_mgr.is_mounted(),
                            lim.upload_kbps,
                        ))
                    });
                    if let Some((paused, is_wd, env_mounted, kbps)) = menu_args {
                        show_context_menu(hwnd, paused, is_wd, env_mounted, kbps);
                        let should_exit = UI.with(|slot| {
                            let mut guard = slot.borrow_mut();
                            let Some(st) = guard.as_mut() else {
                                return false;
                            };
                            st.menu_open = false;
                            !st.exiting && st.ctx.shutdown.load(Ordering::SeqCst)
                        });
                        if should_exit {
                            begin_exit(hwnd);
                        }
                    }
                }
                _ => {}
            }
            0
        }
        WM_COMMAND => {
            let cmd = w_param & 0xffff;
            match cmd {
                ID_MENU_SHOW => restore_window(hwnd),
                ID_MENU_TOGGLE_PAUSE => execute_action(hwnd, ButtonAction::TogglePause),
                ID_MENU_TOGGLE_ENV => execute_action(hwnd, ButtonAction::ToggleEnv),
                ID_MENU_RATE_600 => execute_action(hwnd, ButtonAction::SetRate(600)),
                ID_MENU_RATE_1200 => execute_action(hwnd, ButtonAction::SetRate(1200)),
                ID_MENU_RATE_1800 => execute_action(hwnd, ButtonAction::SetRate(1800)),
                ID_MENU_RATE_2200 => execute_action(hwnd, ButtonAction::SetRate(2200)),
                ID_MENU_RATE_2500 => execute_action(hwnd, ButtonAction::SetRate(2500)),
                ID_MENU_RATE_UNLIM => execute_action(hwnd, ButtonAction::SetRate(0)),
                ID_MENU_EXIT => begin_exit(hwnd),
                _ => {}
            }
            0
        }
        WM_CLOSE => {
            let (exiting, has_tray) = UI.with(|s| {
                s.borrow()
                    .as_ref()
                    .map(|st| (st.exiting, st.tray.as_ref().is_some_and(|t| t.is_added())))
                    .unwrap_or((false, false))
            });
            if exiting {
                unsafe { DestroyWindow(hwnd) };
            } else if !has_tray {
                begin_exit(hwnd);
            } else {
                unsafe { ShowWindow(hwnd, SW_HIDE) };
            }
            0
        }
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if w_param != 0 {
                unsafe {
                    KillTimer(hwnd, TIMER_REFRESH_ID);
                }
                let ctx = UI.with(|slot| {
                    slot.borrow_mut().as_mut().map(|st| {
                        st.exiting = true;
                        Arc::clone(&st.ctx)
                    })
                });
                if let Some(ctx) = ctx {
                    ctx.env_mgr.force_clear_stale_no_broadcast();
                    signal_shutdown(&ctx);
                }
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                KillTimer(hwnd, TIMER_REFRESH_ID);
                SendMessageW(hwnd, WM_SETICON, ICON_BIG, 0);
                SendMessageW(hwnd, WM_SETICON, ICON_SMALL, 0);
            }
            let tray = UI.with(|slot| {
                slot.borrow_mut().as_mut().and_then(|st| st.tray.take())
            });
            drop(tray);
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
    }
}

fn restore_window(hwnd: isize) {
    let exiting = UI.with(|slot| slot.borrow().as_ref().map(|st| st.exiting).unwrap_or(true));
    if exiting {
        return;
    }
    unsafe {
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
}

fn execute_action(hwnd: isize, action: ButtonAction) {
    match action {
        ButtonAction::TogglePause => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow().as_ref() {
                    let paused = !st.ctx.limiter.config_snapshot().paused;
                    st.ctx.limiter.set_paused(paused);
                    if let Some(wd) = &st.ctx.windivert {
                        wd.set_paused(paused);
                    }
                }
            });
        }
        ButtonAction::ToggleEnv => {
            let ctx = UI.with(|slot| {
                slot.borrow().as_ref().and_then(|st| {
                    if st.ctx.config.mode == RunMode::WinDivert {
                        None
                    } else {
                        Some(Arc::clone(&st.ctx))
                    }
                })
            });
            if let Some(ctx) = ctx {
                let res = if ctx.env_mgr.is_mounted() {
                    ctx.env_mgr.unmount()
                } else {
                    ctx.env_mgr.mount()
                };
                UI.with(|slot| {
                    if let Some(st) = slot.borrow_mut().as_mut() {
                        st.last_env_notice = res.err();
                    }
                });
            }
        }
        ButtonAction::HideToTray => {
            unsafe { ShowWindow(hwnd, SW_HIDE) };
            return;
        }
        ButtonAction::SetRate(kbps) => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow().as_ref() {
                    st.ctx.limiter.set_upload_kbps(kbps);
                    if let Some(wd) = &st.ctx.windivert {
                        wd.set_upload_kbps(kbps);
                    }
                }
            });
        }
    }
    refresh_tray_tooltip();
    unsafe {
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
}

fn begin_exit(hwnd: isize) {
    let ctx = UI.with(|slot| {
        let mut guard = slot.borrow_mut();
        let st = guard.as_mut()?;
        if st.exiting {
            return None;
        }
        st.exiting = true;
        Some(Arc::clone(&st.ctx))
    });
    if let Some(ctx) = ctx {
        unsafe {
            KillTimer(hwnd, TIMER_REFRESH_ID);
            EndMenu();
            ShowWindow(hwnd, SW_HIDE);
        }
        signal_shutdown(&ctx);
        unsafe { DestroyWindow(hwnd) };
    }
}

fn format_tray_tip(paused: bool, up_bps: u64, dl_bps: u64, active_tunnels: usize) -> String {
    let state_text = if paused { "已暫停" } else { "運行中" };
    format!(
        "NetRamp {state_text} | ↑{} ↓{} | {active_tunnels} 連線",
        format_rate_bps(up_bps),
        format_rate_bps(dl_bps),
    )
}

fn re_add_tray() {
    let info = UI.with(|slot| {
        let mut guard = slot.borrow_mut();
        let st = guard.as_mut()?;
        if st.exiting {
            return None;
        }
        let (up, dl, tunnels) = st.ctx.stats.brief_snapshot();
        let paused = st.ctx.limiter.config_snapshot().paused;
        let tip = format_tray_tip(paused, up, dl, tunnels);
        let tray = st.tray.take()?;
        Some((tray, paused, up, dl, tunnels, tip))
    });
    if let Some((mut tray, paused, up, dl, tunnels, tip)) = info {
        let ok = tray.re_add(paused, &tip);
        UI.with(|slot| {
            if let Some(st) = slot.borrow_mut().as_mut() {
                if ok {
                    st.last_tip_raw = Some((paused, up, dl, tunnels));
                    st.last_tip_text = Some(tip);
                } else {
                    st.last_tip_raw = None;
                    st.last_tip_text = None;
                }
                st.tray = Some(tray);
            }
        });
    }
}

fn refresh_tray_tooltip() {
    let update = UI.with(|slot| {
        let mut guard = slot.borrow_mut();
        let st = guard.as_mut()?;
        let (up, dl, tunnels) = st.ctx.stats.brief_snapshot();
        let paused = st.ctx.limiter.config_snapshot().paused;
        let raw = (paused, up, dl, tunnels);
        if st.last_tip_raw == Some(raw) {
            return None;
        }
        let tip = format_tray_tip(paused, up, dl, tunnels);
        if st.last_tip_text.as_deref() == Some(tip.as_str()) {
            st.last_tip_raw = Some(raw);
            return None;
        }
        let tray = st.tray.as_ref()?;
        tray.prepare_update(paused, &tip)
            .map(|upd| (upd, raw, tip))
    });
    if let Some((upd, raw, tip)) = update {
        if upd.send() {
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.last_tip_raw = Some(raw);
                    st.last_tip_text = Some(tip);
                }
            });
        }
    }
}

fn scale(px: i32, dpi: u32) -> i32 {
    (px as i64 * dpi as i64 / 96) as i32
}

fn make_font(px: i32, dpi: u32, weight: i32) -> isize {
    let face = wide("Microsoft JhengHei UI");
    unsafe {
        CreateFontW(
            -scale(px, dpi),
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1,
            0,
            0,
            CLEARTYPE_QUALITY,
            0,
            face.as_ptr(),
        )
    }
}

fn fill_rect_color(hdc: isize, rect: Rect, color: u32) {
    unsafe {
        let br = CreateSolidBrush(color);
        FillRect(hdc, &rect, br);
        DeleteObject(br);
    }
}

fn draw_round_card(hdc: isize, rect: Rect, fill: u32, border: u32, radius: i32) {
    unsafe {
        let pen = CreatePen(PS_SOLID, 1, border);
        let br = CreateSolidBrush(fill);
        if pen == 0 || br == 0 {
            if pen != 0 {
                DeleteObject(pen);
            }
            if br != 0 {
                DeleteObject(br);
            }
            return;
        }
        let old_pen = SelectObject(hdc, pen);
        let old_br = SelectObject(hdc, br);
        RoundRect(hdc, rect.left, rect.top, rect.right, rect.bottom, radius, radius);
        if old_pen != 0 && old_pen != -1 {
            SelectObject(hdc, old_pen);
        }
        if old_br != 0 && old_br != -1 {
            SelectObject(hdc, old_br);
        }
        DeleteObject(pen);
        DeleteObject(br);
    }
}

fn draw_text(hdc: isize, mut rect: Rect, text: &str, color: u32, flags: u32) {
    if text.is_empty() {
        return;
    }
    let w = wide(text);
    unsafe {
        SetTextColor(hdc, color);
        DrawTextW(hdc, w.as_ptr(), (w.len() - 1) as i32, &mut rect, flags);
    }
}

fn draw_line(hdc: isize, x1: i32, y1: i32, x2: i32, y2: i32) {
    unsafe {
        MoveToEx(hdc, x1, y1, std::ptr::null_mut());
        LineTo(hdc, x2, y2);
    }
}

fn select_font(hdc: isize, font: isize, saved: &mut isize) {
    if font != 0 {
        let prev = unsafe { SelectObject(hdc, font) };
        if *saved == 0 && prev != 0 && prev != -1 {
            *saved = prev;
        }
    }
}

fn paint_window(hwnd: isize) {
    let mut ps = PaintStruct {
        hdc: 0,
        f_erase: 0,
        rc_paint: Rect::new(0, 0, 0, 0),
        f_restore: 0,
        f_inc_update: 0,
        rgb_reserved: [0; 32],
    };
    let screen_dc = unsafe { BeginPaint(hwnd, &mut ps) };
    if screen_dc == 0 {
        return;
    }
    let mut client = Rect::new(0, 0, 0, 0);
    unsafe { GetClientRect(hwnd, &mut client) };
    let width = client.right - client.left;
    let height = client.bottom - client.top;
    if width <= 0 || height <= 0 {
        unsafe { EndPaint(hwnd, &ps) };
        return;
    }

    let mem_dc = unsafe { CreateCompatibleDC(screen_dc) };
    if mem_dc == 0 {
        unsafe { EndPaint(hwnd, &ps) };
        return;
    }
    let bmp = unsafe { CreateCompatibleBitmap(screen_dc, width, height) };
    if bmp == 0 {
        unsafe {
            DeleteDC(mem_dc);
            EndPaint(hwnd, &ps);
        }
        return;
    }
    let old_bmp = unsafe { SelectObject(mem_dc, bmp) };
    if old_bmp == 0 || old_bmp == -1 {
        unsafe {
            DeleteObject(bmp);
            DeleteDC(mem_dc);
            EndPaint(hwnd, &ps);
        }
        return;
    }
    unsafe { SetBkMode(mem_dc, TRANSPARENT_BK) };

    let input = UI.with(|slot| {
        let guard = slot.borrow();
        let st = guard.as_ref()?;
        let dpi = st.dpi;
        let snap = st.ctx.stats.snapshot();
        let lim = st.ctx.limiter.config_snapshot();
        let gate_waiting = st.ctx.gate.waiting();
        let env_mounted = st.ctx.env_mgr.is_mounted();
        let is_wd = st.ctx.config.mode == RunMode::WinDivert;
        let wd_queued = st
            .ctx
            .windivert
            .as_ref()
            .map(|w| w.queued_packets())
            .unwrap_or(0);
        let listen_str = if is_wd {
            "全域封包攔截".to_string()
        } else {
            st.ctx.listen.to_string()
        };
        let hovered = st.hovered;
        let mouse_pos = st.mouse_pos;
        let env_err = st.last_env_notice.clone();
        Some((
            dpi,
            snap,
            lim.upload_kbps,
            lim.paused,
            is_wd,
            env_mounted,
            lim.queued_waiters + gate_waiting + wd_queued,
            listen_str,
            hovered,
            mouse_pos,
            env_err,
        ))
    });

    if let Some((
        dpi,
        snap,
        cap_kbps,
        paused,
        is_wd,
        env_mounted,
        waiting_total,
        listen_str,
        hovered,
        mouse_pos,
        env_err,
    )) = input
    {
        let mut buttons = Vec::with_capacity(10);
        let mut upload_plot = None;
        let mut freq_plot = None;
        render_dashboard(
            mem_dc,
            width,
            height,
            dpi,
            &snap,
            cap_kbps,
            paused,
            is_wd,
            env_mounted,
            waiting_total,
            &listen_str,
            hovered,
            mouse_pos,
            env_err.as_deref(),
            &mut buttons,
            &mut upload_plot,
            &mut freq_plot,
        );
        UI.with(|slot| {
            if let Some(st) = slot.borrow_mut().as_mut() {
                st.hovered = st.mouse_pos.and_then(|(mx, my)| {
                    buttons
                        .iter()
                        .find(|b| b.rect.contains(mx, my))
                        .map(|b| b.action)
                });
                st.buttons = buttons;
                st.upload_plot = upload_plot;
                st.freq_plot = freq_plot;
            }
        });
    }

    unsafe {
        BitBlt(screen_dc, 0, 0, width, height, mem_dc, 0, 0, SRCCOPY);
        SelectObject(mem_dc, old_bmp);
        DeleteObject(bmp);
        DeleteDC(mem_dc);
        EndPaint(hwnd, &ps);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_dashboard(
    hdc: isize,
    width: i32,
    height: i32,
    dpi: u32,
    snap: &StatsSnapshot,
    cap_kbps: u64,
    paused: bool,
    is_wd: bool,
    env_mounted: bool,
    waiting_total: usize,
    listen_str: &str,
    hovered: Option<ButtonAction>,
    mouse_pos: Option<(i32, i32)>,
    env_err: Option<&str>,
    buttons: &mut Vec<HitButton>,
    out_upload_plot: &mut Option<Rect>,
    out_freq_plot: &mut Option<Rect>,
) {
    let s = |v: i32| scale(v, dpi);
    let pad = s(14);
    let gap = s(10);
    let radius = s(8);
    let inner_w = (width - pad * 2).max(0);

    fill_rect_color(hdc, Rect::new(0, 0, width, height), C_BG);

    let f_title = make_font(18, dpi, FW_BOLD);
    let f_kpi = make_font(16, dpi, FW_BOLD);
    let f_body = make_font(12, dpi, FW_NORMAL);
    let f_semi = make_font(12, dpi, FW_SEMIBOLD);
    let f_small = make_font(11, dpi, FW_NORMAL);

    let y_head = pad;
    let head_h = s(40);
    let mut old_font: isize = 0;
    select_font(hdc, f_title, &mut old_font);
    draw_text(
        hdc,
        Rect::new(pad, y_head, s(95), head_h),
        "網路匝道",
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    select_font(hdc, f_semi, &mut old_font);
    let status_pill = Rect::new(pad + s(86), y_head + s(8), s(64), s(24));
    draw_round_card(
        hdc,
        status_pill,
        if paused { C_BTN_WARN } else { rgb(6, 78, 59) },
        if paused { C_CLAUDE } else { C_GREEN },
        s(6),
    );
    draw_text(
        hdc,
        status_pill,
        if paused { "已暫停" } else { "運行中" },
        C_TEXT,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    unsafe { SelectObject(hdc, f_small) };
    let env_pill = Rect::new(status_pill.right + s(8), y_head + s(8), s(78), s(24));
    draw_round_card(
        hdc,
        env_pill,
        if is_wd {
            rgb(6, 78, 59)
        } else if env_mounted {
            rgb(12, 74, 110)
        } else {
            C_CARD_ALT
        },
        if is_wd {
            C_GREEN
        } else if env_mounted {
            C_AGY
        } else {
            C_BORDER
        },
        s(6),
    );
    draw_text(
        hdc,
        env_pill,
        if is_wd {
            "封包層模式"
        } else if env_mounted {
            "代理已掛載"
        } else {
            "代理未掛載"
        },
        if is_wd || env_mounted { C_TEXT } else { C_MUTED },
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    draw_text(
        hdc,
        Rect::new(env_pill.right + s(10), y_head, s(150), head_h),
        listen_str,
        C_DIM,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    unsafe { SelectObject(hdc, f_semi) };
    let btn_hide = Rect::new(width - pad - s(76), y_head + s(6), s(76), s(28));
    let btn_pause = if is_wd {
        Rect::new(btn_hide.left - s(8) - s(64), y_head + s(6), s(64), s(28))
    } else {
        let btn_env = Rect::new(btn_hide.left - s(8) - s(82), y_head + s(6), s(82), s(28));
        draw_button(
            hdc,
            btn_env,
            if env_mounted { "解除代理" } else { "掛載代理" },
            ButtonAction::ToggleEnv,
            hovered,
            false,
            radius,
            buttons,
        );
        Rect::new(btn_env.left - s(8) - s(64), y_head + s(6), s(64), s(28))
    };
    draw_button(
        hdc,
        btn_pause,
        if paused { "恢復" } else { "暫停" },
        ButtonAction::TogglePause,
        hovered,
        paused,
        radius,
        buttons,
    );
    draw_button(
        hdc,
        btn_hide,
        "縮至系統匣",
        ButtonAction::HideToTray,
        hovered,
        false,
        radius,
        buttons,
    );

    let y_bar = y_head + head_h + gap;
    let bar_h = s(44);
    draw_round_card(hdc, Rect::new(pad, y_bar, inner_w, bar_h), C_CARD, C_BORDER, radius);

    let cap_str = if cap_kbps == 0 {
        "不限".to_string()
    } else {
        format_rate_bps(cap_kbps.saturating_mul(125))
    };
    let kpis = [
        ("上傳", format_rate_bps(snap.current_upload_bps), C_AGY, s(96)),
        ("上限", cap_str, C_CAP, s(86)),
        ("下載", format_rate_bps(snap.current_download_bps), C_CODEX, s(96)),
        ("連線", snap.active_tunnels.to_string(), C_TEXT, s(48)),
        ("排隊", waiting_total.to_string(), if waiting_total > 0 { C_CLAUDE } else { C_TEXT }, s(48)),
        ("次/分", snap.req_per_min.to_string(), C_TEXT, s(56)),
    ];
    let mut kx = pad + s(14);
    for (label, val, col, kw) in kpis {
        unsafe { SelectObject(hdc, f_small) };
        draw_text(
            hdc,
            Rect::new(kx, y_bar + s(4), kw, s(15)),
            label,
            C_MUTED,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        unsafe { SelectObject(hdc, f_semi) };
        draw_text(
            hdc,
            Rect::new(kx, y_bar + s(19), kw, s(20)),
            &val,
            col,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        kx += kw;
    }

    let presets: [(u64, &str); 6] = [
        (600, "0.6M"),
        (1200, "1.2M"),
        (1800, "1.8M"),
        (2200, "2.2M"),
        (2500, "2.5M"),
        (0, "不限"),
    ];
    let pw = s(46);
    let ph = s(24);
    let pgap = s(5);
    let total_pw = pw * 6 + pgap * 5;
    let mut px = width - pad - s(12) - total_pw;
    let py = y_bar + (bar_h - ph) / 2;
    unsafe { SelectObject(hdc, f_small) };
    for (kbps, label) in presets {
        let pr = Rect::new(px, py, pw, ph);
        let active = cap_kbps == kbps;
        let act = ButtonAction::SetRate(kbps);
        let fill = if active {
            C_BTN_ACTIVE
        } else if hovered == Some(act) {
            C_BTN_HOVER
        } else {
            C_BTN
        };
        let border = if active { C_AGY } else { C_BORDER };
        draw_round_card(hdc, pr, fill, border, s(5));
        draw_text(hdc, pr, label, C_TEXT, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        buttons.push(HitButton { rect: pr, action: act });
        px += pw + pgap;
    }

    let y_cards = y_bar + bar_h + gap;
    let card_h = s(86);
    let card_w = ((inner_w - gap * 3) / 4).max(0);
    let cap_bps = if cap_kbps > 0 {
        cap_kbps.saturating_mul(125).max(1)
    } else {
        375_000
    };
    for (i, g) in snap.groups.iter().enumerate() {
        let cx = pad + i as i32 * (card_w + gap);
        let cr = Rect::new(cx, y_cards, card_w, card_h);
        draw_round_card(hdc, cr, C_CARD, C_BORDER, radius);
        let accent = group_color(g.group);
        fill_rect_color(hdc, Rect::new(cx + s(1), y_cards + s(8), s(3), card_h - s(16)), accent);

        unsafe { SelectObject(hdc, f_semi) };
        draw_text(
            hdc,
            Rect::new(cx + s(12), y_cards + s(8), s(80), s(18)),
            g.group.label(),
            accent,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        unsafe { SelectObject(hdc, f_small) };
        draw_text(
            hdc,
            Rect::new(cx + card_w - s(64), y_cards + s(8), s(54), s(18)),
            &format!("{} 連線", g.active_tunnels),
            C_MUTED,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        unsafe { SelectObject(hdc, f_kpi) };
        draw_text(
            hdc,
            Rect::new(cx + s(12), y_cards + s(27), card_w - s(24), s(22)),
            &format_rate_bps(g.current_upload_bps),
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        let bar_x = cx + s(12);
        let bar_y = y_cards + s(53);
        let bar_tot_w = card_w - s(24);
        fill_rect_color(hdc, Rect::new(bar_x, bar_y, bar_tot_w, s(4)), C_GRID);
        let frac = ((g.current_upload_bps as f64) / (cap_bps as f64)).clamp(0.0, 1.0);
        let fill_w = (bar_tot_w as f64 * frac).round() as i32;
        if fill_w > 0 {
            fill_rect_color(hdc, Rect::new(bar_x, bar_y, fill_w, s(4)), accent);
        }

        unsafe { SelectObject(hdc, f_small) };
        draw_text(
            hdc,
            Rect::new(cx + s(12), y_cards + s(62), card_w - s(24), s(16)),
            &format!(
                "{} 次 | {}/分 | ↑{} ↓{}",
                g.request_count,
                g.req_per_min,
                format_bytes(g.upload_bytes),
                format_bytes(g.download_bytes)
            ),
            C_MUTED,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    let y_charts = y_cards + card_h + gap;
    let chart_h = s(174);
    let left_w = ((inner_w - gap).max(0) as f64 * 0.67).round() as i32;
    let right_w = (inner_w - gap - left_w).max(0);
    let left_chart = Rect::new(pad, y_charts, left_w, chart_h);
    let right_chart = Rect::new(pad + left_w + gap, y_charts, right_w, chart_h);

    *out_upload_plot = Some(draw_upload_chart(
        hdc,
        left_chart,
        dpi,
        snap,
        cap_kbps,
        mouse_pos,
        f_semi,
        f_small,
        radius,
    ));
    *out_freq_plot = Some(draw_freq_chart(
        hdc,
        right_chart,
        dpi,
        snap,
        mouse_pos,
        f_semi,
        f_small,
        radius,
    ));

    let y_foot = height - s(26);
    let y_table = y_charts + chart_h + gap;
    let table_h = (y_foot - s(6) - y_table).max(0);
    draw_targets_table(
        hdc,
        Rect::new(pad, y_table, inner_w, table_h),
        dpi,
        snap,
        f_semi,
        f_body,
        f_small,
        radius,
    );

    unsafe { SelectObject(hdc, f_small) };
    let foot_left = if let Some(err) = env_err {
        format!("代理設定錯誤: {err}")
    } else {
        format!(
            "線路 16/3 Mbps | 已運行 {} | 累計 ↑{} ↓{} | 略過 {}",
            format_uptime(snap.uptime_secs),
            format_bytes(snap.total_upload_bytes),
            format_bytes(snap.total_download_bytes),
            format_bytes(snap.bypass_bytes)
        )
    };
    draw_text(
        hdc,
        Rect::new(pad, y_foot, inner_w - s(160), s(18)),
        &foot_left,
        if env_err.is_some() { C_CAP } else { C_DIM },
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    draw_text(
        hdc,
        Rect::new(width - pad - s(160), y_foot, s(160), s(18)),
        "右鍵系統匣圖示可結束",
        C_DIM,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
    );

    unsafe {
        if old_font != 0 {
            SelectObject(hdc, old_font);
        }
        if f_title != 0 {
            DeleteObject(f_title);
        }
        if f_kpi != 0 {
            DeleteObject(f_kpi);
        }
        if f_body != 0 {
            DeleteObject(f_body);
        }
        if f_semi != 0 {
            DeleteObject(f_semi);
        }
        if f_small != 0 {
            DeleteObject(f_small);
        }
    }
}

fn draw_button(
    hdc: isize,
    rect: Rect,
    label: &str,
    action: ButtonAction,
    hovered: Option<ButtonAction>,
    warn: bool,
    radius: i32,
    buttons: &mut Vec<HitButton>,
) {
    let fill = if warn {
        if hovered == Some(action) { rgb(217, 119, 6) } else { C_BTN_WARN }
    } else if hovered == Some(action) {
        C_BTN_HOVER
    } else {
        C_BTN
    };
    let border = if warn { C_CLAUDE } else { C_BORDER };
    draw_round_card(hdc, rect, fill, border, radius);
    draw_text(hdc, rect, label, C_TEXT, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    buttons.push(HitButton { rect, action });
}

#[allow(clippy::too_many_arguments)]
fn draw_tooltip_card(
    hdc: isize,
    anchor_x: i32,
    anchor_y: i32,
    bounds: Rect,
    dpi: u32,
    f_small: isize,
    title: &str,
    rows: &[(&str, String, u32)],
) {
    let s = |v: i32| scale(v, dpi);
    let pad_x = s(8);
    let pad_y = s(5);
    let row_h = s(14);
    let box_w = s(156);
    let box_h = pad_y * 2 + row_h * (rows.len() as i32 + 1);
    let gap = s(12);
    let mut bx = anchor_x + gap;
    if bx + box_w > bounds.right - s(4) {
        bx = anchor_x - gap - box_w;
    }
    bx = bx.max(bounds.left + s(4)).min((bounds.right - box_w - s(4)).max(bounds.left + s(4)));
    let mut by = anchor_y - box_h / 2;
    by = by.max(bounds.top + s(4)).min((bounds.bottom - box_h - s(4)).max(bounds.top + s(4)));

    draw_round_card(hdc, Rect::new(bx, by, box_w, box_h), rgb(11, 18, 32), rgb(71, 85, 105), s(6));
    unsafe { SelectObject(hdc, f_small) };
    draw_text(
        hdc,
        Rect::new(bx + pad_x, by + pad_y, box_w - pad_x * 2, row_h),
        title,
        C_MUTED,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    for (idx, (label, val, col)) in rows.iter().enumerate() {
        let ry = by + pad_y + (idx as i32 + 1) * row_h;
        fill_rect_color(hdc, Rect::new(bx + pad_x, ry + s(5), s(6), s(6)), *col);
        draw_text(
            hdc,
            Rect::new(bx + pad_x + s(10), ry, s(50), row_h),
            label,
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        draw_text(
            hdc,
            Rect::new(bx + pad_x + s(56), ry, box_w - pad_x * 2 - s(56), row_h),
            val,
            *col,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_upload_chart(
    hdc: isize,
    card: Rect,
    dpi: u32,
    snap: &StatsSnapshot,
    cap_kbps: u64,
    mouse_pos: Option<(i32, i32)>,
    f_semi: isize,
    f_small: isize,
    radius: i32,
) -> Rect {
    let s = |v: i32| scale(v, dpi);
    draw_round_card(hdc, card, C_CARD, C_BORDER, radius);

    unsafe { SelectObject(hdc, f_semi) };
    draw_text(
        hdc,
        Rect::new(card.left + s(12), card.top + s(8), s(120), s(18)),
        "即時上傳速率",
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    unsafe { SelectObject(hdc, f_small) };
    let legends = [
        ("AGY", C_AGY),
        ("Claude", C_CLAUDE),
        ("Codex", C_CODEX),
        ("總計", C_TOTAL),
        ("上限", C_CAP),
    ];
    let mut lx = card.right - s(12);
    for (label, col) in legends.iter().rev() {
        let lw = s(44);
        lx -= lw;
        draw_text(
            hdc,
            Rect::new(lx + s(9), card.top + s(8), lw - s(9), s(18)),
            label,
            C_MUTED,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        fill_rect_color(hdc, Rect::new(lx, card.top + s(14), s(7), s(6)), *col);
        lx -= s(6);
    }

    let plot_l = card.left + s(52);
    let plot_r = card.right - s(12);
    let plot_t = card.top + s(34);
    let plot_b = card.bottom - s(22);
    let plot_w = (plot_r - plot_l).max(1);
    let plot_h = (plot_b - plot_t).max(1);
    let plot_rect = Rect {
        left: plot_l,
        top: plot_t,
        right: plot_r,
        bottom: plot_b,
    };

    let mut max_kbps = (cap_kbps as f64) * 1.15;
    for sample in &snap.history {
        let total_bps: u64 = sample.upload_bps.iter().copied().fold(0u64, u64::saturating_add);
        let total_kbps = (total_bps as f64) * 8.0 / 1000.0;
        if total_kbps > max_kbps {
            max_kbps = total_kbps;
        }
    }
    if max_kbps < 400.0 {
        max_kbps = 400.0;
    }

    let grid_pen = unsafe { CreatePen(PS_SOLID, 1, C_GRID) };
    let old_pen = unsafe { SelectObject(hdc, grid_pen) };
    for step in 0..=3 {
        let gy = plot_t + (plot_h * step) / 3;
        draw_line(hdc, plot_l, gy, plot_r, gy);
        let val = (max_kbps * ((3 - step) as f64 / 3.0)).round() as u64;
        draw_text(
            hdc,
            Rect::new(card.left + s(4), gy - s(8), s(44), s(16)),
            &format!("{val}k"),
            C_DIM,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
    }
    unsafe {
        SelectObject(hdc, old_pen);
        DeleteObject(grid_pen);
    }

    if cap_kbps > 0 {
        let cap_y = plot_b - ((cap_kbps as f64 / max_kbps).clamp(0.0, 1.0) * plot_h as f64).round() as i32;
        let cap_pen = unsafe { CreatePen(PS_DOT, 1, C_CAP) };
        let prev = unsafe { SelectObject(hdc, cap_pen) };
        draw_line(hdc, plot_l, cap_y, plot_r, cap_y);
        unsafe {
            SelectObject(hdc, prev);
            DeleteObject(cap_pen);
        }
    }

    let n = snap.history.len();
    if n >= 2 {
        let draw_series = |color: u32, width_px: i32, val_fn: &dyn Fn(&crate::stats::HistorySample) -> u64| {
            let pen = unsafe { CreatePen(PS_SOLID, width_px, color) };
            let prev = unsafe { SelectObject(hdc, pen) };
            for i in 0..n {
                let x = plot_l + (i as i64 * plot_w as i64 / (n - 1) as i64) as i32;
                let kbps = (val_fn(&snap.history[i]) as f64) * 8.0 / 1000.0;
                let y = plot_b - ((kbps / max_kbps).clamp(0.0, 1.0) * plot_h as f64).round() as i32;
                if i == 0 {
                    unsafe { MoveToEx(hdc, x, y, std::ptr::null_mut()) };
                } else {
                    unsafe { LineTo(hdc, x, y) };
                }
            }
            unsafe {
                SelectObject(hdc, prev);
                DeleteObject(pen);
            }
        };
        draw_series(C_TOTAL, 1, &|h| h.upload_bps.iter().copied().fold(0u64, u64::saturating_add));
        draw_series(C_OTHER, 1, &|h| h.upload_bps[3]);
        draw_series(C_CODEX, 2, &|h| h.upload_bps[2]);
        draw_series(C_CLAUDE, 2, &|h| h.upload_bps[1]);
        draw_series(C_AGY, 2, &|h| h.upload_bps[0]);

        if let Some((mx, my)) = mouse_pos {
            if plot_rect.contains(mx, my) {
                let frac = ((mx - plot_l) as f64 / plot_w as f64).clamp(0.0, 1.0);
                let idx = (frac * (n - 1) as f64).round() as usize;
                let idx = idx.min(n - 1);
                let hx = plot_l + (idx as i64 * plot_w as i64 / (n - 1) as i64) as i32;
                let ch_pen = unsafe { CreatePen(PS_DOT, 1, C_DIM) };
                let prev = unsafe { SelectObject(hdc, ch_pen) };
                draw_line(hdc, hx, plot_t, hx, plot_b);
                unsafe {
                    SelectObject(hdc, prev);
                    DeleteObject(ch_pen);
                }
                let sample = &snap.history[idx];
                let to_kbps = |bps: u64| (bps as f64) * 8.0 / 1000.0;
                let total_bps: u64 = sample.upload_bps.iter().copied().fold(0u64, u64::saturating_add);
                let ms_sz = s(6);
                let ms_half = ms_sz / 2;
                for (bps, col) in [
                    (sample.upload_bps[3], C_OTHER),
                    (sample.upload_bps[2], C_CODEX),
                    (sample.upload_bps[1], C_CLAUDE),
                    (sample.upload_bps[0], C_AGY),
                    (total_bps, C_TOTAL),
                ] {
                    if bps > 0 || col == C_TOTAL {
                        let y = plot_b
                            - ((to_kbps(bps) / max_kbps).clamp(0.0, 1.0) * plot_h as f64).round()
                                as i32;
                        fill_rect_color(hdc, Rect::new(hx - ms_half, y - ms_half, ms_sz, ms_sz), col);
                    }
                }
                let ago = n - 1 - idx;
                let title = if ago == 0 {
                    "現在".to_string()
                } else {
                    format!("-{ago}s")
                };
                let mut rows = vec![
                    ("總計", format!("{:.0} kbps", to_kbps(total_bps)), C_TOTAL),
                    ("AGY", format!("{:.0} kbps", to_kbps(sample.upload_bps[0])), C_AGY),
                    ("Claude", format!("{:.0} kbps", to_kbps(sample.upload_bps[1])), C_CLAUDE),
                    ("Codex", format!("{:.0} kbps", to_kbps(sample.upload_bps[2])), C_CODEX),
                    ("其他", format!("{:.0} kbps", to_kbps(sample.upload_bps[3])), C_OTHER),
                ];
                if cap_kbps > 0 {
                    rows.push(("上限", format!("{cap_kbps} kbps"), C_CAP));
                }
                draw_tooltip_card(hdc, hx, my, card, dpi, f_small, &title, &rows);
            }
        }
    }

    draw_text(
        hdc,
        Rect::new(plot_l, plot_b + s(4), s(40), s(14)),
        "60s",
        C_DIM,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    draw_text(
        hdc,
        Rect::new(plot_r - s(40), plot_b + s(4), s(40), s(14)),
        "現在",
        C_DIM,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
    );
    plot_rect
}

#[allow(clippy::too_many_arguments)]
fn draw_freq_chart(
    hdc: isize,
    card: Rect,
    dpi: u32,
    snap: &StatsSnapshot,
    mouse_pos: Option<(i32, i32)>,
    f_semi: isize,
    f_small: isize,
    radius: i32,
) -> Rect {
    let s = |v: i32| scale(v, dpi);
    draw_round_card(hdc, card, C_CARD, C_BORDER, radius);

    unsafe { SelectObject(hdc, f_semi) };
    draw_text(
        hdc,
        Rect::new(card.left + s(12), card.top + s(8), s(130), s(18)),
        "連線頻率 次/秒",
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    let plot_l = card.left + s(32);
    let plot_r = card.right - s(12);
    let plot_t = card.top + s(34);
    let plot_b = card.bottom - s(22);
    let plot_w = (plot_r - plot_l).max(1);
    let plot_h = (plot_b - plot_t).max(1);
    let plot_rect = Rect {
        left: plot_l,
        top: plot_t,
        right: plot_r,
        bottom: plot_b,
    };

    let start_idx = snap.history.len().saturating_sub(FREQ_HISTORY_LEN);
    let slice = &snap.history[start_idx..];
    let mut max_req = 4u64;
    for h in slice {
        let sum: u64 = h.reqs.iter().copied().fold(0u64, u64::saturating_add);
        if sum > max_req {
            max_req = sum;
        }
    }

    let n = slice.len().max(1);
    let slot_w = plot_w as f64 / n as f64;
    let hover_idx = if slice.is_empty() {
        None
    } else {
        mouse_pos.and_then(|(mx, my)| {
            if plot_rect.contains(mx, my) {
                let idx = ((mx - plot_l) as f64 / slot_w).floor() as isize;
                Some(idx.clamp(0, (n - 1) as isize) as usize)
            } else {
                None
            }
        })
    };

    if let Some(hi) = hover_idx {
        let hx = plot_l + (hi as f64 * slot_w).round() as i32;
        let hw = slot_w.ceil().max(2.0) as i32;
        fill_rect_color(hdc, Rect::new(hx, plot_t, hw.min(plot_r - hx), plot_h), rgb(38, 52, 74));
    }

    unsafe { SelectObject(hdc, f_small) };
    let grid_pen = unsafe { CreatePen(PS_SOLID, 1, C_GRID) };
    let old_pen = unsafe { SelectObject(hdc, grid_pen) };
    for step in 0..=2 {
        let gy = plot_t + (plot_h * step) / 2;
        draw_line(hdc, plot_l, gy, plot_r, gy);
        let val = match step {
            0 => max_req,
            1 => max_req / 2,
            _ => 0,
        };
        draw_text(
            hdc,
            Rect::new(card.left + s(4), gy - s(8), s(24), s(16)),
            &val.to_string(),
            C_DIM,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
    }
    unsafe {
        SelectObject(hdc, old_pen);
        DeleteObject(grid_pen);
    }

    let bar_w = (slot_w - 2.0).max(2.0).round() as i32;
    let colors = [C_AGY, C_CLAUDE, C_CODEX, C_OTHER];
    for (i, h) in slice.iter().enumerate() {
        let bx = plot_l + (i as f64 * slot_w).round() as i32 + 1;
        let mut cur_b = plot_b;
        for (gi, &cnt) in h.reqs.iter().enumerate() {
            if cnt == 0 {
                continue;
            }
            let bh = ((cnt as f64 / max_req as f64) * plot_h as f64).round() as i32;
            let bh = bh.max(2).min(cur_b - plot_t);
            if bh > 0 {
                fill_rect_color(hdc, Rect::new(bx, cur_b - bh, bar_w, bh), colors[gi]);
                cur_b -= bh;
            }
        }
    }

    if let (Some(hi), Some((_, my))) = (hover_idx, mouse_pos) {
        let sample = &slice[hi];
        let hx = plot_l + ((hi as f64 + 0.5) * slot_w).round() as i32;
        let ago = slice.len().saturating_sub(1 + hi);
        let title = if ago == 0 {
            "現在".to_string()
        } else {
            format!("-{ago}s")
        };
        let total: u64 = sample.reqs.iter().copied().fold(0u64, u64::saturating_add);
        let rows = [
            ("合計", format!("{total} 次"), C_TOTAL),
            ("AGY", format!("{} 次", sample.reqs[0]), C_AGY),
            ("Claude", format!("{} 次", sample.reqs[1]), C_CLAUDE),
            ("Codex", format!("{} 次", sample.reqs[2]), C_CODEX),
            ("其他", format!("{} 次", sample.reqs[3]), C_OTHER),
        ];
        draw_tooltip_card(hdc, hx, my, card, dpi, f_small, &title, &rows);
    }

    draw_text(
        hdc,
        Rect::new(plot_l, plot_b + s(4), s(40), s(14)),
        "30s",
        C_DIM,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    draw_text(
        hdc,
        Rect::new(plot_r - s(40), plot_b + s(4), s(40), s(14)),
        "現在",
        C_DIM,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
    );
    plot_rect
}

#[allow(clippy::too_many_arguments)]
fn draw_targets_table(
    hdc: isize,
    card: Rect,
    dpi: u32,
    snap: &StatsSnapshot,
    f_semi: isize,
    f_body: isize,
    f_small: isize,
    radius: i32,
) {
    let s = |v: i32| scale(v, dpi);
    draw_round_card(hdc, card, C_CARD, C_BORDER, radius);

    let inner_l = card.left + s(12);
    let inner_r = card.right - s(12);
    let inner_w = (inner_r - inner_l).max(100);
    let fixed_w = s(58 + 92 + 50 + 52 + 68 + 68 + 74 + 54);
    let target_w = (inner_w - fixed_w).max(s(120));

    let cols = [
        ("AI", s(58), DT_LEFT),
        ("行程", s(92), DT_LEFT),
        ("目標", target_w, DT_LEFT),
        ("次數", s(50), DT_RIGHT),
        ("次/分", s(52), DT_RIGHT),
        ("上傳", s(68), DT_RIGHT),
        ("下載", s(68), DT_RIGHT),
        ("速率", s(74), DT_RIGHT),
        ("狀態", s(54), DT_RIGHT),
    ];

    let head_y = card.top + s(6);
    let head_h = s(22);
    unsafe { SelectObject(hdc, f_semi) };
    let mut cx = inner_l;
    for (title, cw, align) in cols {
        draw_text(
            hdc,
            Rect::new(cx, head_y, cw, head_h),
            title,
            C_MUTED,
            align | DT_VCENTER | DT_SINGLELINE,
        );
        cx += cw;
    }

    let line_pen = unsafe { CreatePen(PS_SOLID, 1, C_GRID) };
    let old_pen = unsafe { SelectObject(hdc, line_pen) };
    draw_line(hdc, inner_l, head_y + head_h + s(2), inner_r, head_y + head_h + s(2));
    unsafe {
        SelectObject(hdc, old_pen);
        DeleteObject(line_pen);
    }

    let row_h = s(22).max(1);
    let start_y = head_y + head_h + s(5);
    let max_rows = ((card.bottom - s(6) - start_y) / row_h).max(0) as usize;

    if snap.targets.is_empty() {
        unsafe { SelectObject(hdc, f_small) };
        draw_text(
            hdc,
            Rect::new(inner_l, start_y + s(8), inner_w, s(24)),
            "尚無流量",
            C_DIM,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        return;
    }

    unsafe { SelectObject(hdc, f_body) };
    for (idx, t) in snap.targets.iter().take(max_rows).enumerate() {
        let ry = start_y + idx as i32 * row_h;
        if idx % 2 == 1 {
            fill_rect_color(hdc, Rect::new(card.left + s(6), ry, card.right - card.left - s(12), row_h), C_CARD_ALT);
        }
        let status_text = if t.bypass {
            "略過"
        } else if t.current_upload_bps > 0 || t.current_download_bps > 0 {
            "傳輸中"
        } else if t.active_tunnels > 0 {
            "待命"
        } else {
            "已完成"
        };
        let status_col = if t.bypass {
            C_DIM
        } else if t.current_upload_bps > 0 || t.current_download_bps > 0 {
            C_AGY
        } else if t.active_tunnels > 0 {
            C_GREEN
        } else {
            C_MUTED
        };
        let cells = [
            (t.group.label().to_string(), group_color(t.group)),
            (t.exe_name.clone(), C_MUTED),
            (t.target.clone(), C_TEXT),
            (t.request_count.to_string(), C_TEXT),
            (t.req_per_min.to_string(), C_MUTED),
            (format_bytes(t.upload_bytes), C_TEXT),
            (format_bytes(t.download_bytes), C_MUTED),
            (format_rate_bps(t.current_upload_bps), if t.current_upload_bps > 0 { C_AGY } else { C_DIM }),
            (status_text.to_string(), status_col),
        ];
        let mut cx = inner_l;
        for ((text, color), (_, cw, align)) in cells.iter().zip(cols.iter()) {
            draw_text(
                hdc,
                Rect::new(cx, ry, *cw, row_h),
                text,
                *color,
                *align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            cx += *cw;
        }
    }
}

fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}
