use std::cell::RefCell;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::{format_rate_input_mbps, parse_custom_rate_kbps, RunMode};
use crate::control::signal_shutdown;
use crate::net_util::{format_bytes, format_rate_bps, wide};
use crate::proc_lookup::{AgentId, AiGroup, MonitorRules, CUSTOM_BUCKET_IDX};
use crate::proxy::ProxyContext;
use crate::speedtest::{
    ConnectivityStatus, SpeedTestController, SpeedTestMode, SpeedTestPhase, SpeedTestSnapshot,
};
use crate::stats::{AppUsageSnapshot, StatsSnapshot, FREQ_HISTORY_LEN};
use crate::tray::{
    show_context_menu, TrayIcon, ID_MENU_EXIT, ID_MENU_RATE_1200, ID_MENU_RATE_1800,
    ID_MENU_RATE_2200, ID_MENU_RATE_2500, ID_MENU_RATE_600, ID_MENU_RATE_UNLIM, ID_MENU_SHOW,
    ID_MENU_TOGGLE_ENV, ID_MENU_TOGGLE_PAUSE, WM_CONTEXTMENU, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_RBUTTONUP, WM_TRAY_CALLBACK,
};

pub const WINDOW_CLASS: &str = "NetRampDashboardClass";
pub const WM_APP_SHOW: u32 = 0x8000 + 2;
const WM_APP_APPLY_RATE: u32 = 0x8000 + 3;
const WM_APP_RESTORE_RATE: u32 = 0x8000 + 4;
const WM_APP_ADD_CUSTOM_EXE: u32 = 0x8000 + 5;
const WM_APP_CLEAR_CUSTOM_EXE: u32 = 0x8000 + 6;
static TASKBAR_CREATED_MSG: AtomicU32 = AtomicU32::new(0);
static EDIT_PREV_PROC: AtomicIsize = AtomicIsize::new(0);
static CUSTOM_EDIT_PREV_PROC: AtomicIsize = AtomicIsize::new(0);

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000f;
const WM_KILLFOCUS: u32 = 0x0008;
const WM_CLOSE: u32 = 0x0010;
const WM_QUERYENDSESSION: u32 = 0x0011;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_ENDSESSION: u32 = 0x0016;
const WM_SETCURSOR: u32 = 0x0020;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_SETFONT: u32 = 0x0030;
const WM_SETICON: u32 = 0x0080;
const WM_KEYDOWN: u32 = 0x0100;
const WM_CHAR: u32 = 0x0102;
const WM_COMMAND: u32 = 0x0111;
const WM_TIMER: u32 = 0x0113;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_MOUSELEAVE: u32 = 0x02a3;
const WM_DPICHANGED: u32 = 0x02e0;
const EM_SETCUEBANNER: u32 = 0x1501;
const MSGFLT_ALLOW: u32 = 1;

const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_CHILD: u32 = 0x4000_0000;
const ES_CENTER: u32 = 0x0001;
const ES_AUTOHSCROLL: u32 = 0x0080;
const GWLP_WNDPROC: i32 = -4;
const VK_RETURN: usize = 0x0d;
const VK_ESCAPE: usize = 0x1b;
const ID_RATE_EDIT: isize = 2001;
const ID_CUSTOM_EXE_EDIT: isize = 2002;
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
const TIMER_SPEEDTEST_ID: usize = 2;
const TIMER_SPEEDTEST_MS: u32 = 200;
const SPEEDTEST_AUTO_CLEAR: Duration = Duration::from_secs(30);
const CAROUSEL_ROTATE_INTERVAL: Duration = Duration::from_secs(5);
const HTCLIENT: isize = 1;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const PRESET_RATES: [(u64, &str); 6] = [
    (600, "0.6M"),
    (1200, "1.2M"),
    (1800, "1.8M"),
    (2200, "2.2M"),
    (2500, "2.5M"),
    (0, "不限"),
];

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

fn agent_color(agent: AgentId) -> u32 {
    match agent {
        AgentId::Agy => C_AGY,
        AgentId::Claude => C_CLAUDE,
        AgentId::Codex => C_CODEX,
        AgentId::OpenCode => rgb(167, 139, 250),
        AgentId::Cline => rgb(45, 212, 191),
        AgentId::Cursor => rgb(244, 114, 182),
        AgentId::Windsurf => rgb(129, 140, 248),
        AgentId::Aider => rgb(163, 230, 53),
        AgentId::Gemini => rgb(96, 165, 250),
        AgentId::Copilot => rgb(251, 146, 60),
        AgentId::Roo => rgb(251, 113, 133),
    }
}

struct DashboardCard {
    lane_idx: usize,
    label: &'static str,
    color: u32,
}

fn build_enabled_agent_cards(rules: &MonitorRules) -> Vec<DashboardCard> {
    let mut cards = Vec::new();
    for agent in AgentId::ALL {
        if rules.is_agent_enabled(agent) {
            cards.push(DashboardCard {
                lane_idx: agent.idx(),
                label: agent.label(),
                color: agent_color(agent),
            });
        }
    }
    cards
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActivePage {
    Dashboard,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ButtonAction {
    SwitchPage(ActivePage),
    TogglePause,
    ToggleEnv,
    SetRate(u64),
    ApplyCustomRate,
    SpeedTestProbe,
    SpeedTestStart,
    SpeedTestStop,
    CarouselPrev,
    CarouselNext,
    ToggleAgent(AgentId),
    AddCustomExe,
    RemoveCustomIdx(usize),
    ToggleAppRow(usize),
    ToggleAppsFilter,
    ClearAppsHistory,
    AppsPagePrev,
    AppsPageNext,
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
    fn SetFocus(hwnd: isize) -> isize;
    fn GetWindowTextLengthW(hwnd: isize) -> i32;
    fn GetWindowTextW(hwnd: isize, lp_string: *mut u16, n_max_count: i32) -> i32;
    fn SetWindowTextW(hwnd: isize, lp_string: *const u16) -> i32;
    fn SetWindowLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
    fn CallWindowProcW(
        lp_prev_wnd_func: isize,
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize;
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
    fn SetBkColor(hdc: isize, color: u32) -> u32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn GetTextExtentPoint32W(hdc: isize, lp_string: *const u16, c: i32, psizl: *mut Point) -> i32;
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
    active_page: ActivePage,
    tray: Option<TrayIcon>,
    speedtest: SpeedTestController,
    rate_edit_hwnd: isize,
    rate_edit_font: isize,
    rate_edit_brush: isize,
    rate_edit_rect: Option<Rect>,
    rate_edit_visible: bool,
    rate_edit_last_text: String,
    rate_notice: Option<String>,
    custom_edit_hwnd: isize,
    custom_edit_rect: Option<Rect>,
    custom_edit_visible: bool,
    settings_notice: Option<(String, bool)>,
    settings_unmonitored_only: bool,
    settings_apps_page: usize,
    settings_custom_keys: Vec<String>,
    settings_app_rows: Vec<(String, Option<AgentId>)>,
    buttons: Vec<HitButton>,
    hovered: Option<ButtonAction>,
    pressed: Option<ButtonAction>,
    mouse_pos: Option<(i32, i32)>,
    upload_plot: Option<Rect>,
    freq_plot: Option<Rect>,
    speedtest_zone: Option<Rect>,
    speedtest_hovered: bool,
    speedtest_was_running: bool,
    speedtest_clear_at: Option<Instant>,
    carousel_offset: usize,
    carousel_last_tick: Instant,
    carousel_area: Option<Rect>,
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
            active_page: ActivePage::Dashboard,
            tray: None,
            speedtest: SpeedTestController::new(),
            rate_edit_hwnd: 0,
            rate_edit_font: 0,
            rate_edit_brush: 0,
            rate_edit_rect: None,
            rate_edit_visible: false,
            rate_edit_last_text: String::new(),
            rate_notice: None,
            custom_edit_hwnd: 0,
            custom_edit_rect: None,
            custom_edit_visible: false,
            settings_notice: None,
            settings_unmonitored_only: false,
            settings_apps_page: 0,
            settings_custom_keys: Vec::new(),
            settings_app_rows: Vec::new(),
            buttons: Vec::new(),
            hovered: None,
            pressed: None,
            mouse_pos: None,
            upload_plot: None,
            freq_plot: None,
            speedtest_zone: None,
            speedtest_hovered: false,
            speedtest_was_running: false,
            speedtest_clear_at: None,
            carousel_offset: 0,
            carousel_last_tick: Instant::now(),
            carousel_area: None,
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
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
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

extern "system" fn rate_edit_subclass_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    if msg == WM_KEYDOWN {
        if w_param == VK_RETURN {
            let parent = UI.with(|s| s.borrow().as_ref().map(|st| st.hwnd).unwrap_or(0));
            if parent != 0 {
                unsafe { PostMessageW(parent, WM_APP_APPLY_RATE, 0, 0) };
            }
            return 0;
        }
        if w_param == VK_ESCAPE {
            let parent = UI.with(|s| s.borrow().as_ref().map(|st| st.hwnd).unwrap_or(0));
            if parent != 0 {
                unsafe { PostMessageW(parent, WM_APP_RESTORE_RATE, 0, 0) };
            }
            return 0;
        }
    } else if msg == WM_CHAR && (w_param == VK_RETURN || w_param == VK_ESCAPE) {
        return 0;
    } else if msg == WM_KILLFOCUS {
        let cur = read_window_text(hwnd);
        let parent_to_notify = UI.with(|s| {
            let guard = s.borrow();
            let st = guard.as_ref()?;
            if cur.trim() != st.rate_edit_last_text.trim() {
                Some(st.hwnd)
            } else {
                None
            }
        });
        if let Some(parent) = parent_to_notify {
            if parent != 0 {
                unsafe { PostMessageW(parent, WM_APP_APPLY_RATE, 1, 0) };
            }
        }
    }
    let prev = EDIT_PREV_PROC.load(Ordering::Relaxed);
    if prev != 0 {
        unsafe { CallWindowProcW(prev, hwnd, msg, w_param, l_param) }
    } else {
        unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
    }
}

extern "system" fn custom_exe_subclass_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    if msg == WM_KEYDOWN {
        if w_param == VK_RETURN {
            let parent = UI.with(|s| s.borrow().as_ref().map(|st| st.hwnd).unwrap_or(0));
            if parent != 0 {
                unsafe { PostMessageW(parent, WM_APP_ADD_CUSTOM_EXE, 0, 0) };
            }
            return 0;
        }
        if w_param == VK_ESCAPE {
            let parent = UI.with(|s| s.borrow().as_ref().map(|st| st.hwnd).unwrap_or(0));
            if parent != 0 {
                unsafe { PostMessageW(parent, WM_APP_CLEAR_CUSTOM_EXE, 0, 0) };
            }
            return 0;
        }
    } else if msg == WM_CHAR && (w_param == VK_RETURN || w_param == VK_ESCAPE) {
        return 0;
    }
    let prev = CUSTOM_EDIT_PREV_PROC.load(Ordering::Relaxed);
    if prev != 0 {
        unsafe { CallWindowProcW(prev, hwnd, msg, w_param, l_param) }
    } else {
        unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
    }
}

fn read_window_text(hwnd: isize) -> String {
    if hwnd == 0 {
        return String::new();
    }
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let got = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if got <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..got as usize])
}

fn set_rate_edit_text(edit_hwnd: isize, kbps: u64) {
    let text = format_rate_input_mbps(kbps);
    UI.with(|slot| {
        if let Some(st) = slot.borrow_mut().as_mut() {
            st.rate_edit_last_text = text.clone();
        }
    });
    if edit_hwnd == 0 {
        return;
    }
    let w = wide(&text);
    unsafe {
        SetWindowTextW(edit_hwnd, w.as_ptr());
    }
}

fn sync_child_edit_layout(
    edit_hwnd: isize,
    prev_rect: Option<Rect>,
    prev_vis: bool,
    target_rect: Option<Rect>,
    show: bool,
) -> (Option<Rect>, bool) {
    if edit_hwnd == 0 {
        return (None, false);
    }
    if let Some(rc) = target_rect {
        let changed = match prev_rect {
            Some(p) => {
                p.left != rc.left || p.top != rc.top || p.right != rc.right || p.bottom != rc.bottom
            }
            None => true,
        };
        if changed {
            unsafe {
                SetWindowPos(
                    edit_hwnd,
                    0,
                    rc.left,
                    rc.top,
                    (rc.right - rc.left).max(1),
                    (rc.bottom - rc.top).max(1),
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        }
    }
    if prev_vis != show {
        unsafe {
            ShowWindow(edit_hwnd, if show { SW_SHOW } else { SW_HIDE });
        }
    }
    (target_rect, show)
}

fn sync_rate_edit_layout(edit_hwnd: isize, target_rect: Option<Rect>, show: bool) {
    let prev = UI.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|st| (st.rate_edit_rect, st.rate_edit_visible))
    });
    let Some((prev_rect, prev_vis)) = prev else {
        return;
    };
    let (next_rect, next_vis) =
        sync_child_edit_layout(edit_hwnd, prev_rect, prev_vis, target_rect, show);
    UI.with(|slot| {
        if let Some(st) = slot.borrow_mut().as_mut() {
            st.rate_edit_rect = next_rect;
            st.rate_edit_visible = next_vis;
        }
    });
}

fn sync_custom_edit_layout(edit_hwnd: isize, target_rect: Option<Rect>, show: bool) {
    let prev = UI.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|st| (st.custom_edit_rect, st.custom_edit_visible))
    });
    let Some((prev_rect, prev_vis)) = prev else {
        return;
    };
    let (next_rect, next_vis) =
        sync_child_edit_layout(edit_hwnd, prev_rect, prev_vis, target_rect, show);
    UI.with(|slot| {
        if let Some(st) = slot.borrow_mut().as_mut() {
            st.custom_edit_rect = next_rect;
            st.custom_edit_visible = next_vis;
        }
    });
}

fn create_custom_exe_edit(hwnd: isize, dpi: u32, font: isize) -> isize {
    let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let edit_class = wide("EDIT");
    let edit_hwnd = unsafe {
        CreateWindowExW(
            0,
            edit_class.as_ptr(),
            std::ptr::null(),
            WS_CHILD | ES_AUTOHSCROLL,
            0,
            0,
            scale(120, dpi),
            scale(18, dpi),
            hwnd,
            ID_CUSTOM_EXE_EDIT,
            hinstance,
            0,
        )
    };
    if edit_hwnd != 0 {
        if font != 0 {
            unsafe { SendMessageW(edit_hwnd, WM_SETFONT, font as usize, 1) };
        }
        let cue = wide("例: python.exe");
        unsafe { SendMessageW(edit_hwnd, EM_SETCUEBANNER, 0, cue.as_ptr() as isize) };
        let prev = unsafe {
            SetWindowLongPtrW(
                edit_hwnd,
                GWLP_WNDPROC,
                custom_exe_subclass_proc as *const () as isize,
            )
        };
        if prev != 0 {
            CUSTOM_EDIT_PREV_PROC.store(prev, Ordering::Relaxed);
        }
    }
    edit_hwnd
}

fn add_custom_exe_from_edit(hwnd: isize) {
    let Some((edit_hwnd, ctx)) = UI.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|st| (st.custom_edit_hwnd, Arc::clone(&st.ctx)))
    }) else {
        return;
    };
    let raw = read_window_text(edit_hwnd);
    let notice = match ctx.classifier.add_custom_exe(&raw) {
        Ok(norm) => {
            let empty = wide("");
            if edit_hwnd != 0 {
                unsafe { SetWindowTextW(edit_hwnd, empty.as_ptr()) };
            }
            unsafe { SetFocus(hwnd) };
            (format!("已加入監控: {norm}"), false)
        }
        Err(msg) => (msg, true),
    };
    UI.with(|slot| {
        if let Some(st) = slot.borrow_mut().as_mut() {
            st.settings_notice = Some(notice);
        }
    });
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
}

fn create_rate_edit(hwnd: isize, dpi: u32, initial_kbps: u64) -> (isize, isize, isize) {
    let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let edit_class = wide("EDIT");
    let edit_hwnd = unsafe {
        CreateWindowExW(
            0,
            edit_class.as_ptr(),
            std::ptr::null(),
            WS_CHILD | ES_CENTER | ES_AUTOHSCROLL,
            0,
            0,
            scale(48, dpi),
            scale(18, dpi),
            hwnd,
            ID_RATE_EDIT,
            hinstance,
            0,
        )
    };
    let font = make_font(11, dpi, FW_NORMAL);
    let brush = unsafe { CreateSolidBrush(C_CARD_ALT) };
    if edit_hwnd != 0 {
        if font != 0 {
            unsafe { SendMessageW(edit_hwnd, WM_SETFONT, font as usize, 1) };
        }
        let cue = wide("Mbps");
        unsafe { SendMessageW(edit_hwnd, EM_SETCUEBANNER, 0, cue.as_ptr() as isize) };
        set_rate_edit_text(edit_hwnd, initial_kbps);
        let prev = unsafe {
            SetWindowLongPtrW(
                edit_hwnd,
                GWLP_WNDPROC,
                rate_edit_subclass_proc as *const () as isize,
            )
        };
        if prev != 0 {
            EDIT_PREV_PROC.store(prev, Ordering::Relaxed);
        }
    }
    (edit_hwnd, font, brush)
}

fn apply_custom_rate_from_edit(hwnd: isize, is_blur: bool) {
    let info = UI.with(|slot| {
        let guard = slot.borrow();
        let st = guard.as_ref()?;
        if is_blur && matches!(st.pressed, Some(ButtonAction::SetRate(_))) {
            return None;
        }
        Some((st.rate_edit_hwnd, st.rate_edit_last_text.clone()))
    });
    let Some((edit_hwnd, last_text)) = info else {
        return;
    };
    let raw = read_window_text(edit_hwnd);
    if is_blur && raw.trim() == last_text.trim() {
        return;
    }
    match parse_custom_rate_kbps(&raw) {
        Ok(kbps) => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.ctx.limiter.set_upload_kbps(kbps);
                    if let Some(wd) = &st.ctx.windivert {
                        wd.set_upload_kbps(kbps);
                    }
                    st.rate_notice = None;
                }
            });
            set_rate_edit_text(edit_hwnd, kbps);
            if !is_blur {
                unsafe { SetFocus(hwnd) };
            }
            refresh_tray_tooltip();
        }
        Err(msg) => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.rate_notice = Some(msg);
                }
            });
        }
    }
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
}

extern "system" fn wnd_proc(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize {
    let taskbar_msg = TASKBAR_CREATED_MSG.load(Ordering::Relaxed);
    if taskbar_msg != 0 && msg == taskbar_msg {
        re_add_tray();
        return 0;
    }
    match msg {
        WM_CREATE => {
            let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
            let tray = TrayIcon::new(hwnd, "NetRamp 運行中");
            let icon = tray.icon_handle();
            let initial_kbps = UI.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .map(|st| st.ctx.limiter.config_snapshot().upload_kbps)
                    .unwrap_or(1800)
            });
            let (edit_hwnd, edit_font, edit_brush) = create_rate_edit(hwnd, dpi, initial_kbps);
            let custom_edit_hwnd = create_custom_exe_edit(hwnd, dpi, edit_font);
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.hwnd = hwnd;
                    st.dpi = dpi;
                    st.tray = Some(tray);
                    st.rate_edit_hwnd = edit_hwnd;
                    st.rate_edit_font = edit_font;
                    st.rate_edit_brush = edit_brush;
                    st.rate_edit_visible = false;
                    st.custom_edit_hwnd = custom_edit_hwnd;
                    st.custom_edit_visible = false;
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
        WM_CTLCOLOREDIT => {
            let edit_info = UI.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .map(|st| (st.rate_edit_hwnd, st.custom_edit_hwnd, st.rate_edit_brush))
            });
            if let Some((rate_hwnd, custom_hwnd, brush)) = edit_info {
                if (l_param == rate_hwnd || l_param == custom_hwnd) && brush != 0 {
                    let hdc = w_param as isize;
                    unsafe {
                        SetTextColor(hdc, C_TEXT);
                        SetBkColor(hdc, C_CARD_ALT);
                    }
                    return brush;
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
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
            let (edit_hwnd, custom_hwnd, old_font) = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let Some(st) = guard.as_mut() else {
                    return (0, 0, 0);
                };
                st.dpi = new_dpi;
                st.rate_edit_rect = None;
                st.custom_edit_rect = None;
                (st.rate_edit_hwnd, st.custom_edit_hwnd, st.rate_edit_font)
            });
            if edit_hwnd != 0 || custom_hwnd != 0 {
                let new_font = make_font(11, new_dpi, FW_NORMAL);
                if new_font != 0 {
                    if edit_hwnd != 0 {
                        unsafe { SendMessageW(edit_hwnd, WM_SETFONT, new_font as usize, 1) };
                    }
                    if custom_hwnd != 0 {
                        unsafe { SendMessageW(custom_hwnd, WM_SETFONT, new_font as usize, 1) };
                    }
                    UI.with(|slot| {
                        if let Some(st) = slot.borrow_mut().as_mut() {
                            st.rate_edit_font = new_font;
                        }
                    });
                    if old_font != 0 {
                        unsafe { DeleteObject(old_font) };
                    }
                }
            }
            if l_param != 0 {
                let rc = unsafe { &*(l_param as *const Rect) };
                let w = (rc.right - rc.left).max(1);
                let h = (rc.bottom - rc.top).max(1);
                unsafe {
                    SetWindowPos(hwnd, 0, rc.left, rc.top, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
                }
            }
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_TIMER => {
            let state = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let st = guard.as_mut()?;
                let running = st.speedtest.is_running();
                let mut need_repaint = false;
                let mut kill_speed_timer = false;
                if w_param == TIMER_REFRESH_ID || w_param == TIMER_SPEEDTEST_ID {
                    if !running && st.speedtest_was_running {
                        st.speedtest_was_running = false;
                        st.speedtest_clear_at = Some(Instant::now() + SPEEDTEST_AUTO_CLEAR);
                        need_repaint = true;
                        kill_speed_timer = true;
                    } else if !running {
                        if let Some(deadline) = st.speedtest_clear_at {
                            if Instant::now() >= deadline {
                                st.speedtest_clear_at = None;
                                st.speedtest.reset_idle();
                                need_repaint = true;
                            }
                        }
                        kill_speed_timer = true;
                    }
                    if w_param == TIMER_REFRESH_ID && st.active_page == ActivePage::Dashboard {
                        let enabled_count = st.ctx.classifier.rules_snapshot().enabled_agent_count();
                        let hovering_cards = st
                            .mouse_pos
                            .zip(st.carousel_area)
                            .map(|((mx, my), r)| r.contains(mx, my))
                            .unwrap_or(false);
                        if enabled_count > 3
                            && !hovering_cards
                            && st.carousel_last_tick.elapsed() >= CAROUSEL_ROTATE_INTERVAL
                        {
                            st.carousel_offset = (st.carousel_offset + 1) % enabled_count;
                            st.carousel_last_tick = Instant::now();
                        }
                    }
                }
                Some((
                    st.exiting,
                    st.menu_open,
                    st.ctx.shutdown.load(Ordering::SeqCst),
                    running,
                    need_repaint,
                    kill_speed_timer,
                ))
            });
            let Some((exiting, menu_open, shutdown, st_running, st_repaint, kill_speed)) = state
            else {
                return 0;
            };
            if exiting {
                return 0;
            }
            if kill_speed {
                unsafe { KillTimer(hwnd, TIMER_SPEEDTEST_ID) };
            }
            if w_param == TIMER_REFRESH_ID {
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
            } else if w_param == TIMER_SPEEDTEST_ID
                && (st_running || st_repaint)
                && unsafe { IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 }
            {
                unsafe {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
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
                let prev_st_hover = st.speedtest_hovered;
                let now_st_hover = st
                    .speedtest_zone
                    .map(|r| r.contains(x, y))
                    .unwrap_or(false);
                st.speedtest_hovered = now_st_hover;
                st.mouse_pos = Some((x, y));
                let changed =
                    hit != st.hovered || prev_in_chart || now_in_chart || prev_st_hover != now_st_hover;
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
            unsafe { SetFocus(hwnd) };
            0
        }
        WM_MOUSELEAVE => {
            let changed = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let Some(st) = guard.as_mut() else {
                    return false;
                };
                st.tracking_leave = false;
                let had_hover = st.hovered.is_some() || st.speedtest_hovered;
                st.speedtest_hovered = false;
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
        WM_APP_APPLY_RATE => {
            apply_custom_rate_from_edit(hwnd, w_param != 0);
            0
        }
        WM_APP_RESTORE_RATE => {
            let info = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let st = guard.as_mut()?;
                st.rate_notice = None;
                Some((
                    st.rate_edit_hwnd,
                    st.ctx.limiter.config_snapshot().upload_kbps,
                ))
            });
            if let Some((edit_hwnd, kbps)) = info {
                set_rate_edit_text(edit_hwnd, kbps);
            }
            unsafe {
                SetFocus(hwnd);
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_APP_ADD_CUSTOM_EXE => {
            add_custom_exe_from_edit(hwnd);
            0
        }
        WM_APP_CLEAR_CUSTOM_EXE => {
            let custom_hwnd = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let st = guard.as_mut()?;
                st.settings_notice = None;
                Some(st.custom_edit_hwnd)
            });
            if let Some(ch) = custom_hwnd {
                if ch != 0 {
                    let empty = wide("");
                    unsafe { SetWindowTextW(ch, empty.as_ptr()) };
                }
            }
            unsafe {
                SetFocus(hwnd);
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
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
                    KillTimer(hwnd, TIMER_SPEEDTEST_ID);
                }
                let ctx = UI.with(|slot| {
                    slot.borrow_mut().as_mut().map(|st| {
                        st.exiting = true;
                        st.speedtest.cancel();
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
                KillTimer(hwnd, TIMER_SPEEDTEST_ID);
                SendMessageW(hwnd, WM_SETICON, ICON_BIG, 0);
                SendMessageW(hwnd, WM_SETICON, ICON_SMALL, 0);
            }
            let (tray, edit_hwnd, custom_hwnd, edit_font, edit_brush) = UI.with(|slot| {
                slot.borrow_mut()
                    .as_mut()
                    .map(|st| {
                        st.speedtest.cancel();
                        let font = st.rate_edit_font;
                        let brush = st.rate_edit_brush;
                        st.rate_edit_font = 0;
                        st.rate_edit_brush = 0;
                        (
                            st.tray.take(),
                            st.rate_edit_hwnd,
                            st.custom_edit_hwnd,
                            font,
                            brush,
                        )
                    })
                    .unwrap_or((None, 0, 0, 0, 0))
            });
            if edit_hwnd != 0 {
                unsafe { SendMessageW(edit_hwnd, WM_SETFONT, 0, 0) };
            }
            if custom_hwnd != 0 {
                unsafe { SendMessageW(custom_hwnd, WM_SETFONT, 0, 0) };
            }
            if edit_font != 0 {
                unsafe { DeleteObject(edit_font) };
            }
            if edit_brush != 0 {
                unsafe { DeleteObject(edit_brush) };
            }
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
        ButtonAction::SwitchPage(page) => {
            let edits = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let st = guard.as_mut()?;
                let next_page = if page == ActivePage::Settings && st.active_page == ActivePage::Settings {
                    ActivePage::Dashboard
                } else {
                    page
                };
                st.active_page = next_page;
                st.hovered = None;
                st.pressed = None;
                if next_page != ActivePage::Dashboard {
                    st.upload_plot = None;
                    st.freq_plot = None;
                    st.carousel_area = None;
                }
                if next_page != ActivePage::Settings {
                    st.settings_notice = None;
                }
                Some((next_page, st.rate_edit_hwnd, st.custom_edit_hwnd))
            });
            if let Some((next_page, rate_eh, custom_eh)) = edits {
                if next_page != ActivePage::Dashboard {
                    sync_rate_edit_layout(rate_eh, None, false);
                }
                if next_page != ActivePage::Settings {
                    sync_custom_edit_layout(custom_eh, None, false);
                }
                unsafe { SetFocus(hwnd) };
            }
        }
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
        ButtonAction::SetRate(kbps) => {
            let edit_hwnd = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let st = guard.as_mut()?;
                st.ctx.limiter.set_upload_kbps(kbps);
                if let Some(wd) = &st.ctx.windivert {
                    wd.set_upload_kbps(kbps);
                }
                st.rate_notice = None;
                Some(st.rate_edit_hwnd)
            });
            if let Some(eh) = edit_hwnd {
                set_rate_edit_text(eh, kbps);
            }
        }
        ButtonAction::ApplyCustomRate => {
            apply_custom_rate_from_edit(hwnd, false);
            return;
        }
        ButtonAction::SpeedTestProbe => {
            let started = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let st = guard.as_mut()?;
                if st.speedtest.start(SpeedTestMode::ConnectivityOnly) {
                    st.speedtest_was_running = true;
                    st.speedtest_clear_at = None;
                    st.speedtest_hovered = false;
                    Some(true)
                } else {
                    Some(false)
                }
            }).unwrap_or(false);
            if started {
                unsafe { SetTimer(hwnd, TIMER_SPEEDTEST_ID, TIMER_SPEEDTEST_MS, 0) };
            }
        }
        ButtonAction::SpeedTestStart => {
            let started = UI.with(|slot| {
                let mut guard = slot.borrow_mut();
                let st = guard.as_mut()?;
                if st.speedtest.start(SpeedTestMode::Full) {
                    st.speedtest_was_running = true;
                    st.speedtest_clear_at = None;
                    st.speedtest_hovered = false;
                    Some(true)
                } else {
                    Some(false)
                }
            }).unwrap_or(false);
            if started {
                unsafe { SetTimer(hwnd, TIMER_SPEEDTEST_ID, TIMER_SPEEDTEST_MS, 0) };
            }
        }
        ButtonAction::SpeedTestStop => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow().as_ref() {
                    st.speedtest.cancel();
                }
            });
        }
        ButtonAction::CarouselPrev => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    let count = st.ctx.classifier.rules_snapshot().enabled_agent_count();
                    if count > 3 {
                        st.carousel_offset = (st.carousel_offset + count - 1) % count;
                        st.carousel_last_tick = Instant::now();
                    }
                }
            });
        }
        ButtonAction::CarouselNext => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    let count = st.ctx.classifier.rules_snapshot().enabled_agent_count();
                    if count > 3 {
                        st.carousel_offset = (st.carousel_offset + 1) % count;
                        st.carousel_last_tick = Instant::now();
                    }
                }
            });
        }
        ButtonAction::ToggleAgent(agent) => {
            let ctx = UI.with(|slot| slot.borrow().as_ref().map(|st| Arc::clone(&st.ctx)));
            if let Some(ctx) = ctx {
                let notice = match ctx.classifier.toggle_agent(agent) {
                    Ok(enabled) => {
                        let st_text = if enabled { "已啟用監控" } else { "已取消監控" };
                        (format!("{}: {st_text}", agent.label()), false)
                    }
                    Err(msg) => (msg, true),
                };
                UI.with(|slot| {
                    if let Some(st) = slot.borrow_mut().as_mut() {
                        st.settings_notice = Some(notice);
                    }
                });
            }
        }
        ButtonAction::AddCustomExe => {
            add_custom_exe_from_edit(hwnd);
            return;
        }
        ButtonAction::RemoveCustomIdx(idx) => {
            let info = UI.with(|slot| {
                let guard = slot.borrow();
                let st = guard.as_ref()?;
                let exe = st.settings_custom_keys.get(idx)?.clone();
                Some((Arc::clone(&st.ctx), exe))
            });
            if let Some((ctx, exe)) = info {
                let notice = match ctx.classifier.remove_custom_exe(&exe) {
                    Ok(_) => (format!("已移除自訂監控: {exe}"), false),
                    Err(msg) => (msg, true),
                };
                UI.with(|slot| {
                    if let Some(st) = slot.borrow_mut().as_mut() {
                        st.settings_notice = Some(notice);
                    }
                });
            }
        }
        ButtonAction::ToggleAppRow(idx) => {
            let info = UI.with(|slot| {
                let guard = slot.borrow();
                let st = guard.as_ref()?;
                let (exe, agent) = st.settings_app_rows.get(idx)?.clone();
                Some((Arc::clone(&st.ctx), exe, agent))
            });
            if let Some((ctx, exe, agent_opt)) = info {
                let notice = if let Some(agent) = agent_opt {
                    match ctx.classifier.toggle_agent(agent) {
                        Ok(enabled) => {
                            let s = if enabled { "已啟用監控" } else { "已取消監控" };
                            (format!("{}: {s}", agent.label()), false)
                        }
                        Err(msg) => (msg, true),
                    }
                } else {
                    let rules = ctx.classifier.rules_snapshot();
                    if rules.has_custom_exe(&exe) {
                        match ctx.classifier.remove_custom_exe(&exe) {
                            Ok(_) => (format!("已取消監控: {exe}"), false),
                            Err(msg) => (msg, true),
                        }
                    } else {
                        match ctx.classifier.add_custom_exe(&exe) {
                            Ok(norm) => (format!("已加入監控: {norm}"), false),
                            Err(msg) => (msg, true),
                        }
                    }
                };
                UI.with(|slot| {
                    if let Some(st) = slot.borrow_mut().as_mut() {
                        st.settings_notice = Some(notice);
                    }
                });
            }
        }
        ButtonAction::ToggleAppsFilter => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.settings_unmonitored_only = !st.settings_unmonitored_only;
                    st.settings_apps_page = 0;
                }
            });
        }
        ButtonAction::ClearAppsHistory => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.ctx.stats.clear_app_usage();
                    st.settings_apps_page = 0;
                    st.settings_notice = Some(("已清空應用流量紀錄".to_string(), false));
                }
            });
        }
        ButtonAction::AppsPagePrev => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.settings_apps_page = st.settings_apps_page.saturating_sub(1);
                }
            });
        }
        ButtonAction::AppsPageNext => {
            UI.with(|slot| {
                if let Some(st) = slot.borrow_mut().as_mut() {
                    st.settings_apps_page = st.settings_apps_page.saturating_add(1);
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
        st.speedtest.cancel();
        Some(Arc::clone(&st.ctx))
    });
    if let Some(ctx) = ctx {
        unsafe {
            KillTimer(hwnd, TIMER_REFRESH_ID);
            KillTimer(hwnd, TIMER_SPEEDTEST_ID);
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

fn measure_text_w(hdc: isize, text: &str) -> i32 {
    if text.is_empty() {
        return 0;
    }
    let w = wide(text);
    let mut sz = Point { x: 0, y: 0 };
    unsafe {
        GetTextExtentPoint32W(hdc, w.as_ptr(), (w.len() - 1) as i32, &mut sz);
    }
    sz.x.max(0)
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
        let active_page = st.active_page;
        let lim = st.ctx.limiter.config_snapshot();
        let env_mounted = st.ctx.env_mgr.is_mounted();
        let is_wd = st.ctx.config.mode == RunMode::WinDivert;
        let listen_str = if is_wd {
            "全域封包攔截".to_string()
        } else {
            st.ctx.listen.to_string()
        };
        let hovered = st.hovered;
        let mouse_pos = st.mouse_pos;
        let edit_hwnd = st.rate_edit_hwnd;
        let custom_edit_hwnd = st.custom_edit_hwnd;
        let rules_snap = st.ctx.classifier.rules_snapshot();
        let speed_snap = st.speedtest.snapshot();
        let speedtest_hovered = st.speedtest_hovered;
        let carousel_offset = st.carousel_offset;
        let (
            snap,
            waiting_total,
            env_err,
            rate_notice,
            settings_data,
        ) = match active_page {
            ActivePage::Dashboard => {
                let snap = st.ctx.stats.snapshot();
                let gate_waiting = st.ctx.gate.waiting();
                let wd_queued = st
                    .ctx
                    .windivert
                    .as_ref()
                    .map(|w| w.queued_packets())
                    .unwrap_or(0);
                (
                    Some(snap),
                    lim.queued_waiters + gate_waiting + wd_queued,
                    st.last_env_notice.clone(),
                    st.rate_notice.clone(),
                    None,
                )
            }
            ActivePage::Settings => (
                None,
                0,
                None,
                None,
                Some((
                    rules_snap.clone(),
                    st.ctx.stats.app_usage_snapshot(),
                    st.settings_notice.clone(),
                    st.settings_unmonitored_only,
                    st.settings_apps_page,
                )),
            ),
        };
        Some((
            dpi,
            active_page,
            rules_snap,
            snap,
            speed_snap,
            speedtest_hovered,
            carousel_offset,
            settings_data,
            lim.upload_kbps,
            lim.paused,
            is_wd,
            env_mounted,
            waiting_total,
            listen_str,
            hovered,
            mouse_pos,
            env_err,
            rate_notice,
            edit_hwnd,
            custom_edit_hwnd,
        ))
    });

    if let Some((
        dpi,
        active_page,
        rules_snap,
        snap,
        speed_snap,
        speedtest_hovered,
        carousel_offset,
        settings_data,
        cap_kbps,
        paused,
        is_wd,
        env_mounted,
        waiting_total,
        listen_str,
        hovered,
        mouse_pos,
        env_err,
        rate_notice,
        edit_hwnd,
        custom_edit_hwnd,
    )) = input
    {
        let mut buttons = Vec::with_capacity(32);
        let mut upload_plot = None;
        let mut freq_plot = None;
        let mut speedtest_zone = None;
        let mut carousel_area = None;
        let mut edit_target_rect = None;
        let mut custom_edit_target_rect = None;
        let mut custom_keys_out = Vec::new();
        let mut app_rows_out = Vec::new();
        let mut clamped_page = 0usize;
        match active_page {
            ActivePage::Dashboard => {
                if let Some(ref s) = snap {
                    render_dashboard(
                        mem_dc,
                        width,
                        height,
                        dpi,
                        active_page,
                        &rules_snap,
                        s,
                        &speed_snap,
                        speedtest_hovered,
                        carousel_offset,
                        cap_kbps,
                        paused,
                        is_wd,
                        env_mounted,
                        waiting_total,
                        &listen_str,
                        hovered,
                        mouse_pos,
                        env_err.as_deref(),
                        rate_notice.as_deref(),
                        &mut buttons,
                        &mut upload_plot,
                        &mut freq_plot,
                        &mut speedtest_zone,
                        &mut carousel_area,
                        &mut edit_target_rect,
                    );
                }
            }
            ActivePage::Settings => {
                if let Some((ref rules, ref apps, ref notice, unmon_only, apps_page)) = settings_data
                {
                    clamped_page = render_settings(
                        mem_dc,
                        width,
                        height,
                        dpi,
                        active_page,
                        rules,
                        apps,
                        &speed_snap,
                        speedtest_hovered,
                        notice.as_ref().map(|(s, e)| (s.as_str(), *e)),
                        unmon_only,
                        apps_page,
                        paused,
                        is_wd,
                        env_mounted,
                        &listen_str,
                        hovered,
                        &mut buttons,
                        &mut speedtest_zone,
                        &mut custom_edit_target_rect,
                        &mut custom_keys_out,
                        &mut app_rows_out,
                    );
                }
            }
        }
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
                st.speedtest_zone = speedtest_zone;
                st.carousel_area = carousel_area;
                if active_page == ActivePage::Settings {
                    st.settings_custom_keys = custom_keys_out;
                    st.settings_app_rows = app_rows_out;
                    st.settings_apps_page = clamped_page;
                }
            }
        });
        sync_rate_edit_layout(
            edit_hwnd,
            edit_target_rect,
            active_page == ActivePage::Dashboard,
        );
        sync_custom_edit_layout(
            custom_edit_hwnd,
            custom_edit_target_rect,
            active_page == ActivePage::Settings,
        );
    }

    unsafe {
        BitBlt(screen_dc, 0, 0, width, height, mem_dc, 0, 0, SRCCOPY);
        SelectObject(mem_dc, old_bmp);
        DeleteObject(bmp);
        DeleteDC(mem_dc);
        EndPaint(hwnd, &ps);
    }
}

fn format_short_mbps(bps: u64) -> String {
    let kbps = (bps as f64) * 8.0 / 1000.0;
    if kbps >= 1000.0 {
        format!("{:.1}M", kbps / 1000.0)
    } else {
        format!("{:.0}k", kbps)
    }
}

fn format_inline_speedtest(snap: &SpeedTestSnapshot) -> (String, u32) {
    if snap.running {
        return match snap.phase {
            SpeedTestPhase::Downloading => (
                format!("測速 ↓ {}", format_rate_bps(snap.current_down_bps)),
                C_CODEX,
            ),
            SpeedTestPhase::Uploading => (
                format!("測速 ↑ {}", format_rate_bps(snap.current_up_bps)),
                C_AGY,
            ),
            _ => ("連通偵測中...".to_string(), C_AGY),
        };
    }
    if snap.phase == SpeedTestPhase::Cancelled {
        return ("已停止".to_string(), C_MUTED);
    }
    let col = connectivity_color(snap.connectivity);
    if snap.connectivity != ConnectivityStatus::Online {
        return (snap.connectivity.label().to_string(), col);
    }
    let rtt = snap
        .latency_ms
        .map(|ms| format!(" {ms}ms"))
        .unwrap_or_default();
    if snap.avg_down_bps > 0 || snap.avg_up_bps > 0 {
        (
            format!(
                "正常{rtt} · ↓{} ↑{}",
                format_short_mbps(snap.avg_down_bps),
                format_short_mbps(snap.avg_up_bps)
            ),
            col,
        )
    } else {
        (format!("正常{rtt}"), col)
    }
}

#[allow(clippy::too_many_arguments)]
fn render_header(
    hdc: isize,
    width: i32,
    dpi: u32,
    active_page: ActivePage,
    speed_snap: &SpeedTestSnapshot,
    speedtest_hovered: bool,
    paused: bool,
    is_wd: bool,
    env_mounted: bool,
    listen_str: &str,
    hovered: Option<ButtonAction>,
    f_title: isize,
    f_semi: isize,
    f_small: isize,
    radius: i32,
    buttons: &mut Vec<HitButton>,
    out_speedtest_zone: &mut Option<Rect>,
) -> (i32, i32) {
    let s = |v: i32| scale(v, dpi);
    let pad = s(14);
    let y_head = pad;
    let head_h = s(40);
    let title_rc = Rect::new(pad, y_head, s(82), head_h);
    unsafe { SelectObject(hdc, f_title) };
    draw_text(
        hdc,
        title_rc,
        "網路匝道",
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    if active_page != ActivePage::Dashboard {
        buttons.push(HitButton {
            rect: title_rc,
            action: ButtonAction::SwitchPage(ActivePage::Dashboard),
        });
    }

    unsafe { SelectObject(hdc, f_semi) };
    let status_pill = Rect::new(pad + s(82), y_head + s(8), s(58), s(24));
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
    let env_pill = Rect::new(status_pill.right + s(6), y_head + s(8), s(72), s(24));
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

    let listen_rect = Rect::new(env_pill.right + s(8), y_head, s(104), head_h);
    draw_text(
        hdc,
        listen_rect,
        listen_str,
        C_DIM,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    unsafe { SelectObject(hdc, f_semi) };
    let btn_settings = Rect::new(width - pad - s(56), y_head + s(6), s(56), s(28));
    let btn_pause = if is_wd {
        Rect::new(btn_settings.left - s(8) - s(64), y_head + s(6), s(64), s(28))
    } else {
        let btn_env = Rect::new(btn_settings.left - s(8) - s(82), y_head + s(6), s(82), s(28));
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
    let set_act = ButtonAction::SwitchPage(ActivePage::Settings);
    let set_active = active_page == ActivePage::Settings;
    let set_fill = if set_active {
        C_BTN_ACTIVE
    } else if hovered == Some(set_act) {
        C_BTN_HOVER
    } else {
        C_BTN
    };
    let set_border = if set_active { C_AGY } else { C_BORDER };
    draw_round_card(hdc, btn_settings, set_fill, set_border, radius);
    draw_text(
        hdc,
        btn_settings,
        "設定",
        if set_active { C_TEXT } else { C_MUTED },
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
    buttons.push(HitButton {
        rect: btn_settings,
        action: set_act,
    });

    let st_x = listen_rect.right + s(8);
    let st_y = y_head + s(6);
    let st_h = s(28);
    let max_st_w = (btn_pause.left - s(10) - st_x).max(s(80));
    unsafe { SelectObject(hdc, f_small) };
    if speed_snap.running {
        let (text, col) = format_inline_speedtest(speed_snap);
        let stop_w = s(34);
        let pill_w = (s(26) + measure_text_w(hdc, &text)).clamp(s(96), (max_st_w - stop_w - s(5)).max(s(96)));
        let pill_rc = Rect::new(st_x, st_y, pill_w, st_h);
        draw_round_card(hdc, pill_rc, C_CARD_ALT, col, radius);
        fill_rect_color(hdc, Rect::new(st_x + s(9), st_y + s(11), s(6), s(6)), col);
        draw_text(
            hdc,
            Rect::new(st_x + s(19), st_y, (pill_w - s(25)).max(0), st_h),
            &text,
            col,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let stop_rc = Rect::new(pill_rc.right + s(5), st_y, stop_w, st_h);
        draw_button(hdc, stop_rc, "停", ButtonAction::SpeedTestStop, hovered, true, radius, buttons);
        *out_speedtest_zone = None;
    } else if speedtest_hovered {
        let bw = s(52);
        let bgap = s(5);
        let r1 = Rect::new(st_x, st_y, bw, st_h);
        let r2 = Rect::new(r1.right + bgap, st_y, bw, st_h);
        let zone = Rect::new(st_x, st_y, bw * 2 + bgap, st_h);
        unsafe { SelectObject(hdc, f_semi) };
        draw_button(hdc, r1, "連通", ButtonAction::SpeedTestProbe, hovered, false, radius, buttons);
        let speed_fill = if hovered == Some(ButtonAction::SpeedTestStart) {
            rgb(8, 145, 178)
        } else {
            C_BTN_ACTIVE
        };
        draw_round_card(hdc, r2, speed_fill, C_AGY, radius);
        draw_text(hdc, r2, "速度", C_TEXT, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        buttons.push(HitButton {
            rect: r2,
            action: ButtonAction::SpeedTestStart,
        });
        *out_speedtest_zone = Some(zone);
    } else if speed_snap.phase != SpeedTestPhase::Idle {
        let (text, col) = format_inline_speedtest(speed_snap);
        let pill_w = (s(28) + measure_text_w(hdc, &text)).clamp(s(96), max_st_w);
        let pill_rc = Rect::new(st_x, st_y, pill_w, st_h);
        draw_round_card(hdc, pill_rc, C_CARD_ALT, col, radius);
        fill_rect_color(hdc, Rect::new(st_x + s(9), st_y + s(11), s(6), s(6)), col);
        draw_text(
            hdc,
            Rect::new(st_x + s(19), st_y, (pill_w - s(25)).max(0), st_h),
            &text,
            col,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        *out_speedtest_zone = Some(pill_rc);
    } else {
        let btn_rc = Rect::new(st_x, st_y, s(74), st_h);
        draw_round_card(hdc, btn_rc, C_BTN, C_BORDER, radius);
        unsafe { SelectObject(hdc, f_semi) };
        draw_text(hdc, btn_rc, "網路測速", C_MUTED, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        *out_speedtest_zone = Some(btn_rc);
    }
    (y_head, head_h)
}

#[allow(clippy::too_many_arguments)]
fn render_dashboard(
    hdc: isize,
    width: i32,
    height: i32,
    dpi: u32,
    active_page: ActivePage,
    rules: &MonitorRules,
    snap: &StatsSnapshot,
    speed_snap: &SpeedTestSnapshot,
    speedtest_hovered: bool,
    carousel_offset: usize,
    cap_kbps: u64,
    paused: bool,
    is_wd: bool,
    env_mounted: bool,
    waiting_total: usize,
    listen_str: &str,
    hovered: Option<ButtonAction>,
    mouse_pos: Option<(i32, i32)>,
    env_err: Option<&str>,
    rate_notice: Option<&str>,
    buttons: &mut Vec<HitButton>,
    out_upload_plot: &mut Option<Rect>,
    out_freq_plot: &mut Option<Rect>,
    out_speedtest_zone: &mut Option<Rect>,
    out_carousel_area: &mut Option<Rect>,
    out_edit_rect: &mut Option<Rect>,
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

    let mut old_font: isize = 0;
    select_font(hdc, f_title, &mut old_font);
    let (y_head, head_h) = render_header(
        hdc,
        width,
        dpi,
        active_page,
        speed_snap,
        speedtest_hovered,
        paused,
        is_wd,
        env_mounted,
        listen_str,
        hovered,
        f_title,
        f_semi,
        f_small,
        radius,
        buttons,
        out_speedtest_zone,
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
        ("上傳", format_rate_bps(snap.current_upload_bps), C_AGY, s(86)),
        ("上限", cap_str, C_CAP, s(80)),
        ("下載", format_rate_bps(snap.current_download_bps), C_CODEX, s(86)),
        ("連線", snap.active_tunnels.to_string(), C_TEXT, s(38)),
        ("排隊", waiting_total.to_string(), if waiting_total > 0 { C_CLAUDE } else { C_TEXT }, s(38)),
        ("次/分", snap.req_per_min.to_string(), C_TEXT, s(44)),
    ];
    let mut kx = pad + s(12);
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
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        kx += kw;
    }

    let ph = s(24);
    let py = y_bar + (bar_h - ph) / 2;
    let apply_w = s(38);
    let edit_w = s(56);
    let edit_gap = s(4);
    let section_gap = s(8);
    let pw = s(40);
    let pgap = s(4);
    let total_pw = pw * 6 + pgap * 5;
    let right_edge = width - pad - s(12);
    let btn_apply = Rect::new(right_edge - apply_w, py, apply_w, ph);
    let edit_card = Rect::new(btn_apply.left - edit_gap - edit_w, py, edit_w, ph);
    let mut px = edit_card.left - section_gap - total_pw;

    unsafe { SelectObject(hdc, f_small) };
    let mut matched_preset = false;
    for (kbps, label) in PRESET_RATES {
        let pr = Rect::new(px, py, pw, ph);
        let active = cap_kbps == kbps;
        if active {
            matched_preset = true;
        }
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

    let edit_border = if rate_notice.is_some() {
        C_CAP
    } else if !matched_preset {
        C_AGY
    } else {
        C_BORDER
    };
    draw_round_card(hdc, edit_card, C_CARD_ALT, edit_border, s(5));
    *out_edit_rect = Some(Rect {
        left: edit_card.left + s(4),
        top: edit_card.top + s(4),
        right: edit_card.right - s(4),
        bottom: edit_card.bottom - s(3),
    });
    let apply_act = ButtonAction::ApplyCustomRate;
    let apply_fill = if hovered == Some(apply_act) {
        C_BTN_HOVER
    } else {
        C_BTN
    };
    draw_round_card(hdc, btn_apply, apply_fill, C_BORDER, s(5));
    draw_text(hdc, btn_apply, "套用", C_TEXT, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    buttons.push(HitButton {
        rect: btn_apply,
        action: apply_act,
    });

    let y_cards = y_bar + bar_h + gap;
    let card_h = s(86);
    let card_w = ((inner_w - gap * 3) / 4).max(0);
    let cap_bps = if cap_kbps > 0 {
        cap_kbps.saturating_mul(125).max(1)
    } else {
        375_000
    };
    let agent_cards = build_enabled_agent_cards(rules);
    let has_carousel = agent_cards.len() > 3;
    let carousel_w = card_w * 3 + gap * 2;
    *out_carousel_area = if has_carousel {
        Some(Rect::new(pad, y_cards, carousel_w, card_h))
    } else {
        None
    };
    let other_card = DashboardCard {
        lane_idx: CUSTOM_BUCKET_IDX,
        label: "其他",
        color: C_OTHER,
    };
    let left_count = agent_cards.len().min(3);
    for slot_i in 0..3 {
        let slot_w = if left_count == 0 {
            carousel_w
        } else if !has_carousel && left_count < 3 {
            if slot_i >= left_count {
                continue;
            }
            ((carousel_w - gap * (left_count.saturating_sub(1) as i32)) / left_count as i32).max(0)
        } else {
            card_w
        };
        let cx = pad + slot_i as i32 * (slot_w + gap);
        if left_count == 0 {
            if slot_i > 0 {
                continue;
            }
            let cr = Rect::new(cx, y_cards, slot_w, card_h);
            draw_round_card(hdc, cr, C_CARD, C_BORDER, radius);
            unsafe { SelectObject(hdc, f_small) };
            draw_text(
                hdc,
                cr,
                "未勾選 AI Agent，請點擊右上「設定」選擇監控項目",
                C_MUTED,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            continue;
        }
        let card_idx = if has_carousel {
            (carousel_offset + slot_i) % agent_cards.len()
        } else {
            slot_i
        };
        let card_info = &agent_cards[card_idx];
        let g = &snap.lanes[card_info.lane_idx];
        let cr = Rect::new(cx, y_cards, slot_w, card_h);
        draw_round_card(hdc, cr, C_CARD, C_BORDER, radius);
        fill_rect_color(hdc, Rect::new(cx + s(1), y_cards + s(8), s(3), card_h - s(16)), card_info.color);

        let show_arrows = has_carousel && slot_i == 2;
        let conn_w = s(50);
        let arrow_reserve = if show_arrows { s(42) } else { 0 };
        unsafe { SelectObject(hdc, f_semi) };
        draw_text(
            hdc,
            Rect::new(cx + s(12), y_cards + s(8), (slot_w - s(24) - conn_w - arrow_reserve).max(0), s(18)),
            card_info.label,
            card_info.color,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        unsafe { SelectObject(hdc, f_small) };
        draw_text(
            hdc,
            Rect::new(cx + slot_w - conn_w - s(10), y_cards + s(8), conn_w, s(18)),
            &format!("{} 連線", g.active_tunnels),
            C_MUTED,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
        if show_arrows {
            let aw = s(17);
            let ah = s(16);
            let ay = y_cards + s(9);
            let r_next = Rect::new(cx + slot_w - conn_w - s(12) - aw, ay, aw, ah);
            let r_prev = Rect::new(r_next.left - s(3) - aw, ay, aw, ah);
            draw_button(hdc, r_prev, "‹", ButtonAction::CarouselPrev, hovered, false, s(4), buttons);
            draw_button(hdc, r_next, "›", ButtonAction::CarouselNext, hovered, false, s(4), buttons);
        }

        unsafe { SelectObject(hdc, f_kpi) };
        draw_text(
            hdc,
            Rect::new(cx + s(12), y_cards + s(27), slot_w - s(24), s(22)),
            &format_rate_bps(g.current_upload_bps),
            C_TEXT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let bar_x = cx + s(12);
        let bar_y = y_cards + s(53);
        let bar_tot_w = (slot_w - s(24)).max(0);
        fill_rect_color(hdc, Rect::new(bar_x, bar_y, bar_tot_w, s(4)), C_GRID);
        let frac = ((g.current_upload_bps as f64) / (cap_bps as f64)).clamp(0.0, 1.0);
        let fill_w = (bar_tot_w as f64 * frac).round() as i32;
        if fill_w > 0 {
            fill_rect_color(hdc, Rect::new(bar_x, bar_y, fill_w, s(4)), card_info.color);
        }
        unsafe { SelectObject(hdc, f_small) };
        draw_text(
            hdc,
            Rect::new(cx + s(12), y_cards + s(62), slot_w - s(24), s(16)),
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

    let ox = pad + 3 * (card_w + gap);
    let ow = (width - pad - ox).max(0);
    let og = &snap.lanes[other_card.lane_idx];
    let ocr = Rect::new(ox, y_cards, ow, card_h);
    draw_round_card(hdc, ocr, C_CARD, C_BORDER, radius);
    fill_rect_color(hdc, Rect::new(ox + s(1), y_cards + s(8), s(3), card_h - s(16)), other_card.color);
    unsafe { SelectObject(hdc, f_semi) };
    draw_text(
        hdc,
        Rect::new(ox + s(12), y_cards + s(8), (ow - s(70)).max(0), s(18)),
        other_card.label,
        other_card.color,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    unsafe { SelectObject(hdc, f_small) };
    draw_text(
        hdc,
        Rect::new(ox + ow - s(60), y_cards + s(8), s(50), s(18)),
        &format!("{} 連線", og.active_tunnels),
        C_MUTED,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
    );
    unsafe { SelectObject(hdc, f_kpi) };
    draw_text(
        hdc,
        Rect::new(ox + s(12), y_cards + s(27), (ow - s(24)).max(0), s(22)),
        &format_rate_bps(og.current_upload_bps),
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    let obar_x = ox + s(12);
    let obar_y = y_cards + s(53);
    let obar_tot_w = (ow - s(24)).max(0);
    fill_rect_color(hdc, Rect::new(obar_x, obar_y, obar_tot_w, s(4)), C_GRID);
    let ofrac = ((og.current_upload_bps as f64) / (cap_bps as f64)).clamp(0.0, 1.0);
    let ofill_w = (obar_tot_w as f64 * ofrac).round() as i32;
    if ofill_w > 0 {
        fill_rect_color(hdc, Rect::new(obar_x, obar_y, ofill_w, s(4)), other_card.color);
    }
    unsafe { SelectObject(hdc, f_small) };
    draw_text(
        hdc,
        Rect::new(ox + s(12), y_cards + s(62), (ow - s(24)).max(0), s(16)),
        &format!(
            "{} 次 | {}/分 | ↑{} ↓{}",
            og.request_count,
            og.req_per_min,
            format_bytes(og.upload_bytes),
            format_bytes(og.download_bytes)
        ),
        C_MUTED,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let mut chart_cards = agent_cards;
    chart_cards.push(other_card);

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
        &chart_cards,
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
        &chart_cards,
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
    let foot_left = if let Some(msg) = rate_notice {
        format!("上限設定錯誤: {msg}")
    } else if let Some(err) = env_err {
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
        if rate_notice.is_some() || env_err.is_some() {
            C_CAP
        } else {
            C_DIM
        },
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
    cards: &[DashboardCard],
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
        Rect::new(card.left + s(12), card.top + s(8), s(96), s(18)),
        "即時上傳速率",
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    unsafe { SelectObject(hdc, f_small) };
    let mut legends: Vec<(&str, u32)> = cards
        .iter()
        .map(|c| (c.label, c.color))
        .collect();
    legends.push(("總計", C_TOTAL));
    legends.push(("上限", C_CAP));
    let min_lx = card.left + s(106);
    let right_margin = s(12);
    let max_legend_w = (card.right - right_margin - min_lx).max(s(80));
    let mut row_items: Vec<Vec<(&str, u32, i32)>> = vec![Vec::new()];
    let mut row_w = 0i32;
    let item_gap = s(8);
    for (label, col) in legends {
        let lw = s(11) + measure_text_w(hdc, label) + s(2);
        let add_w = if row_w == 0 { lw } else { lw + item_gap };
        if row_w > 0 && row_w + add_w > max_legend_w && row_items.len() < 2 {
            row_items.push(Vec::new());
            row_w = 0;
        }
        let cur = row_items.last_mut().unwrap();
        let next_add = if row_w == 0 { lw } else { lw + item_gap };
        if row_w + next_add <= max_legend_w {
            row_w += next_add;
            cur.push((label, col, lw));
        }
    }
    let extra_row_h = if row_items.len() > 1 { s(15) } else { 0 };
    for (r_idx, items) in row_items.iter().enumerate() {
        let ly = card.top + s(8) + r_idx as i32 * s(15);
        let mut lx = card.right - right_margin;
        for (label, col, lw) in items.iter().rev() {
            lx -= *lw;
            draw_text(
                hdc,
                Rect::new(lx + s(10), ly, (lw - s(10)).max(0), s(16)),
                label,
                C_MUTED,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            fill_rect_color(hdc, Rect::new(lx, ly + s(5), s(7), s(6)), *col);
            lx -= item_gap;
        }
    }

    let plot_l = card.left + s(56);
    let plot_r = card.right - s(12);
    let plot_t = card.top + s(34) + extra_row_h;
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
        let total_bps: u64 = sample
            .lane_upload_bps
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add);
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
            Rect::new(card.left + s(4), gy - s(8), s(48), s(16)),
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
        draw_series(C_TOTAL, 1, &|h| {
            h.lane_upload_bps
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add)
        });
        for c in cards.iter().rev() {
            let li = c.lane_idx;
            draw_series(c.color, 2, &|h| h.lane_upload_bps[li]);
        }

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
                let total_bps: u64 = sample
                    .lane_upload_bps
                    .iter()
                    .copied()
                    .fold(0u64, u64::saturating_add);
                let ms_sz = s(6);
                let ms_half = ms_sz / 2;
                for c in cards.iter().rev() {
                    let bps = sample.lane_upload_bps[c.lane_idx];
                    if bps > 0 {
                        let y = plot_b
                            - ((to_kbps(bps) / max_kbps).clamp(0.0, 1.0) * plot_h as f64).round()
                                as i32;
                        fill_rect_color(hdc, Rect::new(hx - ms_half, y - ms_half, ms_sz, ms_sz), c.color);
                    }
                }
                let total_y = plot_b
                    - ((to_kbps(total_bps) / max_kbps).clamp(0.0, 1.0) * plot_h as f64).round()
                        as i32;
                fill_rect_color(hdc, Rect::new(hx - ms_half, total_y - ms_half, ms_sz, ms_sz), C_TOTAL);
                let ago = n - 1 - idx;
                let title = if ago == 0 {
                    "現在".to_string()
                } else {
                    format!("-{ago}s")
                };
                let mut rows = Vec::with_capacity(cards.len() + 2);
                rows.push(("總計", format!("{:.0} kbps", to_kbps(total_bps)), C_TOTAL));
                for c in cards.iter().take(6) {
                    rows.push((
                        c.label,
                        format!("{:.0} kbps", to_kbps(sample.lane_upload_bps[c.lane_idx])),
                        c.color,
                    ));
                }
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
    cards: &[DashboardCard],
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
        let sum: u64 = h.lane_reqs.iter().copied().fold(0u64, u64::saturating_add);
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
    for (i, h) in slice.iter().enumerate() {
        let bx = plot_l + (i as f64 * slot_w).round() as i32 + 1;
        let mut cur_b = plot_b;
        for c in cards {
            let cnt = h.lane_reqs[c.lane_idx];
            if cnt == 0 {
                continue;
            }
            let bh = ((cnt as f64 / max_req as f64) * plot_h as f64).round() as i32;
            let bh = bh.max(2).min(cur_b - plot_t);
            if bh > 0 {
                fill_rect_color(hdc, Rect::new(bx, cur_b - bh, bar_w, bh), c.color);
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
        let total: u64 = sample
            .lane_reqs
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add);
        let mut rows = Vec::with_capacity(cards.len() + 1);
        rows.push(("合計", format!("{total} 次"), C_TOTAL));
        for c in cards.iter().take(6) {
            rows.push((c.label, format!("{} 次", sample.lane_reqs[c.lane_idx]), c.color));
        }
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
    let fixed_w = s(88 + 92 + 50 + 52 + 68 + 68 + 74 + 54);
    let target_w = (inner_w - fixed_w).max(s(120));

    let cols = [
        ("AI", s(88), DT_LEFT),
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
        let (ai_label, ai_color) = match t.agent {
            Some(agent) => (agent.label().to_string(), agent_color(agent)),
            None if t.group == AiGroup::Other && !t.bypass => {
                ("自訂".to_string(), rgb(203, 213, 225))
            }
            None => (t.group.label().to_string(), group_color(t.group)),
        };
        let cells = [
            (ai_label, ai_color),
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

fn connectivity_color(status: ConnectivityStatus) -> u32 {
    match status {
        ConnectivityStatus::Unknown => C_MUTED,
        ConnectivityStatus::Online => C_GREEN,
        ConnectivityStatus::CaptivePortal => C_CLAUDE,
        ConnectivityStatus::DnsError | ConnectivityStatus::Timeout | ConnectivityStatus::Offline => {
            C_CAP
        }
    }
}

fn draw_checkbox_mark(hdc: isize, box_rc: Rect, checked: bool, dpi: u32) {
    let s = |v: i32| scale(v, dpi);
    draw_round_card(
        hdc,
        box_rc,
        if checked { C_BTN_ACTIVE } else { C_BG },
        if checked { C_AGY } else { C_BORDER },
        s(3),
    );
    if !checked {
        return;
    }
    let pen = unsafe { CreatePen(PS_SOLID, s(2).max(1), C_TEXT) };
    let old = unsafe { SelectObject(hdc, pen) };
    let cx = box_rc.left;
    let cy = box_rc.top;
    let bw = box_rc.right - box_rc.left;
    let bh = box_rc.bottom - box_rc.top;
    let x1 = cx + bw * 22 / 100;
    let y1 = cy + bh * 52 / 100;
    let x2 = cx + bw * 44 / 100;
    let y2 = cy + bh * 74 / 100;
    let x3 = cx + bw * 78 / 100;
    let y3 = cy + bh * 28 / 100;
    unsafe {
        MoveToEx(hdc, x1, y1, std::ptr::null_mut());
        LineTo(hdc, x2, y2);
        LineTo(hdc, x3, y3);
        SelectObject(hdc, old);
        DeleteObject(pen);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_settings(
    hdc: isize,
    width: i32,
    height: i32,
    dpi: u32,
    active_page: ActivePage,
    rules: &MonitorRules,
    apps: &[AppUsageSnapshot],
    speed_snap: &SpeedTestSnapshot,
    speedtest_hovered: bool,
    notice: Option<(&str, bool)>,
    unmonitored_only: bool,
    requested_page: usize,
    paused: bool,
    is_wd: bool,
    env_mounted: bool,
    listen_str: &str,
    hovered: Option<ButtonAction>,
    buttons: &mut Vec<HitButton>,
    out_speedtest_zone: &mut Option<Rect>,
    out_custom_edit_rect: &mut Option<Rect>,
    out_custom_keys: &mut Vec<String>,
    out_app_rows: &mut Vec<(String, Option<AgentId>)>,
) -> usize {
    let s = |v: i32| scale(v, dpi);
    let pad = s(14);
    let gap = s(10);
    let radius = s(8);
    let inner_w = (width - pad * 2).max(0);

    fill_rect_color(hdc, Rect::new(0, 0, width, height), C_BG);

    let f_title = make_font(18, dpi, FW_BOLD);
    let f_body = make_font(12, dpi, FW_NORMAL);
    let f_semi = make_font(12, dpi, FW_SEMIBOLD);
    let f_small = make_font(11, dpi, FW_NORMAL);

    let mut old_font: isize = 0;
    select_font(hdc, f_title, &mut old_font);
    let (y_head, head_h) = render_header(
        hdc,
        width,
        dpi,
        active_page,
        speed_snap,
        speedtest_hovered,
        paused,
        is_wd,
        env_mounted,
        listen_str,
        hovered,
        f_title,
        f_semi,
        f_small,
        radius,
        buttons,
        out_speedtest_zone,
    );

    let y_agents = y_head + head_h + gap;
    let agents_h = s(142);
    draw_round_card(hdc, Rect::new(pad, y_agents, inner_w, agents_h), C_CARD, C_BORDER, radius);

    unsafe { SelectObject(hdc, f_semi) };
    draw_text(
        hdc,
        Rect::new(pad + s(12), y_agents + s(8), s(160), s(18)),
        "AI Agent 監控規則",
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    unsafe { SelectObject(hdc, f_small) };
    draw_text(
        hdc,
        Rect::new(pad + s(170), y_agents + s(8), (inner_w - s(182)).max(0), s(18)),
        "勾選即納入上傳公平限速與統計；取消勾選立即放行",
        C_MUTED,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let cols_n = 4i32;
    let gap_x = s(8);
    let gap_y = s(6);
    let cell_w = ((inner_w - s(24) - gap_x * (cols_n - 1)) / cols_n).max(80);
    let cell_h = s(30);
    let grid_y = y_agents + s(32);
    for (idx, agent) in AgentId::ALL.iter().enumerate() {
        let col = (idx as i32) % cols_n;
        let row = (idx as i32) / cols_n;
        let cx = pad + s(12) + col * (cell_w + gap_x);
        let cy = grid_y + row * (cell_h + gap_y);
        let rc = Rect::new(cx, cy, cell_w, cell_h);
        let checked = rules.is_agent_enabled(*agent);
        let act = ButtonAction::ToggleAgent(*agent);
        let fill = if hovered == Some(act) {
            C_BTN_HOVER
        } else {
            C_CARD_ALT
        };
        let border = if checked { C_AGY } else { C_BORDER };
        draw_round_card(hdc, rc, fill, border, s(6));
        let box_sz = s(14);
        draw_checkbox_mark(
            hdc,
            Rect::new(cx + s(8), cy + (cell_h - box_sz) / 2, box_sz, box_sz),
            checked,
            dpi,
        );
        unsafe { SelectObject(hdc, f_semi) };
        draw_text(
            hdc,
            Rect::new(cx + s(28), cy, s(76), cell_h),
            agent.label(),
            if checked { C_TEXT } else { C_MUTED },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        unsafe { SelectObject(hdc, f_small) };
        let hint_x = cx + s(100);
        let hint_w = (rc.right - s(6) - hint_x).max(0);
        draw_text(
            hdc,
            Rect::new(hint_x, cy, hint_w, cell_h),
            agent.hint(),
            C_DIM,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        buttons.push(HitButton { rect: rc, action: act });
    }
    let summary_x = pad + s(12) + 3 * (cell_w + gap_x);
    let summary_y = grid_y + 2 * (cell_h + gap_y);
    unsafe { SelectObject(hdc, f_small) };
    draw_text(
        hdc,
        Rect::new(summary_x, summary_y, cell_w, cell_h),
        &format!("已啟用 {} / {} 項", rules.enabled_agent_count(), AgentId::ALL.len()),
        C_MUTED,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    let y_custom = y_agents + agents_h + gap;
    let custom_h = s(44);
    draw_round_card(hdc, Rect::new(pad, y_custom, inner_w, custom_h), C_CARD, C_BORDER, radius);

    let add_w = s(48);
    let edit_w = s(134);
    let ctrl_h = s(24);
    let ctrl_y = y_custom + (custom_h - ctrl_h) / 2;
    let btn_add = Rect::new(width - pad - s(12) - add_w, ctrl_y, add_w, ctrl_h);
    let edit_card = Rect::new(btn_add.left - s(6) - edit_w, ctrl_y, edit_w, ctrl_h);

    unsafe { SelectObject(hdc, f_semi) };
    draw_text(
        hdc,
        Rect::new(pad + s(12), y_custom, s(64), custom_h),
        "自訂程式",
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );

    let chip_area_r = edit_card.left - s(10);
    let mut chip_x = pad + s(78);
    unsafe { SelectObject(hdc, f_small) };
    if rules.custom_exes.is_empty() {
        draw_text(
            hdc,
            Rect::new(chip_x, y_custom, (chip_area_r - chip_x).max(0), custom_h),
            "尚未新增（可手動輸入或從下方清單點擊加入）",
            C_MUTED,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    } else {
        let mut hidden_count = 0usize;
        for (i, exe) in rules.custom_exes.iter().enumerate() {
            let label = format!("{exe} ×");
            let approx_w = (s(14) + label.chars().count() as i32 * s(6)).clamp(s(62), s(148));
            if chip_x + approx_w > chip_area_r - s(28) && hidden_count == 0 && i < rules.custom_exes.len() {
                hidden_count = rules.custom_exes.len() - i;
                break;
            }
            let cr = Rect::new(chip_x, ctrl_y, approx_w, ctrl_h);
            let act = ButtonAction::RemoveCustomIdx(i);
            let fill = if hovered == Some(act) {
                rgb(127, 29, 29)
            } else {
                C_CARD_ALT
            };
            let border = if hovered == Some(act) { C_CAP } else { C_AGY };
            draw_round_card(hdc, cr, fill, border, s(5));
            draw_text(
                hdc,
                Rect::new(cr.left + s(4), cr.top, (approx_w - s(8)).max(0), ctrl_h),
                &label,
                C_TEXT,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            buttons.push(HitButton { rect: cr, action: act });
            out_custom_keys.push(exe.clone());
            chip_x += approx_w + s(5);
        }
        if hidden_count > 0 {
            draw_text(
                hdc,
                Rect::new(chip_x, ctrl_y, s(32), ctrl_h),
                &format!("+{hidden_count}"),
                C_MUTED,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        }
    }

    let edit_border = match notice {
        Some((_, true)) => C_CAP,
        _ => C_BORDER,
    };
    draw_round_card(hdc, edit_card, C_CARD_ALT, edit_border, s(5));
    *out_custom_edit_rect = Some(Rect {
        left: edit_card.left + s(6),
        top: edit_card.top + s(4),
        right: edit_card.right - s(6),
        bottom: edit_card.bottom - s(3),
    });
    let add_fill = if hovered == Some(ButtonAction::AddCustomExe) {
        rgb(8, 145, 178)
    } else {
        C_BTN_ACTIVE
    };
    draw_round_card(hdc, btn_add, add_fill, C_AGY, s(5));
    draw_text(hdc, btn_add, "加入", C_TEXT, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    buttons.push(HitButton {
        rect: btn_add,
        action: ButtonAction::AddCustomExe,
    });

    let y_foot = height - s(26);
    let y_apps = y_custom + custom_h + gap;
    let apps_h = (y_foot - s(6) - y_apps).max(s(120));
    draw_round_card(hdc, Rect::new(pad, y_apps, inner_w, apps_h), C_CARD, C_BORDER, radius);

    let mut active_count = 0usize;
    let mut unmon_up_bps = 0u64;
    let mut unmon_dl_bps = 0u64;
    let mut filtered: Vec<(&AppUsageSnapshot, Option<AgentId>, bool)> = Vec::new();
    for app in apps {
        let agent_opt = crate::proc_lookup::classify_agent(&app.exe_name);
        let is_mon = rules.is_exe_monitored(&app.exe_name);
        if app.active {
            active_count += 1;
        }
        if !is_mon {
            unmon_up_bps = unmon_up_bps.saturating_add(app.current_upload_bps);
            unmon_dl_bps = unmon_dl_bps.saturating_add(app.current_download_bps);
        }
        if !unmonitored_only || !is_mon {
            filtered.push((app, agent_opt, is_mon));
        }
    }

    let head_y = y_apps + s(7);
    let btn_clear = Rect::new(width - pad - s(12) - s(64), head_y, s(64), s(22));
    let btn_filter = Rect::new(btn_clear.left - s(6) - s(76), head_y, s(76), s(22));
    unsafe { SelectObject(hdc, f_semi) };
    draw_text(
        hdc,
        Rect::new(pad + s(12), head_y, s(120), s(22)),
        "當前網路應用分析",
        C_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    unsafe { SelectObject(hdc, f_small) };
    draw_text(
        hdc,
        Rect::new(pad + s(134), head_y, (btn_filter.left - s(10) - (pad + s(134))).max(0), s(22)),
        &format!(
            "使用中 {active_count} 個 | 未監控合計 ↑{} ↓{}",
            format_rate_bps(unmon_up_bps),
            format_rate_bps(unmon_dl_bps)
        ),
        C_MUTED,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );

    let col_head_y = y_apps + s(34);
    let col_head_h = s(22);
    let row_h = s(24).max(1);
    let start_y = col_head_y + col_head_h + s(5);
    let max_rows = ((y_apps + apps_h - s(8) - start_y) / row_h).max(1) as usize;
    let total_pages = filtered.len().div_ceil(max_rows).max(1);
    let cur_page = requested_page.min(total_pages - 1);

    if total_pages > 1 {
        let btn_next = Rect::new(btn_filter.left - s(6) - s(24), head_y, s(24), s(22));
        let btn_prev = Rect::new(btn_next.left - s(4) - s(24), head_y, s(24), s(22));
        draw_button(hdc, btn_prev, "▲", ButtonAction::AppsPagePrev, hovered, false, s(5), buttons);
        draw_button(hdc, btn_next, "▼", ButtonAction::AppsPageNext, hovered, false, s(5), buttons);
        draw_text(
            hdc,
            Rect::new(btn_prev.left - s(44), head_y, s(40), s(22)),
            &format!("{}/{total_pages}", cur_page + 1),
            C_DIM,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
    }

    draw_button(
        hdc,
        btn_filter,
        if unmonitored_only { "僅未監控" } else { "顯示全部" },
        ButtonAction::ToggleAppsFilter,
        hovered,
        false,
        s(5),
        buttons,
    );
    draw_button(
        hdc,
        btn_clear,
        "清空紀錄",
        ButtonAction::ClearAppsHistory,
        hovered,
        false,
        s(5),
        buttons,
    );

    let inner_l = pad + s(12);
    let inner_r = width - pad - s(12);
    let table_inner_w = (inner_r - inner_l).max(100);
    let fixed_w = s(70 + 76 + 76 + 68 + 68 + 62 + 86);
    let exe_w = (table_inner_w - fixed_w).max(s(120));
    let cols = [
        ("程式名稱", exe_w, DT_LEFT),
        ("狀態", s(70), DT_LEFT),
        ("上傳", s(76), DT_RIGHT),
        ("下載", s(76), DT_RIGHT),
        ("累計↑", s(68), DT_RIGHT),
        ("累計↓", s(68), DT_RIGHT),
        ("分類", s(62), DT_CENTER),
        ("操作", s(86), DT_CENTER),
    ];

    unsafe { SelectObject(hdc, f_semi) };
    let mut cx = inner_l;
    for (title, cw, align) in cols {
        draw_text(
            hdc,
            Rect::new(cx, col_head_y, cw, col_head_h),
            title,
            C_MUTED,
            align | DT_VCENTER | DT_SINGLELINE,
        );
        cx += cw;
    }

    let line_pen = unsafe { CreatePen(PS_SOLID, 1, C_GRID) };
    let old_pen = unsafe { SelectObject(hdc, line_pen) };
    draw_line(hdc, inner_l, col_head_y + col_head_h + s(2), inner_r, col_head_y + col_head_h + s(2));
    unsafe {
        SelectObject(hdc, old_pen);
        DeleteObject(line_pen);
    }

    if filtered.is_empty() {
        unsafe { SelectObject(hdc, f_small) };
        draw_text(
            hdc,
            Rect::new(inner_l, start_y + s(12), table_inner_w, s(24)),
            "尚未偵測到外網應用流量（請保持網路活動後自動更新）",
            C_MUTED,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
    } else {
        let offset = cur_page * max_rows;
        for (i, (app, agent_opt, is_mon)) in filtered.iter().skip(offset).take(max_rows).enumerate()
        {
            let ry = start_y + i as i32 * row_h;
            if i % 2 == 1 {
                fill_rect_color(
                    hdc,
                    Rect::new(pad + s(6), ry, inner_w - s(12), row_h),
                    C_CARD_ALT,
                );
            }
            let display_name = match agent_opt {
                Some(agent) => format!("{} ({})", app.exe_name, agent.label()),
                None => app.exe_name.clone(),
            };
            let status_text = if app.active {
                "傳輸中".to_string()
            } else if app.idle_secs < 60 {
                format!("閒置 {}s", app.idle_secs)
            } else {
                format!("閒置 {}m", app.idle_secs / 60)
            };
            let status_col = if app.active { C_AGY } else { C_DIM };
            let cat_text = if *is_mon { "已監控" } else { "未監控" };
            let cat_col = if *is_mon { C_GREEN } else { C_MUTED };

            let cells = [
                (display_name, C_TEXT),
                (status_text, status_col),
                (
                    format_rate_bps(app.current_upload_bps),
                    if app.current_upload_bps > 0 { C_AGY } else { C_DIM },
                ),
                (
                    format_rate_bps(app.current_download_bps),
                    if app.current_download_bps > 0 { C_CODEX } else { C_DIM },
                ),
                (format_bytes(app.upload_bytes), C_TEXT),
                (format_bytes(app.download_bytes), C_MUTED),
                (cat_text.to_string(), cat_col),
            ];
            unsafe { SelectObject(hdc, f_body) };
            let mut cx = inner_l;
            for ((text, col), (_, cw, align)) in cells.iter().zip(cols.iter().take(7)) {
                draw_text(
                    hdc,
                    Rect::new(cx, ry, *cw, row_h),
                    text,
                    *col,
                    *align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                cx += *cw;
            }
            let op_w = cols[7].1;
            let editable = !app.exe_name.eq_ignore_ascii_case("unknown")
                && !app.exe_name.starts_with("pid:");
            if editable {
                let row_idx = out_app_rows.len();
                out_app_rows.push((app.exe_name.clone(), *agent_opt));
                let act = ButtonAction::ToggleAppRow(row_idx);
                let br = Rect::new(cx + s(6), ry + s(2), op_w - s(12), (row_h - s(4)).max(12));
                let fill = if hovered == Some(act) {
                    if *is_mon { rgb(127, 29, 29) } else { C_BTN_ACTIVE }
                } else {
                    C_BTN
                };
                let border = if *is_mon { C_BORDER } else { C_AGY };
                draw_round_card(hdc, br, fill, border, s(4));
                unsafe { SelectObject(hdc, f_small) };
                draw_text(
                    hdc,
                    br,
                    if *is_mon { "取消監控" } else { "加入監控" },
                    C_TEXT,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
                buttons.push(HitButton { rect: br, action: act });
            } else {
                unsafe { SelectObject(hdc, f_small) };
                draw_text(
                    hdc,
                    Rect::new(cx, ry, op_w, row_h),
                    "--",
                    C_DIM,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            }
        }
    }

    unsafe { SelectObject(hdc, f_small) };
    let (foot_left, foot_col) = match notice {
        Some((msg, true)) => (format!("設定錯誤: {msg}"), C_CAP),
        Some((msg, false)) => (msg.to_string(), C_GREEN),
        None => (
            "設定儲存於 %LOCALAPPDATA%\\NetRamp\\settings.tsv | 共用行程如 Code.exe 請自行斟酌加入".to_string(),
            C_DIM,
        ),
    };
    draw_text(
        hdc,
        Rect::new(pad, y_foot, inner_w - s(160), s(18)),
        &foot_left,
        foot_col,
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
    cur_page
}
