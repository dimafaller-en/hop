//! Нативная карточка-поповер Hop по левому клику на значок в трее.
//! Стиль Windows 11: скруглённые углы DWM, автотема (светлая/тёмная), Segoe UI,
//! тонкая нейтральная рамка, без цветных боковых полос и скруглённых плашек.

use std::ffi::c_void;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};

use hop_core::Core;
use hop_core::settings::ExitSetting;
use hop_core::state::{Level, ProbeResult, Snapshot, Verdict};
use windows::Win32::Foundation::{COLORREF, FreeLibrary, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_ESCAPE,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{s, w};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};

use crate::{autorun, view};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopAction {
    Exit(ExitSetting),
    ToggleSysproxy,
    ToggleAds,
    ToggleAutorun,
    CheckNow,
    OpenSettings,
    OpenDiagnostics,
    OpenSubscription,
    OpenLog,
    OpenConfig,
    CopyMainProxy,
    CopyAgProxy,
    CopyDiagnostics,
    OpenUpdate,
    Quit,
}

static HWND_OPEN: AtomicIsize = AtomicIsize::new(0);
const WM_REFRESH: u32 = WM_APP + 2;
const WM_DIAG_READY: u32 = WM_APP + 3;
const WM_MOUSELEAVE: u32 = 0x02A3;
const TIMER_DIAG_COPIED: usize = 1;
const TIMER_PROXY_COPIED: usize = 2;

#[derive(Clone)]
struct Hit {
    rect: RECT,
    action: PopAction,
    enabled: bool,
}

#[derive(Default)]
struct DiagSlot {
    closed: bool,
    report: Option<String>,
}

struct Ctx {
    core: Arc<Core>,
    dispatch: Arc<dyn Fn(PopAction) + Send + Sync>,
    hits: Vec<Hit>,
    hover: Option<usize>,
    tracking: bool,
    dpi: i32,
    diag_busy: bool,
    diag_copied: bool,
    diag_pending: Arc<Mutex<DiagSlot>>,
    diag_timer_active: bool,
    proxy_targets: [String; 2],
    proxy_copied: Option<u8>,
    proxy_timer_active: bool,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn is_dark_theme() -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            KEY_READ,
        )
        .and_then(|k| k.get_value::<u32, _>("AppsUseLightTheme"))
        .map(|v| v == 0)
        .unwrap_or(false)
}

fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

struct Palette {
    bg: COLORREF,
    border: COLORREF,
    divider: COLORREF,
    hover: COLORREF,
    text: COLORREF,
    muted: COLORREF,
    disabled: COLORREF,
    green: COLORREF,
    yellow: COLORREF,
    red: COLORREF,
    gray: COLORREF,
}

fn palette() -> Palette {
    if is_dark_theme() {
        Palette {
            bg: rgb(32, 32, 32),
            border: rgb(58, 58, 58),
            divider: rgb(48, 48, 48),
            hover: rgb(46, 46, 46),
            text: rgb(243, 243, 243),
            muted: rgb(162, 162, 162),
            disabled: rgb(108, 108, 108),
            green: rgb(63, 185, 80),
            yellow: rgb(227, 179, 65),
            red: rgb(248, 81, 73),
            gray: rgb(138, 138, 138),
        }
    } else {
        Palette {
            bg: rgb(250, 250, 250),
            border: rgb(216, 216, 216),
            divider: rgb(234, 234, 234),
            hover: rgb(238, 238, 238),
            text: rgb(26, 26, 26),
            muted: rgb(104, 104, 104),
            disabled: rgb(166, 166, 166),
            green: rgb(46, 160, 67),
            yellow: rgb(208, 152, 16),
            red: rgb(215, 50, 50),
            gray: rgb(136, 136, 136),
        }
    }
}

fn apply_win11_round_corners(hwnd: HWND) {
    type DwmSetAttr = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
    unsafe {
        let Ok(lib) = LoadLibraryW(w!("dwmapi.dll")) else {
            return;
        };
        if let Some(proc_ptr) = GetProcAddress(lib, s!("DwmSetWindowAttribute")) {
            let f: DwmSetAttr = std::mem::transmute(proc_ptr);
            let pref: u32 = 2; // DWMWCP_ROUND
            let _ = f(hwnd, 33 /* DWMWA_WINDOW_CORNER_PREFERENCE */, &pref as *const _ as *const c_void, 4);
        }
        let _ = FreeLibrary(lib);
    }
}

fn sc(px: i32, dpi: i32) -> i32 {
    (px * dpi + 48) / 96
}

fn compute_height(snap: &Snapshot, dpi: i32) -> i32 {
    let mut h = 14 + 22; // top padding + header
    if view::sub_line(snap).is_some() {
        h += 18;
    }
    h += 10 + 1 + 8; // divider
    let mut svc_rows = 0;
    if snap.targets.anthropic {
        svc_rows += 1;
    }
    if snap.targets.openai {
        svc_rows += 1;
    }
    if snap.targets.antigravity {
        svc_rows += 1;
    }
    h += svc_rows.max(1) * 24;
    h += 8 + 1 + 8; // divider
    h += 28 + 30; // обычные выходы и подписка
    h += 8 + 1 + 6; // divider
    h += 3 * 30; // sysproxy + ads + autorun
    h += 6 + 1 + 6; // divider
    h += 4 * 30; // check+settings, log+folder, copy proxy ports, diagnostics+copy
    if snap.available_update.is_some() {
        h += 6 + 1 + 6 + 30; // divider + update row
    }
    h += 6 + 1 + 6; // divider
    h += 30 + 10; // quit + bottom padding
    sc(h, dpi)
}

struct OpenGuard(isize);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        let _ = HWND_OPEN.compare_exchange(self.0, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

/// Переключить поповер: если открыт — закрыть, иначе открыть рядом с курсором.
pub fn toggle(core: Arc<Core>, dispatch: Arc<dyn Fn(PopAction) + Send + Sync>) {
    let existing = HWND_OPEN.load(Ordering::SeqCst);
    if existing > 0 {
        unsafe {
            let _ = PostMessageW(Some(HWND(existing as *mut _)), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        return;
    }
    if HWND_OPEN
        .compare_exchange(0, -1, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let mut pt = POINT::default();
    unsafe {
        let _ = GetCursorPos(&mut pt);
    }
    std::thread::spawn(move || {
        let mut guard = OpenGuard(-1);
        unsafe { run(core, dispatch, pt, &mut guard) };
    });
}

/// Перерисовать открытый поповер при обновлении состояния.
pub fn notify_updated() {
    let h = HWND_OPEN.load(Ordering::SeqCst);
    if h > 0 {
        unsafe {
            let _ = PostMessageW(Some(HWND(h as *mut _)), WM_REFRESH, WPARAM(0), LPARAM(0));
        }
    }
}

/// Закрыть поповер (например, перед выходом из приложения).
pub fn close() {
    let h = HWND_OPEN.load(Ordering::SeqCst);
    if h > 0 {
        unsafe {
            let _ = PostMessageW(Some(HWND(h as *mut _)), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
    }
}

unsafe fn run(
    core: Arc<Core>,
    dispatch: Arc<dyn Fn(PopAction) + Send + Sync>,
    anchor: POINT,
    guard: &mut OpenGuard,
) {
    unsafe {
        let inst = GetModuleHandleW(None).unwrap_or_default();
        let class = w!("HopTrayPopover");
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wndproc),
            hInstance: inst.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassExW(&wc);

        let screen_dc = GetDC(None);
        let dpi = if !screen_dc.is_invalid() {
            let d = GetDeviceCaps(Some(screen_dc), LOGPIXELSX);
            let _ = ReleaseDC(None, screen_dc);
            if d > 0 { d } else { 96 }
        } else {
            96
        };

        let snap = core.snapshot();
        let w = sc(316, dpi);
        let h = compute_height(&snap, dpi);

        let mut work = RECT::default();
        let mon = MonitorFromPoint(anchor, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if !mon.is_invalid() && GetMonitorInfoW(mon, &mut mi).as_bool() {
            work = mi.rcWork;
        } else {
            let _ = SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                Some(&mut work as *mut _ as *mut c_void),
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
            );
        }
        let pad = sc(8, dpi);
        let min_x = work.left + pad;
        let max_x = (work.right - w - pad).max(min_x);
        let x = (anchor.x - w / 2).clamp(min_x, max_x);
        let min_y = work.top + pad;
        let max_y = (work.bottom - h - pad).max(min_y);
        let y = if anchor.y > work.bottom {
            max_y
        } else {
            (anchor.y - h - pad).clamp(min_y, max_y)
        };

        let ctx = Box::into_raw(Box::new(Ctx {
            core,
            dispatch,
            hits: Vec::new(),
            hover: None,
            tracking: false,
            dpi,
            diag_busy: false,
            diag_copied: false,
            diag_pending: Arc::new(Mutex::new(DiagSlot::default())),
            diag_timer_active: false,
            proxy_targets: [String::new(), String::new()],
            proxy_copied: None,
            proxy_timer_active: false,
        }));

        let Ok(hwnd) = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            class,
            w!("Hop"),
            WS_POPUP,
            x,
            y,
            w,
            h,
            None,
            None,
            Some(inst.into()),
            Some(ctx as *const _),
        ) else {
            drop(Box::from_raw(ctx));
            return;
        };

        let raw = hwnd.0 as isize;
        HWND_OPEN.store(raw, Ordering::SeqCst);
        guard.0 = raw;
        apply_win11_round_corners(hwnd);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        drop(Box::from_raw(ctx));
    }
}

unsafe fn get_ctx<'a>(hwnd: HWND) -> Option<&'a mut Ctx> {
    unsafe {
        let p = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Ctx;
        p.as_mut()
    }
}

unsafe fn make_font(dpi: i32, px: i32, weight: i32) -> HFONT {
    unsafe {
        let mut lf = LOGFONTW {
            lfHeight: -sc(px, dpi),
            lfWeight: weight,
            lfQuality: CLEARTYPE_QUALITY,
            ..Default::default()
        };
        let face = wide("Segoe UI");
        let n = face.len().min(lf.lfFaceName.len());
        lf.lfFaceName[..n].copy_from_slice(&face[..n]);
        CreateFontIndirectW(&lf)
    }
}

unsafe fn fill_rect(hdc: HDC, r: RECT, color: COLORREF) {
    unsafe {
        let br = CreateSolidBrush(color);
        let _ = FillRect(hdc, &r, br);
        let _ = DeleteObject(br.into());
    }
}

unsafe fn draw_dot(hdc: HDC, cx: i32, cy: i32, radius: i32, color: COLORREF) {
    unsafe {
        let br = CreateSolidBrush(color);
        let pen = CreatePen(PS_SOLID, 1, color);
        let old_b = SelectObject(hdc, br.into());
        let old_p = SelectObject(hdc, pen.into());
        let _ = Ellipse(hdc, cx - radius, cy - radius, cx + radius, cy + radius);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
        let _ = DeleteObject(br.into());
        let _ = DeleteObject(pen.into());
    }
}

unsafe fn draw_text_rect(hdc: HDC, text: &str, mut r: RECT, color: COLORREF, flags: DRAW_TEXT_FORMAT) {
    unsafe {
        let mut w = wide(text);
        w.pop();
        let _ = SetTextColor(hdc, color);
        let _ = DrawTextW(hdc, &mut w, &mut r, flags | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
    }
}

fn dot_color_level(level: Level, pal: &Palette) -> COLORREF {
    match level {
        Level::Green => pal.green,
        Level::Yellow => pal.yellow,
        Level::Red => pal.red,
        Level::Gray => pal.gray,
    }
}

fn dot_color_probe(p: Option<ProbeResult>, pal: &Palette) -> COLORREF {
    match p {
        None => pal.gray,
        Some(ProbeResult { verdict: Verdict::Allows, .. }) => pal.green,
        Some(_) => pal.red,
    }
}

unsafe fn paint(hwnd: HWND, c: &mut Ctx) {
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let hdc_screen = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let cw = rc.right - rc.left;
        let ch = rc.bottom - rc.top;

        let hdc = CreateCompatibleDC(Some(hdc_screen));
        let bmp = CreateCompatibleBitmap(hdc_screen, cw, ch);
        let old_bmp = SelectObject(hdc, bmp.into());
        let _ = SetBkMode(hdc, TRANSPARENT);

        let pal = palette();
        let dpi = c.dpi;
        let s = |v: i32| sc(v, dpi);
        let pad_x = s(14);

        fill_rect(hdc, rc, pal.bg);

        let f_reg = make_font(dpi, 13, FW_NORMAL.0 as i32);
        let f_bold = make_font(dpi, 13, FW_SEMIBOLD.0 as i32);
        let f_small = make_font(dpi, 12, FW_NORMAL.0 as i32);
        let old_font = SelectObject(hdc, f_reg.into());

        let snap = c.core.snapshot();
        let sys_on = c.core.system_proxy_enabled();
        let ads_on = c.core.ads_block_enabled();
        let auto_on = autorun::is_enabled();
        let prev_hover = c.hover;
        c.hits.clear();

        let mut y = s(14);

        // 1. Шапка: цветная точка + активный выход + время
        let header_h = s(22);
        draw_dot(hdc, pad_x + s(5), y + header_h / 2, s(4), dot_color_level(snap.level(), &pal));
        let regular_exit = view::has_regular_exit(&snap);
        let title = if !regular_exit && snap.subscription_active {
            "Выбор по подписке".to_string()
        } else if !snap.has_any() {
            "Сервер не добавлен".to_string()
        } else {
            let down = snap.error().is_some() || view::current_check(&snap).is_some_and(|ch| !ch.good());
            match snap.current {
                Some(k) if !down => view::exit_label(&snap, k),
                _ => "Нет связи".to_string(),
            }
        };
        let time_str = snap
            .checked_at
            .map(|t| t.format("%H:%M").to_string())
            .unwrap_or_default();
        SelectObject(hdc, f_bold.into());
        draw_text_rect(
            hdc,
            &title,
            RECT { left: pad_x + s(16), top: y, right: cw - pad_x - s(46), bottom: y + header_h },
            pal.text,
            DT_LEFT | DT_END_ELLIPSIS,
        );
        SelectObject(hdc, f_small.into());
        draw_text_rect(
            hdc,
            &time_str,
            RECT { left: cw - pad_x - s(46), top: y, right: cw - pad_x, bottom: y + header_h },
            pal.muted,
            DT_RIGHT,
        );
        y += header_h;

        if let Some(sub) = view::sub_line(&snap) {
            let sub_h = s(18);
            let sub_col = if snap.error().is_some() { pal.red } else { pal.muted };
            draw_text_rect(
                hdc,
                &sub,
                RECT { left: pad_x, top: y, right: cw - pad_x, bottom: y + sub_h },
                sub_col,
                DT_LEFT | DT_END_ELLIPSIS,
            );
            y += sub_h;
        }

        // Разделитель
        y += s(10);
        fill_rect(hdc, RECT { left: pad_x, top: y, right: cw - pad_x, bottom: y + 1 }, pal.divider);
        y += s(9);

        // 2. Сервисы и пинг (мс)
        let cur_chk = view::current_check(&snap);
        let services = [
            ("Anthropic", snap.targets.anthropic, cur_chk.and_then(|x| x.anthropic)),
            ("OpenAI", snap.targets.openai, cur_chk.and_then(|x| x.openai)),
            ("Antigravity", snap.targets.antigravity, cur_chk.and_then(|x| x.antigravity)),
        ];
        for (name, enabled, res) in services {
            if !enabled {
                continue;
            }
            let row_h = s(24);
            draw_dot(hdc, pad_x + s(5), y + row_h / 2, s(3), dot_color_probe(res, &pal));
            SelectObject(hdc, f_reg.into());
            draw_text_rect(
                hdc,
                name,
                RECT { left: pad_x + s(16), top: y, right: cw / 2 + s(10), bottom: y + row_h },
                pal.text,
                DT_LEFT,
            );
            let st_txt = if !regular_exit { "—".to_string() } else { view::probe_status(res) };
            let st_col = match res {
                Some(r) if !r.ok() => pal.red,
                _ => pal.muted,
            };
            SelectObject(hdc, f_small.into());
            draw_text_rect(
                hdc,
                &st_txt,
                RECT { left: cw / 2, top: y, right: cw - pad_x, bottom: y + row_h },
                st_col,
                DT_RIGHT,
            );
            y += row_h;
        }

        // Разделитель
        y += s(8);
        fill_rect(hdc, RECT { left: pad_x, top: y, right: cw - pad_x, bottom: y + 1 }, pal.divider);
        y += s(9);

        // 3. Переключение выхода (inline без рамок и цветных плашек)
        let exit_h = s(28);
        let col_w = (cw - pad_x * 2) / 4;
        let exits = [
            ("Авто", ExitSetting::Auto, regular_exit),
            ("UDP", ExitSetting::OwnUdp, snap.has_own_udp()),
            ("TCP", ExitSetting::Own, snap.has_own()),
            ("Прокси", ExitSetting::Proxy, snap.has_proxy()),
        ];
        for (i, (label, setting, enabled)) in exits.into_iter().enumerate() {
            let r = RECT {
                left: pad_x + (i as i32) * col_w,
                top: y,
                right: pad_x + ((i as i32) + 1) * col_w,
                bottom: y + exit_h,
            };
            let idx = c.hits.len();
            c.hits.push(Hit { rect: r, action: PopAction::Exit(setting), enabled });
            if enabled && prev_hover == Some(idx) {
                fill_rect(hdc, r, pal.hover);
            }
            let active = snap.setting == setting;
            SelectObject(hdc, if active { f_bold.into() } else { f_reg.into() });
            let txt = if active { format!("● {label}") } else { label.to_string() };
            let col = if !enabled { pal.disabled } else if active { pal.text } else { pal.muted };
            draw_text_rect(hdc, &txt, r, col, DT_CENTER);
        }
        y += exit_h;

        let subscription = RECT { left: s(6), top: y, right: cw - s(6), bottom: y + s(30) };
        let index = c.hits.len();
        c.hits.push(Hit { rect: subscription, action: PopAction::OpenSubscription, enabled: true });
        if prev_hover == Some(index) {
            fill_rect(hdc, subscription, pal.hover);
        }
        SelectObject(hdc, f_reg.into());
        draw_text_rect(
            hdc,
            "Подписка…",
            RECT { left: pad_x, right: cw - pad_x, ..subscription },
            pal.text,
            DT_LEFT,
        );
        y += s(30);

        // Разделитель
        y += s(8);
        fill_rect(hdc, RECT { left: pad_x, top: y, right: cw - pad_x, bottom: y + 1 }, pal.divider);
        y += s(7);

        // 4. Переключатели
        let toggles = [
            ("Системный прокси для ИИ", sys_on, PopAction::ToggleSysproxy),
            ("Блокировать рекламу", ads_on, PopAction::ToggleAds),
            ("Запускать вместе с Windows", auto_on, PopAction::ToggleAutorun),
        ];
        for (label, checked, action) in toggles {
            let row_h = s(30);
            let r = RECT { left: s(6), top: y, right: cw - s(6), bottom: y + row_h };
            let idx = c.hits.len();
            c.hits.push(Hit { rect: r, action, enabled: true });
            if prev_hover == Some(idx) {
                fill_rect(hdc, r, pal.hover);
            }
            SelectObject(hdc, f_reg.into());
            draw_text_rect(
                hdc,
                label,
                RECT { left: pad_x, top: y, right: cw - pad_x - s(22), bottom: y + row_h },
                pal.text,
                DT_LEFT,
            );
            draw_text_rect(
                hdc,
                if checked { "✓" } else { "" },
                RECT { left: cw - pad_x - s(22), top: y, right: cw - pad_x, bottom: y + row_h },
                pal.green,
                DT_RIGHT,
            );
            y += row_h;
        }

        // Разделитель
        y += s(6);
        fill_rect(hdc, RECT { left: pad_x, top: y, right: cw - pad_x, bottom: y + 1 }, pal.divider);
        y += s(7);

        // 5. Действия в две колонки
        let half = (cw - s(12)) / 2;
        let action_rows = [
            (
                ("Проверить сейчас", PopAction::CheckNow, snap.has_any()),
                ("Настройки…", PopAction::OpenSettings, true),
            ),
            (
                ("Открыть журнал", PopAction::OpenLog, true),
                ("Папка настроек", PopAction::OpenConfig, true),
            ),
        ];
        for ((l1, a1, e1), (l2, a2, e2)) in action_rows {
            let row_h = s(30);
            for (ci, (label, action, enabled)) in [(l1, a1, e1), (l2, a2, e2)].into_iter().enumerate() {
                let r = RECT {
                    left: s(6) + (ci as i32) * half,
                    top: y,
                    right: if ci == 0 { s(6) + half } else { cw - s(6) },
                    bottom: y + row_h,
                };
                let idx = c.hits.len();
                c.hits.push(Hit { rect: r, action, enabled });
                if enabled && prev_hover == Some(idx) {
                    fill_rect(hdc, r, pal.hover);
                }
                SelectObject(hdc, f_reg.into());
                draw_text_rect(
                    hdc,
                    label,
                    RECT { left: r.left + s(8), top: r.top, right: r.right - s(8), bottom: r.bottom },
                    if enabled { pal.text } else { pal.disabled },
                    DT_LEFT,
                );
            }
            y += row_h;
        }

        // Быстрое копирование адресов локального прокси
        let cfg = c.core.current_config();
        c.proxy_targets = [
            format!("http://127.0.0.1:{}", cfg.main_port),
            format!("http://127.0.0.1:{}", cfg.antigravity_port),
        ];
        let proxy_row_h = s(30);
        let proxy_enabled = !c.diag_busy;
        let proxy_cols = [
            (format!("Прокси :{}", cfg.main_port), PopAction::CopyMainProxy, 0u8),
            (format!("Antigravity :{}", cfg.antigravity_port), PopAction::CopyAgProxy, 1u8),
        ];
        for (ci, (label, action, slot_id)) in proxy_cols.into_iter().enumerate() {
            let r = RECT {
                left: s(6) + (ci as i32) * half,
                top: y,
                right: if ci == 0 { s(6) + half } else { cw - s(6) },
                bottom: y + proxy_row_h,
            };
            let idx = c.hits.len();
            c.hits.push(Hit { rect: r, action, enabled: proxy_enabled });
            if proxy_enabled && prev_hover == Some(idx) {
                fill_rect(hdc, r, pal.hover);
            }
            let copied = c.proxy_copied == Some(slot_id);
            SelectObject(hdc, if copied { f_small.into() } else { f_reg.into() });
            let (text, col) = if copied {
                ("Скопировано ✓", pal.green)
            } else {
                (label.as_str(), if proxy_enabled { pal.text } else { pal.disabled })
            };
            draw_text_rect(
                hdc,
                text,
                RECT { left: r.left + s(8), top: r.top, right: r.right - s(8), bottom: r.bottom },
                col,
                DT_LEFT | DT_END_ELLIPSIS,
            );
        }
        y += proxy_row_h;

        // Окно диагностики и быстрое копирование по-прежнему доступны по одному клику.
        let diag_h = s(30);
        let copy_label = if c.diag_busy {
            ("Собираю отчёт…", pal.muted)
        } else if c.diag_copied {
            ("Скопировано ✓", pal.green)
        } else {
            ("Скопировать отчёт", pal.text)
        };
        let diagnostics = [
            ("Диагностика…", pal.text, PopAction::OpenDiagnostics, true),
            (copy_label.0, copy_label.1, PopAction::CopyDiagnostics, !c.diag_busy),
        ];
        for (i, (label, color, action, enabled)) in diagnostics.into_iter().enumerate() {
            let rect = RECT {
                left: s(6) + (i as i32) * half,
                top: y,
                right: if i == 0 { s(6) + half } else { cw - s(6) },
                bottom: y + diag_h,
            };
            let index = c.hits.len();
            c.hits.push(Hit { rect, action, enabled });
            if enabled && prev_hover == Some(index) {
                fill_rect(hdc, rect, pal.hover);
            }
            SelectObject(hdc, f_reg.into());
            draw_text_rect(
                hdc,
                label,
                RECT { left: rect.left + s(8), right: rect.right - s(8), ..rect },
                color,
                DT_LEFT | DT_END_ELLIPSIS,
            );
        }
        y += diag_h;

        // Опциональный блок обновления
        if let Some(upd) = &snap.available_update {
            y += s(6);
            fill_rect(hdc, RECT { left: pad_x, top: y, right: cw - pad_x, bottom: y + 1 }, pal.divider);
            y += s(7);

            let upd_h = s(30);
            let ur = RECT { left: s(6), top: y, right: cw - s(6), bottom: y + upd_h };
            let uidx = c.hits.len();
            c.hits.push(Hit { rect: ur, action: PopAction::OpenUpdate, enabled: true });
            if prev_hover == Some(uidx) {
                fill_rect(hdc, ur, pal.hover);
            }
            draw_dot(hdc, pad_x + s(5), y + upd_h / 2, s(3), pal.green);
            SelectObject(hdc, f_reg.into());
            draw_text_rect(
                hdc,
                &format!("Доступна версия {}", upd.version),
                RECT { left: pad_x + s(16), top: y, right: cw - pad_x - s(64), bottom: y + upd_h },
                pal.text,
                DT_LEFT | DT_END_ELLIPSIS,
            );
            SelectObject(hdc, f_small.into());
            draw_text_rect(
                hdc,
                "GitHub ↗",
                RECT { left: cw - pad_x - s(64), top: y, right: cw - pad_x, bottom: y + upd_h },
                pal.muted,
                DT_RIGHT,
            );
            y += upd_h;
        }

        // Разделитель + Выйти
        y += s(6);
        fill_rect(hdc, RECT { left: pad_x, top: y, right: cw - pad_x, bottom: y + 1 }, pal.divider);
        y += s(7);

        let quit_h = s(30);
        let qr = RECT { left: s(6), top: y, right: cw - s(6), bottom: y + quit_h };
        let qidx = c.hits.len();
        c.hits.push(Hit { rect: qr, action: PopAction::Quit, enabled: true });
        if prev_hover == Some(qidx) {
            fill_rect(hdc, qr, pal.hover);
        }
        SelectObject(hdc, f_reg.into());
        draw_text_rect(
            hdc,
            "Выйти",
            RECT { left: pad_x, top: y, right: cw - pad_x, bottom: y + quit_h },
            pal.muted,
            DT_LEFT,
        );

        // Тонкая нейтральная рамка по периметру
        let border_br = CreateSolidBrush(pal.border);
        let _ = FrameRect(hdc, &rc, border_br);
        let _ = DeleteObject(border_br.into());

        let _ = BitBlt(hdc_screen, 0, 0, cw, ch, Some(hdc), 0, 0, SRCCOPY);

        SelectObject(hdc, old_font);
        SelectObject(hdc, old_bmp);
        let _ = DeleteObject(f_reg.into());
        let _ = DeleteObject(f_bold.into());
        let _ = DeleteObject(f_small.into());
        let _ = DeleteObject(bmp.into());
        let _ = DeleteDC(hdc);
        let _ = EndPaint(hwnd, &ps);
    }
}

fn copy_diag_and_log(hwnd: Option<HWND>, text: &str) -> bool {
    let ok = crate::clipboard::copy_text(hwnd, text);
    if ok {
        hop_core::applog::log("диагностический отчёт скопирован в буфер обмена");
    } else {
        hop_core::applog::log("не удалось скопировать диагностический отчёт в буфер обмена");
    }
    ok
}

fn hit_at(hits: &[Hit], x: i32, y: i32) -> Option<usize> {
    hits.iter().position(|h| {
        x >= h.rect.left && x < h.rect.right && y >= h.rect.top && y < h.rect.bottom
    })
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_CREATE => {
                let cs = &*(lp.0 as *const CREATESTRUCTW);
                let c = &mut *(cs.lpCreateParams as *mut Ctx);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, c as *mut Ctx as isize);
                LRESULT(0)
            }
            WM_ERASEBKGND => LRESULT(1),
            WM_PAINT => {
                if let Some(c) = get_ctx(hwnd) {
                    paint(hwnd, c);
                }
                LRESULT(0)
            }
            WM_REFRESH => {
                if let Some(c) = get_ctx(hwnd) {
                    let snap = c.core.snapshot();
                    let new_h = compute_height(&snap, c.dpi);
                    let mut wr = RECT::default();
                    if GetWindowRect(hwnd, &mut wr).is_ok() {
                        let cur_h = wr.bottom - wr.top;
                        let cur_w = wr.right - wr.left;
                        if cur_h != new_h {
                            let new_y = (wr.bottom - new_h).max(0);
                            let _ = SetWindowPos(
                                hwnd,
                                None,
                                wr.left,
                                new_y,
                                cur_w,
                                new_h,
                                SWP_NOZORDER | SWP_NOACTIVATE,
                            );
                        }
                    }
                }
                let _ = InvalidateRect(Some(hwnd), None, false);
                LRESULT(0)
            }
            WM_MOUSEMOVE => {
                if let Some(c) = get_ctx(hwnd) {
                    if !c.tracking {
                        let mut tme = TRACKMOUSEEVENT {
                            cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                            dwFlags: TME_LEAVE,
                            hwndTrack: hwnd,
                            dwHoverTime: 0,
                        };
                        let _ = TrackMouseEvent(&mut tme);
                        c.tracking = true;
                    }
                    let x = (lp.0 & 0xffff) as i16 as i32;
                    let y = ((lp.0 >> 16) & 0xffff) as i16 as i32;
                    let h = hit_at(&c.hits, x, y);
                    if h != c.hover {
                        c.hover = h;
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
                LRESULT(0)
            }
            WM_MOUSELEAVE => {
                if let Some(c) = get_ctx(hwnd) {
                    c.tracking = false;
                    if c.hover.is_some() {
                        c.hover = None;
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
                LRESULT(0)
            }
            WM_LBUTTONUP => {
                let x = (lp.0 & 0xffff) as i16 as i32;
                let y = ((lp.0 >> 16) & 0xffff) as i16 as i32;
                let picked = get_ctx(hwnd).and_then(|c| {
                    let i = hit_at(&c.hits, x, y)?;
                    let h = c.hits.get(i)?;
                    h.enabled.then(|| (h.action, c.dispatch.clone()))
                });
                if let Some((action, dispatch)) = picked {
                    if matches!(action, PopAction::CopyMainProxy | PopAction::CopyAgProxy) {
                        if let Some(c) = get_ctx(hwnd)
                            && !c.diag_busy
                        {
                            let slot_id = if action == PopAction::CopyMainProxy { 0usize } else { 1usize };
                            let addr = c.proxy_targets[slot_id].clone();
                            let ok = crate::clipboard::copy_text(Some(hwnd), &addr);
                            if ok {
                                hop_core::applog::log(format!("адрес прокси скопирован: {addr}"));
                                if c.proxy_timer_active {
                                    let _ = KillTimer(Some(hwnd), TIMER_PROXY_COPIED);
                                    c.proxy_timer_active = false;
                                }
                                c.proxy_copied = Some(slot_id as u8);
                                let _ = SetTimer(Some(hwnd), TIMER_PROXY_COPIED, 2500, None);
                                c.proxy_timer_active = true;
                                let _ = InvalidateRect(Some(hwnd), None, false);
                            } else {
                                hop_core::applog::log(format!(
                                    "не удалось скопировать адрес прокси {addr} в буфер обмена"
                                ));
                            }
                        }
                    } else if action == PopAction::CopyDiagnostics {
                        if let Some(c) = get_ctx(hwnd)
                            && !c.diag_busy
                        {
                            if c.diag_timer_active {
                                let _ = KillTimer(Some(hwnd), TIMER_DIAG_COPIED);
                                c.diag_timer_active = false;
                            }
                            c.diag_busy = true;
                            c.diag_copied = false;
                            let core = c.core.clone();
                            let pending = c.diag_pending.clone();
                            let raw_hwnd = hwnd.0 as isize;
                            let _ = InvalidateRect(Some(hwnd), None, false);
                            std::thread::spawn(move || {
                                let report = core.diagnostics_report();
                                let fallback_report = if let Ok(mut slot) = pending.lock() {
                                    let target = HWND(raw_hwnd as *mut _);
                                    let still_same = HWND_OPEN.load(Ordering::SeqCst) == raw_hwnd;
                                    if slot.closed || !still_same {
                                        Some(report)
                                    } else {
                                        slot.report = Some(report);
                                        if PostMessageW(
                                            Some(target),
                                            WM_DIAG_READY,
                                            WPARAM(0),
                                            LPARAM(0),
                                        )
                                        .is_err()
                                        {
                                            slot.report.take()
                                        } else {
                                            None
                                        }
                                    }
                                } else {
                                    Some(report)
                                };
                                if let Some(text) = fallback_report {
                                    copy_diag_and_log(None, &text);
                                }
                            });
                        }
                    } else if matches!(
                        action,
                        PopAction::OpenSettings
                            | PopAction::OpenDiagnostics
                            | PopAction::OpenSubscription
                            | PopAction::OpenLog
                            | PopAction::OpenConfig
                            | PopAction::OpenUpdate
                            | PopAction::Quit
                    ) {
                        let _ = DestroyWindow(hwnd);
                        dispatch(action);
                    } else {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                        dispatch(action);
                    }
                }
                LRESULT(0)
            }
            WM_DIAG_READY => {
                if let Some(c) = get_ctx(hwnd) {
                    let report = c.diag_pending.lock().ok().and_then(|mut s| s.report.take());
                    let ok = report
                        .as_deref()
                        .is_some_and(|text| copy_diag_and_log(Some(hwnd), text));
                    c.diag_busy = false;
                    c.diag_copied = ok;
                    if ok {
                        let _ = SetTimer(Some(hwnd), TIMER_DIAG_COPIED, 2500, None);
                        c.diag_timer_active = true;
                    }
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                LRESULT(0)
            }
            WM_TIMER => {
                if wp.0 == TIMER_DIAG_COPIED {
                    let _ = KillTimer(Some(hwnd), TIMER_DIAG_COPIED);
                    if let Some(c) = get_ctx(hwnd) {
                        c.diag_timer_active = false;
                        c.diag_copied = false;
                    }
                    let _ = InvalidateRect(Some(hwnd), None, false);
                } else if wp.0 == TIMER_PROXY_COPIED {
                    let _ = KillTimer(Some(hwnd), TIMER_PROXY_COPIED);
                    if let Some(c) = get_ctx(hwnd) {
                        c.proxy_timer_active = false;
                        c.proxy_copied = None;
                    }
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                LRESULT(0)
            }
            WM_KEYDOWN => {
                if (wp.0 as u16) == VK_ESCAPE.0 {
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_ACTIVATE => {
                if (wp.0 & 0xffff) == WA_INACTIVE as usize {
                    let _ = DestroyWindow(hwnd);
                    LRESULT(0)
                } else {
                    DefWindowProcW(hwnd, msg, wp, lp)
                }
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                if let Some(c) = get_ctx(hwnd) {
                    if c.diag_timer_active {
                        let _ = KillTimer(Some(hwnd), TIMER_DIAG_COPIED);
                        c.diag_timer_active = false;
                    }
                    if c.proxy_timer_active {
                        let _ = KillTimer(Some(hwnd), TIMER_PROXY_COPIED);
                        c.proxy_timer_active = false;
                    }
                    let pending_report = c.diag_pending.lock().ok().and_then(|mut s| {
                        s.closed = true;
                        s.report.take()
                    });
                    if let Some(report) = pending_report {
                        copy_diag_and_log(None, &report);
                    }
                }
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
}
