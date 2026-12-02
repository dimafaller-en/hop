//! Окно «Настройки Hop»: серверы (UDP Hysteria2 / TCP VLESS или Trojan),
//! пресеты доменов, свои домены, цели проверки и порты.

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};

use hop_core::settings::{CheckTargets, DomainPresets, parse_custom_domains};
use hop_core::{Core, UserConfig};
use windows::Win32::Foundation::{
    ERROR_CLASS_ALREADY_EXISTS, ERROR_INVALID_WINDOW_HANDLE, GetLastError, HWND, LPARAM, LRESULT,
    POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    COLOR_BTNFACE, DEFAULT_GUI_FONT, GetMonitorInfoW, GetStockObject, HBRUSH,
    MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTONULL, MONITORINFO, MonitorFromPoint,
    MonitorFromRect,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, IsWindowEnabled, SetFocus, VK_ESCAPE, VK_RETURN,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

const OPENING: isize = -1;
static HWND_OPEN: AtomicIsize = AtomicIsize::new(0);

const ID_SAVE: i32 = 1;
const ID_CANCEL: i32 = 2;
const ID_OWN: i32 = 101;
const ID_CLEAR_OWN: i32 = 102;
const ID_UDP: i32 = 103;
const ID_CLEAR_UDP: i32 = 104;
const ID_DOMAINS: i32 = 105;
const ID_MAIN_PORT: i32 = 106;
const ID_AG_PORT: i32 = 107;
const ID_ERROR: i32 = 108;
const ID_PRESET_GEMINI: i32 = 110;
const ID_PRESET_DEV: i32 = 111;
const ID_PRESET_DESIGN: i32 = 112;
const ID_CHK_ANTHROPIC: i32 = 113;
const ID_CHK_OPENAI: i32 = 114;
const ID_CHK_AG: i32 = 115;
const WM_RESULT: u32 = WM_APP + 1;
const WM_SHOW_SETTINGS: u32 = WM_APP + 2;

const BM_GETCHECK_MSG: u32 = 0x00F0;
const BM_SETCHECK_MSG: u32 = 0x00F1;

struct Ctx {
    core: Arc<Core>,
    own: HWND,
    clear_own: HWND,
    udp: HWND,
    clear_udp: HWND,
    preset_gemini: HWND,
    preset_dev: HWND,
    preset_design: HWND,
    domains: HWND,
    chk_anthropic: HWND,
    chk_openai: HWND,
    chk_ag: HWND,
    main_port: HWND,
    ag_port: HWND,
    err: HWND,
    save: HWND,
    cancel: HWND,
    saving: bool,
    pending_result: Arc<Mutex<Option<Result<(), String>>>>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct OpenGuard(isize);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        let _ = HWND_OPEN.compare_exchange(self.0, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

fn report_open_error(error: impl std::fmt::Display) {
    let message = format!("Не удалось открыть настройки Hop. {error}");
    hop_core::applog::log(&message);
    let text = wide(&message);
    unsafe {
        MessageBoxW(None, PCWSTR(text.as_ptr()), w!("Настройки Hop"), MB_OK | MB_ICONERROR);
    }
}

/// Открыть окно настроек (если уже открыто — вынести на передний план).
pub fn open(core: Arc<Core>) {
    hop_core::applog::log("Запрошено открытие настроек Hop");
    loop {
        match HWND_OPEN.compare_exchange(0, OPENING, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(OPENING) => return,
            Err(raw) => {
                let hwnd = HWND(raw as *mut _);
                match unsafe { PostMessageW(Some(hwnd), WM_SHOW_SETTINGS, WPARAM(0), LPARAM(0)) } {
                    Ok(()) => return,
                    Err(e) if e.code() == ERROR_INVALID_WINDOW_HANDLE.to_hresult() => {
                        let _ =
                            HWND_OPEN.compare_exchange(raw, 0, Ordering::SeqCst, Ordering::SeqCst);
                    }
                    Err(e) => return report_open_error(e),
                }
            }
        }
    }
    let mut guard = OpenGuard(OPENING);
    if let Err(e) = std::thread::Builder::new()
        .name("hop-settings".into())
        .spawn(move || {
            if let Err(e) = unsafe { run(core, &mut guard) } {
                report_open_error(e);
            }
        })
    {
        report_open_error(e);
    }
}

unsafe fn child(
    parent: HWND,
    class: PCWSTR,
    text: &str,
    style: u32,
    ex: u32,
    (x, y, cw, ch): (i32, i32, i32, i32),
    id: i32,
) -> HWND {
    unsafe {
        let t = wide(text);
        let inst = GetModuleHandleW(None).unwrap_or_default();
        let h = CreateWindowExW(
            WINDOW_EX_STYLE(ex),
            class,
            PCWSTR(t.as_ptr()),
            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(style),
            x,
            y,
            cw,
            ch,
            Some(parent),
            Some(HMENU(id as isize as *mut _)),
            Some(inst.into()),
            None,
        )
        .unwrap_or_default();
        SendMessageW(
            h,
            WM_SETFONT,
            Some(WPARAM(GetStockObject(DEFAULT_GUI_FONT).0 as usize)),
            Some(LPARAM(1)),
        );
        h
    }
}

unsafe fn checkbox(parent: HWND, text: &str, checked: bool, rect: (i32, i32, i32, i32), id: i32) -> HWND {
    unsafe {
        let h = child(
            parent,
            w!("BUTTON"),
            text,
            WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32,
            0,
            rect,
            id,
        );
        if checked {
            SendMessageW(h, BM_SETCHECK_MSG, Some(WPARAM(1)), Some(LPARAM(0)));
        }
        h
    }
}

unsafe fn is_checked(h: HWND) -> bool {
    unsafe { SendMessageW(h, BM_GETCHECK_MSG, Some(WPARAM(0)), Some(LPARAM(0))).0 != 0 }
}

unsafe fn get_text(h: HWND) -> String {
    unsafe {
        let n = GetWindowTextLengthW(h) as usize;
        let mut buf = vec![0u16; n + 1];
        let got = GetWindowTextW(h, &mut buf) as usize;
        String::from_utf16_lossy(&buf[..got])
    }
}

unsafe fn set_text(h: HWND, s: &str) {
    unsafe {
        let t = wide(s);
        let _ = SetWindowTextW(h, PCWSTR(t.as_ptr()));
    }
}

unsafe fn set_controls_enabled(c: &Ctx, on: bool) {
    unsafe {
        for h in [
            c.own,
            c.clear_own,
            c.udp,
            c.clear_udp,
            c.preset_gemini,
            c.preset_dev,
            c.preset_design,
            c.domains,
            c.chk_anthropic,
            c.chk_openai,
            c.chk_ag,
            c.main_port,
            c.ag_port,
            c.save,
            c.cancel,
        ] {
            let _ = EnableWindow(h, on);
        }
    }
}

unsafe fn show_settings(hwnd: HWND, reposition: bool) -> windows::core::Result<()> {
    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let mut rect = RECT::default();
        GetWindowRect(hwnd, &mut rect)?;
        let title_bar = RECT {
            left: rect.left + 32,
            top: rect.top,
            right: (rect.right - 32).max(rect.left + 33),
            bottom: rect.top + 32,
        };
        let off_screen = MonitorFromRect(&title_bar, MONITOR_DEFAULTTONULL).is_invalid();
        if reposition || off_screen {
            let mut cursor = POINT::default();
            let mut monitor = MONITORINFO {
                cbSize: size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            let work = if GetCursorPos(&mut cursor).is_ok()
                && GetMonitorInfoW(MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST), &mut monitor)
                    .as_bool()
            {
                monitor.rcWork
            } else {
                RECT {
                    left: 0,
                    top: 0,
                    right: GetSystemMetrics(SM_CXSCREEN),
                    bottom: GetSystemMetrics(SM_CYSCREEN),
                }
            };
            let x = work.left + ((work.right - work.left) - (rect.right - rect.left)).max(0) / 2;
            let y = work.top + ((work.bottom - work.top) - (rect.bottom - rect.top)).max(0) / 3;
            SetWindowPos(hwnd, Some(HWND_TOPMOST), x, y, 0, 0, SWP_NOSIZE | SWP_SHOWWINDOW)?;
        } else {
            SetWindowPos(
                hwnd,
                Some(HWND_TOPMOST),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            )?;
        }
        let _ = SetForegroundWindow(hwnd);
        hop_core::applog::log("Окно настроек Hop показано");
        Ok(())
    }
}

unsafe fn run(core: Arc<Core>, guard: &mut OpenGuard) -> windows::core::Result<()> {
    unsafe {
        let inst = GetModuleHandleW(None)?;
        let class = w!("HopSettingsWindow");
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wndproc),
            hInstance: inst.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: HBRUSH((COLOR_BTNFACE.0 + 1) as isize as *mut _),
            lpszClassName: class,
            ..Default::default()
        };
        if RegisterClassExW(&wc) == 0 {
            let error = GetLastError();
            if error != ERROR_CLASS_ALREADY_EXISTS {
                return Err(windows::core::Error::from_hresult(error.to_hresult()));
            }
        }

        let style = WS_CAPTION | WS_SYSMENU;
        let ex = WS_EX_TOPMOST | WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT;
        let mut r = RECT {
            left: 0,
            top: 0,
            right: 520,
            bottom: 478,
        };
        AdjustWindowRectEx(&mut r, style, false, ex)?;
        let (ww, wh) = (r.right - r.left, r.bottom - r.top);

        let mut ctx = Box::new(Ctx {
            core,
            own: HWND::default(),
            clear_own: HWND::default(),
            udp: HWND::default(),
            clear_udp: HWND::default(),
            preset_gemini: HWND::default(),
            preset_dev: HWND::default(),
            preset_design: HWND::default(),
            domains: HWND::default(),
            chk_anthropic: HWND::default(),
            chk_openai: HWND::default(),
            chk_ag: HWND::default(),
            main_port: HWND::default(),
            ag_port: HWND::default(),
            err: HWND::default(),
            save: HWND::default(),
            cancel: HWND::default(),
            saving: false,
            pending_result: Arc::new(Mutex::new(None)),
        });
        let title = wide("Настройки Hop");
        let hwnd = CreateWindowExW(
            ex,
            class,
            PCWSTR(title.as_ptr()),
            style,
            0,
            0,
            ww,
            wh,
            None,
            None,
            Some(inst.into()),
            Some(std::ptr::from_mut(ctx.as_mut()).cast()),
        )?;
        guard.0 = hwnd.0 as isize;
        HWND_OPEN.store(guard.0, Ordering::SeqCst);
        if let Err(e) = show_settings(hwnd, true) {
            let _ = DestroyWindow(hwnd);
            return Err(e);
        }
        let _ = SetFocus(Some(ctx.udp));

        let mut msg = MSG::default();
        loop {
            match GetMessageW(&mut msg, None, 0, 0).0 {
                0 => break,
                -1 => {
                    let error = windows::core::Error::from_thread();
                    let _ = DestroyWindow(hwnd);
                    return Err(error);
                }
                _ => {}
            }
            if msg.message == WM_KEYDOWN {
                let vk = msg.wParam.0 as u16;
                if vk == VK_RETURN.0 {
                    let focus = GetFocus();
                    if focus != ctx.domains {
                        let id = if focus == ctx.cancel {
                            ID_CANCEL
                        } else if focus == ctx.clear_own {
                            ID_CLEAR_OWN
                        } else if focus == ctx.clear_udp {
                            ID_CLEAR_UDP
                        } else {
                            ID_SAVE
                        };
                        SendMessageW(hwnd, WM_COMMAND, Some(WPARAM(id as usize)), None);
                        continue;
                    }
                }
                if vk == VK_ESCAPE.0 {
                    SendMessageW(hwnd, WM_COMMAND, Some(WPARAM(ID_CANCEL as usize)), None);
                    continue;
                }
            }
            if !IsDialogMessageW(hwnd, &msg).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        Ok(())
    }
}

unsafe fn ctx<'a>(hwnd: HWND) -> Option<&'a mut Ctx> {
    unsafe {
        let p = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Ctx;
        p.as_mut()
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_CREATE => {
                let cs = &*(lp.0 as *const CREATESTRUCTW);
                let c = &mut *(cs.lpCreateParams as *mut Ctx);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, c as *mut Ctx as isize);

                let current = c.core.current_config();
                let domains_str = current.custom_domains.join("\r\n");

                child(
                    hwnd,
                    w!("STATIC"),
                    "UDP-сервер — рекомендуется (hysteria2://… или hy2://…):",
                    0,
                    0,
                    (16, 14, 488, 18),
                    200,
                );
                c.udp = child(
                    hwnd,
                    w!("EDIT"),
                    &current.udp_link,
                    WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
                    WS_EX_CLIENTEDGE.0,
                    (16, 36, 400, 24),
                    ID_UDP,
                );
                c.clear_udp = child(
                    hwnd,
                    w!("BUTTON"),
                    "Очистить",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    0,
                    (424, 35, 80, 26),
                    ID_CLEAR_UDP,
                );

                child(
                    hwnd,
                    w!("STATIC"),
                    "TCP-сервер — запасной (vless://… TCP/WS/gRPC или trojan://…):",
                    0,
                    0,
                    (16, 70, 488, 18),
                    201,
                );
                c.own = child(
                    hwnd,
                    w!("EDIT"),
                    &current.own_link,
                    WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
                    WS_EX_CLIENTEDGE.0,
                    (16, 92, 400, 24),
                    ID_OWN,
                );
                c.clear_own = child(
                    hwnd,
                    w!("BUTTON"),
                    "Очистить",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    0,
                    (424, 91, 80, 26),
                    ID_CLEAR_OWN,
                );

                child(
                    hwnd,
                    w!("STATIC"),
                    "Дополнительные пресеты доменов:",
                    0,
                    0,
                    (16, 128, 488, 18),
                    202,
                );
                c.preset_gemini = checkbox(
                    hwnd,
                    "Gemini / AI Studio",
                    current.presets.gemini,
                    (16, 150, 152, 20),
                    ID_PRESET_GEMINI,
                );
                c.preset_dev = checkbox(
                    hwnd,
                    "Cursor / Copilot",
                    current.presets.dev_ai,
                    (176, 150, 150, 20),
                    ID_PRESET_DEV,
                );
                c.preset_design = checkbox(
                    hwnd,
                    "Figma / Notion",
                    current.presets.design,
                    (334, 150, 150, 20),
                    ID_PRESET_DESIGN,
                );

                child(
                    hwnd,
                    w!("STATIC"),
                    "Свои домены (по одному на строку):",
                    0,
                    0,
                    (16, 180, 488, 18),
                    203,
                );
                c.domains = child(
                    hwnd,
                    w!("EDIT"),
                    &domains_str,
                    WS_TABSTOP.0
                        | WS_VSCROLL.0
                        | (ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN) as u32,
                    WS_EX_CLIENTEDGE.0,
                    (16, 202, 488, 86),
                    ID_DOMAINS,
                );

                child(
                    hwnd,
                    w!("STATIC"),
                    "Проверять доступность (для статуса в трее и автопереключения):",
                    0,
                    0,
                    (16, 300, 488, 18),
                    204,
                );
                c.chk_anthropic = checkbox(
                    hwnd,
                    "Anthropic",
                    current.check_targets.anthropic,
                    (16, 322, 120, 20),
                    ID_CHK_ANTHROPIC,
                );
                c.chk_openai = checkbox(
                    hwnd,
                    "OpenAI",
                    current.check_targets.openai,
                    (146, 322, 110, 20),
                    ID_CHK_OPENAI,
                );
                c.chk_ag = checkbox(
                    hwnd,
                    "Antigravity",
                    current.check_targets.antigravity,
                    (266, 322, 130, 20),
                    ID_CHK_AG,
                );

                child(hwnd, w!("STATIC"), "Основной порт:", 0, 0, (16, 358, 102, 20), 205);
                c.main_port = child(
                    hwnd,
                    w!("EDIT"),
                    &current.main_port.to_string(),
                    WS_TABSTOP.0 | ES_NUMBER as u32,
                    WS_EX_CLIENTEDGE.0,
                    (120, 354, 72, 24),
                    ID_MAIN_PORT,
                );
                child(hwnd, w!("STATIC"), "Порт Antigravity:", 0, 0, (224, 358, 108, 20), 206);
                c.ag_port = child(
                    hwnd,
                    w!("EDIT"),
                    &current.antigravity_port.to_string(),
                    WS_TABSTOP.0 | ES_NUMBER as u32,
                    WS_EX_CLIENTEDGE.0,
                    (334, 354, 72, 24),
                    ID_AG_PORT,
                );

                c.err = child(hwnd, w!("STATIC"), "", 0, 0, (16, 392, 488, 34), ID_ERROR);

                c.save = child(
                    hwnd,
                    w!("BUTTON"),
                    "Сохранить",
                    WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32,
                    0,
                    (320, 434, 88, 28),
                    ID_SAVE,
                );
                c.cancel = child(
                    hwnd,
                    w!("BUTTON"),
                    "Отмена",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    0,
                    (416, 434, 88, 28),
                    ID_CANCEL,
                );
                LRESULT(0)
            }
            WM_SETFOCUS => {
                if let Some(c) = ctx(hwnd) {
                    let _ = SetFocus(Some(c.udp));
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                // Игнорируем уведомления EDIT (EN_CHANGE и т.п.): обрабатываем только клики (BN_CLICKED == 0).
                let code = ((wp.0 >> 16) & 0xffff) as u16;
                if code != 0 {
                    return LRESULT(0);
                }
                let id = (wp.0 & 0xffff) as i32;
                let (
                    saving,
                    own_h,
                    udp_h,
                    domains_h,
                    main_p_h,
                    ag_p_h,
                    pg_h,
                    pd_h,
                    pds_h,
                    ca_h,
                    co_h,
                    cag_h,
                    err_h,
                    save_h,
                ) = match ctx(hwnd) {
                    Some(c) => (
                        c.saving,
                        c.own,
                        c.udp,
                        c.domains,
                        c.main_port,
                        c.ag_port,
                        c.preset_gemini,
                        c.preset_dev,
                        c.preset_design,
                        c.chk_anthropic,
                        c.chk_openai,
                        c.chk_ag,
                        c.err,
                        c.save,
                    ),
                    None => return LRESULT(0),
                };
                if saving {
                    return LRESULT(0);
                }
                if id == ID_CANCEL {
                    let _ = DestroyWindow(hwnd);
                } else if id == ID_CLEAR_OWN {
                    set_text(own_h, "");
                    set_text(err_h, "");
                    let _ = SetFocus(Some(own_h));
                } else if id == ID_CLEAR_UDP {
                    set_text(udp_h, "");
                    set_text(err_h, "");
                    let _ = SetFocus(Some(udp_h));
                } else if id == ID_SAVE && IsWindowEnabled(save_h).as_bool() {
                    let own_link = get_text(own_h);
                    let udp_link = get_text(udp_h);
                    let raw_domains = get_text(domains_h);
                    let main_port: u16 = match get_text(main_p_h).trim().parse() {
                        Ok(p) => p,
                        Err(_) => {
                            set_text(err_h, "Основной порт должен быть числом от 1024 до 65535");
                            return LRESULT(0);
                        }
                    };
                    let antigravity_port: u16 = match get_text(ag_p_h).trim().parse() {
                        Ok(p) => p,
                        Err(_) => {
                            set_text(err_h, "Порт Antigravity должен быть числом от 1024 до 65535");
                            return LRESULT(0);
                        }
                    };
                    let custom_domains = match parse_custom_domains(&raw_domains) {
                        Ok(d) => d,
                        Err(e) => {
                            set_text(err_h, &e.to_string());
                            return LRESULT(0);
                        }
                    };
                    let presets = DomainPresets {
                        gemini: is_checked(pg_h),
                        dev_ai: is_checked(pd_h),
                        design: is_checked(pds_h),
                    };
                    let check_targets = CheckTargets {
                        anthropic: is_checked(ca_h),
                        openai: is_checked(co_h),
                        antigravity: is_checked(cag_h),
                    };
                    if !check_targets.any() {
                        set_text(err_h, "Отметьте хотя бы один сервис для проверки");
                        return LRESULT(0);
                    }

                    let (core, pending) = {
                        let Some(c) = ctx(hwnd) else { return LRESULT(0) };
                        c.saving = true;
                        set_controls_enabled(c, false);
                        (c.core.clone(), c.pending_result.clone())
                    };
                    set_text(err_h, "Проверяю конфигурацию…");
                    let h = hwnd.0 as isize;
                    let cfg = UserConfig {
                        own_link,
                        udp_link,
                        presets,
                        custom_domains,
                        check_targets,
                        main_port,
                        antigravity_port,
                    };
                    std::thread::spawn(move || {
                        let res: Result<(), String> =
                            core.save_config(cfg).map_err(|e| e.to_string());
                        *pending.lock().unwrap() = Some(res);
                        let hw = HWND(h as *mut _);
                        let _ = PostMessageW(Some(hw), WM_RESULT, WPARAM(0), LPARAM(0));
                    });
                }
                LRESULT(0)
            }
            WM_RESULT => {
                let (res, err_h, udp_h) = match ctx(hwnd) {
                    Some(c) => {
                        let Some(res) = c.pending_result.lock().unwrap().take() else {
                            return LRESULT(0);
                        };
                        c.saving = false;
                        if res.is_err() {
                            set_controls_enabled(c, true);
                        }
                        (res, c.err, c.udp)
                    }
                    None => return LRESULT(0),
                };
                match res {
                    Ok(()) => {
                        let _ = DestroyWindow(hwnd);
                    }
                    Err(e) => {
                        set_text(err_h, &e);
                        let _ = SetFocus(Some(udp_h));
                    }
                }
                LRESULT(0)
            }
            WM_SHOW_SETTINGS => {
                if let Err(e) = show_settings(hwnd, false) {
                    report_open_error(e);
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                if ctx(hwnd).is_some_and(|c| c.saving) {
                    return LRESULT(0);
                }
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                let _ = HWND_OPEN.compare_exchange(
                    hwnd.0 as isize, 0, Ordering::SeqCst, Ordering::SeqCst,
                );
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
}
