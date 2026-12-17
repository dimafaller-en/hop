//! Окно «Настройки Hop»: серверы (UDP Hysteria2 / TCP VLESS или Trojan),
//! пресеты доменов, свои домены, цели проверки и порты.

use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};

use hop_core::profile::{HopProfile, ImportOutcome};
use hop_core::settings::{CheckTargets, DomainPresets, SmartDns, parse_custom_domains};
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
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, IsWindowEnabled, SetFocus, VK_ESCAPE, VK_RETURN,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, PWSTR, w};

mod smart_dns;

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
const ID_ADS_ALLOW: i32 = 109;
const ID_PRESET_GEMINI: i32 = 110;
const ID_PRESET_DEV: i32 = 111;
const ID_PRESET_DESIGN: i32 = 112;
const ID_CHK_ANTHROPIC: i32 = 113;
const ID_CHK_OPENAI: i32 = 114;
const ID_CHK_AG: i32 = 115;
const ID_PROXY: i32 = 116;
const ID_DETECT_PROXY: i32 = 117;
const ID_CLEAR_PROXY: i32 = 118;
const ID_IMPORT: i32 = 119;
const ID_EXPORT: i32 = 120;
const ID_PROXY_ALL_GOOGLE: i32 = 121;
const ID_SMART_DNS: i32 = 122;
const WM_RESULT: u32 = WM_APP + 1;
const WM_SHOW_SETTINGS: u32 = WM_APP + 2;
const WM_DETECT_RESULT: u32 = WM_APP + 3;
const WM_IMPORT_RESULT: u32 = WM_APP + 4;

const BM_GETCHECK_MSG: u32 = 0x00F0;
const BM_SETCHECK_MSG: u32 = 0x00F1;
const EXPORT_DNS_NOTICE: &str =
    "Даже без ссылок на серверы файл .hop содержит адрес Smart DNS. В адресе может быть личный идентификатор.";

enum ImportResult {
    Loaded(Result<HopProfile, String>),
    Applied(Result<ImportOutcome, String>),
}

type PendingImport = Arc<Mutex<Option<ImportResult>>>;

struct Ctx {
    core: Arc<Core>,
    own: HWND,
    clear_own: HWND,
    udp: HWND,
    clear_udp: HWND,
    proxy: HWND,
    detect_proxy: HWND,
    clear_proxy: HWND,
    preset_gemini: HWND,
    preset_dev: HWND,
    preset_design: HWND,
    proxy_all_google: HWND,
    smart_dns_btn: HWND,
    smart_dns: SmartDns,
    domains: HWND,
    ads_allow: HWND,
    chk_anthropic: HWND,
    chk_openai: HWND,
    chk_ag: HWND,
    main_port: HWND,
    ag_port: HWND,
    err: HWND,
    import_btn: HWND,
    export_btn: HWND,
    save: HWND,
    cancel: HWND,
    saving: bool,
    detecting: bool,
    detect_snapshot: String,
    pending_result: Arc<Mutex<Option<Result<(), String>>>>,
    pending_detect: Arc<Mutex<Option<(Option<String>, String)>>>,
    pending_import: PendingImport,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn hop_filter_wide() -> Vec<u16> {
    "Файлы Hop (*.hop)\0*.hop\0Все файлы (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect()
}

unsafe fn pick_hop_open(owner: HWND) -> Option<PathBuf> {
    unsafe {
        let mut buf = vec![0u16; 4096];
        let filter = hop_filter_wide();
        let title = wide("Импорт настроек Hop");
        let mut ofn = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: owner,
            lpstrFilter: PCWSTR(filter.as_ptr()),
            nFilterIndex: 1,
            lpstrFile: PWSTR(buf.as_mut_ptr()),
            nMaxFile: buf.len() as u32,
            lpstrTitle: PCWSTR(title.as_ptr()),
            Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            lpstrDefExt: w!("hop"),
            ..Default::default()
        };
        if GetOpenFileNameW(&mut ofn).as_bool() {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(PathBuf::from(String::from_utf16_lossy(&buf[..end])))
        } else {
            None
        }
    }
}

unsafe fn pick_hop_save(owner: HWND) -> Option<PathBuf> {
    unsafe {
        let mut buf = vec![0u16; 4096];
        let def_name = wide("hop-config.hop");
        buf[..def_name.len()].copy_from_slice(&def_name);
        let filter = hop_filter_wide();
        let title = wide("Экспорт настроек Hop");
        let mut ofn = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: owner,
            lpstrFilter: PCWSTR(filter.as_ptr()),
            nFilterIndex: 1,
            lpstrFile: PWSTR(buf.as_mut_ptr()),
            nMaxFile: buf.len() as u32,
            lpstrTitle: PCWSTR(title.as_ptr()),
            Flags: OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            lpstrDefExt: w!("hop"),
            ..Default::default()
        };
        if GetSaveFileNameW(&mut ofn).as_bool() {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(PathBuf::from(String::from_utf16_lossy(&buf[..end])))
        } else {
            None
        }
    }
}

unsafe fn reload_form_fields(c: &mut Ctx, cfg: &UserConfig) {
    unsafe {
        c.smart_dns = cfg.smart_dns.clone();
        set_text(c.smart_dns_btn, smart_dns::button_label(&c.smart_dns));
        set_text(c.udp, &cfg.udp_link);
        set_text(c.own, &cfg.own_link);
        set_text(c.proxy, &cfg.proxy_link);
        set_text(c.domains, &cfg.custom_domains.join("\r\n"));
        set_text(c.ads_allow, &cfg.ads_allow.join("\r\n"));
        set_text(c.main_port, &cfg.main_port.to_string());
        set_text(c.ag_port, &cfg.antigravity_port.to_string());
        for (h, on) in [
            (c.preset_gemini, cfg.presets.gemini),
            (c.preset_dev, cfg.presets.dev_ai),
            (c.preset_design, cfg.presets.design),
            (c.proxy_all_google, cfg.proxy_all_google),
            (c.chk_anthropic, cfg.check_targets.anthropic),
            (c.chk_openai, cfg.check_targets.openai),
            (c.chk_ag, cfg.check_targets.antigravity),
        ] {
            SendMessageW(
                h,
                BM_SETCHECK_MSG,
                Some(WPARAM(usize::from(on))),
                Some(LPARAM(0)),
            );
        }
    }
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

pub(crate) unsafe fn child(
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

pub(crate) unsafe fn get_text(h: HWND) -> String {
    unsafe {
        let n = GetWindowTextLengthW(h) as usize;
        let mut buf = vec![0u16; n + 1];
        let got = GetWindowTextW(h, &mut buf) as usize;
        String::from_utf16_lossy(&buf[..got])
    }
}

// После DLGTEMPLATE идут WORD поля меню, класса окна и заголовка.
#[repr(C, align(4))]
struct DialogTemplate {
    header: DLGTEMPLATE,
    menu_class_title: [u16; 3],
}

pub(crate) unsafe fn native_dialog(
    owner: Option<HWND>,
    (width, height): (i16, i16),
    proc: DLGPROC,
    data: LPARAM,
) -> windows::core::Result<isize> {
    unsafe {
        let template = DialogTemplate {
            header: DLGTEMPLATE {
                style: (WS_POPUP | WS_CAPTION | WS_SYSMENU).0 | (DS_MODALFRAME | DS_CENTER) as u32,
                cx: width,
                cy: height,
                ..Default::default()
            },
            menu_class_title: [0; 3],
        };
        let instance = GetModuleHandleW(None)?;
        let result = DialogBoxIndirectParamW(
            Some(instance.into()),
            &template.header,
            owner,
            proc,
            data,
        );
        if result == -1 {
            Err(windows::core::Error::from_thread())
        } else {
            Ok(result)
        }
    }
}

/// Создать системный контрол с координатами в единицах шаблона диалога.
pub(crate) unsafe fn dialog_child(
    parent: HWND,
    class: PCWSTR,
    text: &str,
    style: u32,
    ex: u32,
    (x, y, width, height): (i32, i32, i32, i32),
    id: i32,
) -> HWND {
    unsafe {
        let mut rect = RECT { left: x, top: y, right: x + width, bottom: y + height };
        let _ = MapDialogRect(parent, &mut rect);
        child(
            parent,
            class,
            text,
            style,
            ex,
            (rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top),
            id,
        )
    }
}

pub(crate) unsafe fn set_text(h: HWND, s: &str) {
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
            c.proxy,
            c.detect_proxy,
            c.clear_proxy,
            c.preset_gemini,
            c.preset_dev,
            c.preset_design,
            c.proxy_all_google,
            c.smart_dns_btn,
            c.domains,
            c.ads_allow,
            c.chk_anthropic,
            c.chk_openai,
            c.chk_ag,
            c.main_port,
            c.ag_port,
            c.import_btn,
            c.export_btn,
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
            bottom: 652,
        };
        AdjustWindowRectEx(&mut r, style, false, ex)?;
        let (ww, wh) = (r.right - r.left, r.bottom - r.top);

        let mut ctx = Box::new(Ctx {
            core,
            own: HWND::default(),
            clear_own: HWND::default(),
            udp: HWND::default(),
            clear_udp: HWND::default(),
            proxy: HWND::default(),
            detect_proxy: HWND::default(),
            clear_proxy: HWND::default(),
            preset_gemini: HWND::default(),
            preset_dev: HWND::default(),
            preset_design: HWND::default(),
            proxy_all_google: HWND::default(),
            smart_dns_btn: HWND::default(),
            smart_dns: SmartDns::default(),
            domains: HWND::default(),
            ads_allow: HWND::default(),
            chk_anthropic: HWND::default(),
            chk_openai: HWND::default(),
            chk_ag: HWND::default(),
            main_port: HWND::default(),
            ag_port: HWND::default(),
            err: HWND::default(),
            import_btn: HWND::default(),
            export_btn: HWND::default(),
            save: HWND::default(),
            cancel: HWND::default(),
            saving: false,
            detecting: false,
            detect_snapshot: String::new(),
            pending_result: Arc::new(Mutex::new(None)),
            pending_detect: Arc::new(Mutex::new(None)),
            pending_import: Arc::new(Mutex::new(None)),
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
                    if focus != ctx.domains && focus != ctx.ads_allow {
                        let id = if focus == ctx.cancel {
                            ID_CANCEL
                        } else if focus == ctx.clear_own {
                            ID_CLEAR_OWN
                        } else if focus == ctx.clear_udp {
                            ID_CLEAR_UDP
                        } else if focus == ctx.detect_proxy {
                            ID_DETECT_PROXY
                        } else if focus == ctx.clear_proxy {
                            ID_CLEAR_PROXY
                        } else if focus == ctx.import_btn {
                            ID_IMPORT
                        } else if focus == ctx.export_btn {
                            ID_EXPORT
                        } else if focus == ctx.smart_dns_btn {
                            ID_SMART_DNS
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

fn run_import_step(
    hwnd: HWND,
    pending: PendingImport,
    step: impl FnOnce() -> ImportResult + Send + 'static,
) {
    let raw = hwnd.0 as isize;
    std::thread::spawn(move || {
        *pending.lock().unwrap() = Some(step());
        let hwnd = HWND(raw as *mut _);
        let _ = unsafe { PostMessageW(Some(hwnd), WM_IMPORT_RESULT, WPARAM(0), LPARAM(0)) };
    });
}

unsafe fn process_import_result(hwnd: HWND) {
    unsafe {
        let (result, err) = {
            let Some(c) = ctx(hwnd) else { return };
            let Some(result) = c.pending_import.lock().unwrap().take() else { return };
            (result, c.err)
        };
        let applied = match result {
            ImportResult::Loaded(Ok(profile)) => {
                let dns = &profile.settings.smart_dns;
                let confirmed = !dns.enabled || dns.custom_url.is_none() || MessageBoxW(
                    Some(hwnd),
                    w!("Этот профиль включает сторонний DNS-сервер. Он будет получать DNS-запросы для выбранных сервисов.\n\nПрименить профиль?"),
                    w!("Импорт настроек Hop"),
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                ) == IDYES;
                if confirmed {
                    let Some(c) = ctx(hwnd) else { return };
                    let core = c.core.clone();
                    let pending = c.pending_import.clone();
                    set_text(err, "Применяю профиль .hop…");
                    run_import_step(hwnd, pending, move || {
                        let result = profile.to_json_pretty().and_then(|json| core.import_profile_str(&json));
                        ImportResult::Applied(result.map_err(|e| e.to_string()))
                    });
                    return;
                }
                Err("Импорт отменён".into())
            }
            ImportResult::Loaded(Err(e)) => Err(e),
            ImportResult::Applied(res) => res,
        };

        let Some(c) = ctx(hwnd) else { return };
        c.saving = false;
        set_controls_enabled(c, true);
        match applied {
            Ok(outcome) => {
                let cfg = c.core.current_config();
                reload_form_fields(c, &cfg);
                let message = if outcome.servers_imported {
                    "Профиль .hop импортирован и применён"
                } else {
                    "Настройки из .hop импортированы (текущие серверы сохранены)"
                };
                set_text(err, message);
            }
            Err(e) => set_text(err, &e),
        }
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
                let ads_str = current.ads_allow.join("\r\n");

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
                    "Сторонний VPN — запасной прокси (http://…, socks5://… или порт):",
                    0,
                    0,
                    (16, 126, 488, 18),
                    208,
                );
                c.proxy = child(
                    hwnd,
                    w!("EDIT"),
                    &current.proxy_link,
                    WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
                    WS_EX_CLIENTEDGE.0,
                    (16, 148, 312, 24),
                    ID_PROXY,
                );
                c.detect_proxy = child(
                    hwnd,
                    w!("BUTTON"),
                    "Найти",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    0,
                    (336, 147, 80, 26),
                    ID_DETECT_PROXY,
                );
                c.clear_proxy = child(
                    hwnd,
                    w!("BUTTON"),
                    "Очистить",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    0,
                    (424, 147, 80, 26),
                    ID_CLEAR_PROXY,
                );

                child(
                    hwnd,
                    w!("STATIC"),
                    "Дополнительные пресеты доменов:",
                    0,
                    0,
                    (16, 184, 488, 18),
                    202,
                );
                c.preset_gemini = checkbox(
                    hwnd,
                    "Gemini / AI Studio",
                    current.presets.gemini,
                    (16, 206, 152, 20),
                    ID_PRESET_GEMINI,
                );
                c.preset_dev = checkbox(
                    hwnd,
                    "Cursor / Copilot",
                    current.presets.dev_ai,
                    (176, 206, 150, 20),
                    ID_PRESET_DEV,
                );
                c.preset_design = checkbox(
                    hwnd,
                    "Figma / Notion",
                    current.presets.design,
                    (334, 206, 150, 20),
                    ID_PRESET_DESIGN,
                );
                c.proxy_all_google = checkbox(
                    hwnd,
                    "Все сервисы Google через Hop",
                    current.proxy_all_google,
                    (16, 230, 242, 20),
                    ID_PROXY_ALL_GOOGLE,
                );
                c.smart_dns = current.smart_dns;
                c.smart_dns_btn = child(
                    hwnd,
                    w!("BUTTON"),
                    smart_dns::button_label(&c.smart_dns),
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    0,
                    (266, 228, 238, 24),
                    ID_SMART_DNS,
                );

                child(
                    hwnd,
                    w!("STATIC"),
                    "Свои домены (по одному на строку):",
                    0,
                    0,
                    (16, 260, 488, 18),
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
                    (16, 282, 488, 74),
                    ID_DOMAINS,
                );

                child(
                    hwnd,
                    w!("STATIC"),
                    "Исключения антирекламы — не блокировать (по одному домену на строку):",
                    0,
                    0,
                    (16, 366, 488, 18),
                    207,
                );
                c.ads_allow = child(
                    hwnd,
                    w!("EDIT"),
                    &ads_str,
                    WS_TABSTOP.0
                        | WS_VSCROLL.0
                        | (ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN) as u32,
                    WS_EX_CLIENTEDGE.0,
                    (16, 388, 488, 74),
                    ID_ADS_ALLOW,
                );

                child(
                    hwnd,
                    w!("STATIC"),
                    "Проверять доступность (для статуса в трее и автопереключения):",
                    0,
                    0,
                    (16, 474, 488, 18),
                    204,
                );
                c.chk_anthropic = checkbox(
                    hwnd,
                    "Anthropic",
                    current.check_targets.anthropic,
                    (16, 496, 120, 20),
                    ID_CHK_ANTHROPIC,
                );
                c.chk_openai = checkbox(
                    hwnd,
                    "OpenAI",
                    current.check_targets.openai,
                    (146, 496, 110, 20),
                    ID_CHK_OPENAI,
                );
                c.chk_ag = checkbox(
                    hwnd,
                    "Antigravity",
                    current.check_targets.antigravity,
                    (266, 496, 130, 20),
                    ID_CHK_AG,
                );

                child(hwnd, w!("STATIC"), "Основной порт:", 0, 0, (16, 532, 102, 20), 205);
                c.main_port = child(
                    hwnd,
                    w!("EDIT"),
                    &current.main_port.to_string(),
                    WS_TABSTOP.0 | ES_NUMBER as u32,
                    WS_EX_CLIENTEDGE.0,
                    (120, 528, 72, 24),
                    ID_MAIN_PORT,
                );
                child(hwnd, w!("STATIC"), "Порт Antigravity:", 0, 0, (224, 532, 108, 20), 206);
                c.ag_port = child(
                    hwnd,
                    w!("EDIT"),
                    &current.antigravity_port.to_string(),
                    WS_TABSTOP.0 | ES_NUMBER as u32,
                    WS_EX_CLIENTEDGE.0,
                    (334, 528, 72, 24),
                    ID_AG_PORT,
                );

                c.err = child(hwnd, w!("STATIC"), "", 0, 0, (16, 566, 488, 34), ID_ERROR);

                c.import_btn = child(
                    hwnd,
                    w!("BUTTON"),
                    "Импорт…",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    0,
                    (16, 608, 96, 28),
                    ID_IMPORT,
                );
                c.export_btn = child(
                    hwnd,
                    w!("BUTTON"),
                    "Экспорт…",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    0,
                    (120, 608, 96, 28),
                    ID_EXPORT,
                );
                c.save = child(
                    hwnd,
                    w!("BUTTON"),
                    "Сохранить",
                    WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32,
                    0,
                    (320, 608, 88, 28),
                    ID_SAVE,
                );
                c.cancel = child(
                    hwnd,
                    w!("BUTTON"),
                    "Отмена",
                    WS_TABSTOP.0 | BS_PUSHBUTTON as u32,
                    0,
                    (416, 608, 88, 28),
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
                    detecting,
                    own_h,
                    udp_h,
                    proxy_h,
                    detect_h,
                    domains_h,
                    ads_h,
                    main_p_h,
                    ag_p_h,
                    pg_h,
                    pd_h,
                    pds_h,
                    proxy_all_google_h,
                    ca_h,
                    co_h,
                    cag_h,
                    err_h,
                    save_h,
                ) = match ctx(hwnd) {
                    Some(c) => (
                        c.saving,
                        c.detecting,
                        c.own,
                        c.udp,
                        c.proxy,
                        c.detect_proxy,
                        c.domains,
                        c.ads_allow,
                        c.main_port,
                        c.ag_port,
                        c.preset_gemini,
                        c.preset_dev,
                        c.preset_design,
                        c.proxy_all_google,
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
                } else if id == ID_SMART_DNS {
                    let Some(current) = ctx(hwnd).map(|c| c.smart_dns.clone()) else {
                        return LRESULT(0);
                    };
                    match smart_dns::edit(hwnd, current) {
                        Ok(Some(dns)) => {
                            if let Some(c) = ctx(hwnd) {
                                c.smart_dns = dns;
                                set_text(c.smart_dns_btn, smart_dns::button_label(&c.smart_dns));
                                set_text(err_h, "");
                            }
                        }
                        Ok(None) => {}
                        Err(_) => set_text(err_h, "Не удалось открыть настройки Smart DNS"),
                    }
                } else if id == ID_CLEAR_OWN {
                    set_text(own_h, "");
                    set_text(err_h, "");
                    let _ = SetFocus(Some(own_h));
                } else if id == ID_CLEAR_UDP {
                    set_text(udp_h, "");
                    set_text(err_h, "");
                    let _ = SetFocus(Some(udp_h));
                } else if id == ID_CLEAR_PROXY {
                    set_text(proxy_h, "");
                    set_text(err_h, "");
                    let _ = SetFocus(Some(proxy_h));
                } else if id == ID_EXPORT {
                    let core = match ctx(hwnd) {
                        Some(c) => c.core.clone(),
                        None => return LRESULT(0),
                    };
                    let cur = core.current_config();
                    let has_servers = !cur.own_link.trim().is_empty()
                        || !cur.udp_link.trim().is_empty()
                        || !cur.proxy_link.trim().is_empty();
                    let has_custom_dns = cur.smart_dns.custom_url.is_some();
                    let include_servers = if has_servers {
                        let mut prompt = String::from("Включить ссылки на серверы в файл .hop?\n\nДа — полный профиль (содержит ключи серверов).\nНет — только настройки, пресеты и домены.");
                        if has_custom_dns {
                            prompt.push_str("\n\n");
                            prompt.push_str(EXPORT_DNS_NOTICE);
                        }
                        let prompt = wide(&prompt);
                        let choice = MessageBoxW(
                            Some(hwnd),
                            PCWSTR(prompt.as_ptr()),
                            w!("Экспорт настроек Hop"),
                            MB_YESNOCANCEL | MB_ICONQUESTION,
                        );
                        if choice == IDCANCEL {
                            return LRESULT(0);
                        }
                        choice == IDYES
                    } else {
                        if has_custom_dns {
                            let notice = wide(EXPORT_DNS_NOTICE);
                            if MessageBoxW(
                                Some(hwnd),
                                PCWSTR(notice.as_ptr()),
                                w!("Экспорт настроек Hop"),
                                MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2,
                            ) != IDOK
                            {
                                return LRESULT(0);
                            }
                        }
                        false
                    };
                    if let Some(path) = pick_hop_save(hwnd) {
                        match core.export_profile_to(&path, include_servers) {
                            Ok(()) => set_text(err_h, &format!("Профиль сохранён: {}", path.display())),
                            Err(e) => set_text(err_h, &e.to_string()),
                        }
                    }
                } else if id == ID_IMPORT {
                    if let Some(path) = pick_hop_open(hwnd) {
                        let pending_import = match ctx(hwnd) {
                            Some(c) => {
                                c.saving = true;
                                set_controls_enabled(c, false);
                                c.pending_import.clone()
                            }
                            None => return LRESULT(0),
                        };
                        set_text(err_h, "Читаю профиль .hop…");
                        run_import_step(hwnd, pending_import, move || {
                            ImportResult::Loaded(HopProfile::read_from_file(&path).map_err(|e| e.to_string()))
                        });
                    }
                } else if id == ID_DETECT_PROXY && !detecting && IsWindowEnabled(detect_h).as_bool() {
                    let snapshot = get_text(proxy_h);
                    let (core, pending_detect) = {
                        let Some(c) = ctx(hwnd) else { return LRESULT(0) };
                        c.detecting = true;
                        c.detect_snapshot = snapshot;
                        let _ = EnableWindow(c.detect_proxy, false);
                        (c.core.clone(), c.pending_detect.clone())
                    };
                    set_text(err_h, "Ищу локальный прокси…");
                    let h = hwnd.0 as isize;
                    std::thread::spawn(move || {
                        let found = core.detect_local_proxies();
                        let best = found
                            .iter()
                            .find(|p| !p.needs_auth)
                            .or_else(|| found.first());
                        let outcome = match best {
                            Some(p) if p.needs_auth => {
                                let url = p.to_link();
                                let msg = format!("Найден прокси {url} (нужен пароль)");
                                (Some(url), msg)
                            }
                            Some(p) => {
                                let url = p.to_link();
                                let msg = format!("Найден локальный прокси: {url}");
                                (Some(url), msg)
                            }
                            None => (
                                None,
                                "Локальный прокси не найден — введите адрес или порт вручную"
                                    .to_string(),
                            ),
                        };
                        *pending_detect.lock().unwrap() = Some(outcome);
                        let hw = HWND(h as *mut _);
                        let _ = PostMessageW(Some(hw), WM_DETECT_RESULT, WPARAM(0), LPARAM(0));
                    });
                } else if id == ID_SAVE && IsWindowEnabled(save_h).as_bool() {
                    let own_link = get_text(own_h);
                    let udp_link = get_text(udp_h);
                    let proxy_link = get_text(proxy_h);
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
                    let ads_allow = match parse_custom_domains(&get_text(ads_h)) {
                        Ok(d) => d,
                        Err(e) => {
                            set_text(err_h, &format!("Исключения рекламы: {e}"));
                            return LRESULT(0);
                        }
                    };
                    let presets = DomainPresets {
                        gemini: is_checked(pg_h),
                        dev_ai: is_checked(pd_h),
                        design: is_checked(pds_h),
                    };
                    let proxy_all_google = is_checked(proxy_all_google_h);
                    let check_targets = CheckTargets {
                        anthropic: is_checked(ca_h),
                        openai: is_checked(co_h),
                        antigravity: is_checked(cag_h),
                    };
                    if !check_targets.any() {
                        set_text(err_h, "Отметьте хотя бы один сервис для проверки");
                        return LRESULT(0);
                    }

                    let (core, pending, smart_dns) = {
                        let Some(c) = ctx(hwnd) else { return LRESULT(0) };
                        c.saving = true;
                        set_controls_enabled(c, false);
                        (c.core.clone(), c.pending_result.clone(), c.smart_dns.clone())
                    };
                    set_text(err_h, "Проверяю конфигурацию…");
                    let h = hwnd.0 as isize;
                    let cfg = UserConfig {
                        own_link,
                        udp_link,
                        proxy_link,
                        presets,
                        proxy_all_google,
                        smart_dns,
                        custom_domains,
                        ads_allow,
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
            WM_IMPORT_RESULT => {
                process_import_result(hwnd);
                LRESULT(0)
            }
            WM_DETECT_RESULT => {
                let (outcome, proxy_h, err_h, snapshot) = match ctx(hwnd) {
                    Some(c) => {
                        let Some(outcome) = c.pending_detect.lock().unwrap().take() else {
                            return LRESULT(0);
                        };
                        c.detecting = false;
                        if !c.saving {
                            let _ = EnableWindow(c.detect_proxy, true);
                        }
                        (outcome, c.proxy, c.err, std::mem::take(&mut c.detect_snapshot))
                    }
                    None => return LRESULT(0),
                };
                if let Some(url) = outcome.0 {
                    if get_text(proxy_h) == snapshot {
                        set_text(proxy_h, &url);
                        set_text(err_h, &outcome.1);
                    }
                } else {
                    set_text(err_h, &outcome.1);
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
