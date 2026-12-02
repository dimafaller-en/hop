//! Встроенное окно просмотра журнала Hop с автообновлением.

use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

use windows::Win32::Foundation::{
    COLORREF, FreeLibrary, GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, RECT, WPARAM,
};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, s, w};
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};

static OPEN: AtomicBool = AtomicBool::new(false);
static HWND_OPEN: AtomicIsize = AtomicIsize::new(0);

const ID_EDIT: i32 = 101;
const ID_COPY: i32 = 102;
const ID_OPEN_FILE: i32 = 103;
const ID_CLOSE: i32 = 104;
const TIMER_REFRESH: usize = 1;
const MAX_READ_BYTES: u64 = 64 * 1024;
const CF_UNICODETEXT_FMT: u32 = 13;
const EM_SETSEL_MSG: u32 = 0x00B1;
const EM_SCROLLCARET_MSG: u32 = 0x00B7;
const EM_SETLIMITTEXT_MSG: u32 = 0x00C5;

struct Ctx {
    path: PathBuf,
    edit: HWND,
    btn_copy: HWND,
    btn_file: HWND,
    btn_close: HWND,
    font_mono: HFONT,
    font_ui: HFONT,
    last_text: String,
    dark: bool,
    bg_brush: HBRUSH,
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

fn apply_dark_titlebar(hwnd: HWND, dark: bool) {
    if !dark {
        return;
    }
    type DwmSetAttr = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
    unsafe {
        let Ok(lib) = LoadLibraryW(w!("dwmapi.dll")) else {
            return;
        };
        if let Some(proc_ptr) = GetProcAddress(lib, s!("DwmSetWindowAttribute")) {
            let f: DwmSetAttr = std::mem::transmute(proc_ptr);
            let on: i32 = 1;
            let _ = f(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &on as *const _ as *const c_void, 4);
        }
        let _ = FreeLibrary(lib);
    }
}

/// Открыть окно журнала (если уже открыто — восстановить и вынести на передний план).
pub fn open(path: PathBuf) {
    if OPEN.swap(true, Ordering::SeqCst) {
        let h = HWND_OPEN.load(Ordering::SeqCst);
        if h > 0 {
            unsafe {
                let hwnd = HWND(h as *mut _);
                if IsIconic(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                }
                let _ = SetForegroundWindow(hwnd);
            }
        }
        return;
    }
    std::thread::spawn(move || {
        unsafe { run(path) };
        HWND_OPEN.store(0, Ordering::SeqCst);
        OPEN.store(false, Ordering::SeqCst);
    });
}

fn read_tail(path: &Path) -> String {
    let Ok(mut f) = File::open(path) else {
        return "Журнал пока пуст.".to_string();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len == 0 {
        return "Журнал пока пуст.".to_string();
    }
    let start = len.saturating_sub(MAX_READ_BYTES);
    let seek_pos = start.saturating_sub(1);
    if seek_pos > 0 && f.seek(SeekFrom::Start(seek_pos)).is_err() {
        return "Не удалось прочитать журнал.".to_string();
    }
    let mut buf = Vec::new();
    if f.take(MAX_READ_BYTES + 1).read_to_end(&mut buf).is_err() || buf.is_empty() {
        return "Не удалось прочитать журнал.".to_string();
    }
    let slice: &[u8] = if start > 0 {
        if buf[0] == b'\n' {
            &buf[1..]
        } else if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            &buf[pos + 1..]
        } else {
            let skip = buf.iter().take_while(|&&b| (b & 0xC0) == 0x80).count();
            &buf[skip..]
        }
    } else {
        &buf
    };
    let text = String::from_utf8_lossy(slice);
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

unsafe fn make_font(face: &str, px: i32) -> HFONT {
    unsafe {
        let mut lf = LOGFONTW {
            lfHeight: -px,
            lfWeight: FW_NORMAL.0 as i32,
            lfQuality: CLEARTYPE_QUALITY,
            ..Default::default()
        };
        let wface = wide(face);
        let n = wface.len().min(lf.lfFaceName.len());
        lf.lfFaceName[..n].copy_from_slice(&wface[..n]);
        CreateFontIndirectW(&lf)
    }
}

unsafe fn layout_children(hwnd: HWND, edit: HWND, btn_copy: HWND, btn_file: HWND, btn_close: HWND) {
    unsafe {
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let w = (rc.right - rc.left).max(200);
        let h = (rc.bottom - rc.top).max(160);
        let pad = 12;
        let btn_h = 28;
        let edit_h = (h - pad * 3 - btn_h).max(60);
        let _ = MoveWindow(edit, pad, pad, w - pad * 2, edit_h, true);
        let by = pad * 2 + edit_h;
        let _ = MoveWindow(btn_copy, pad, by, 110, btn_h, true);
        let _ = MoveWindow(btn_file, pad + 118, by, 130, btn_h, true);
        let _ = MoveWindow(btn_close, w - pad - 100, by, 100, btn_h, true);
    }
}

unsafe fn reload_text(hwnd: HWND, force: bool) {
    unsafe {
        let Some((path, edit, changed)) = get_ctx(hwnd).map(|c| {
            let text = read_tail(&c.path);
            let changed = force || text != c.last_text;
            if changed {
                c.last_text = text.clone();
            }
            (text, c.edit, changed)
        }) else {
            return;
        };
        if !changed {
            return;
        }
        let wtext = wide(&path);
        let _ = SetWindowTextW(edit, PCWSTR(wtext.as_ptr()));
        let end = wtext.len().saturating_sub(1);
        SendMessageW(edit, EM_SETSEL_MSG, Some(WPARAM(end)), Some(LPARAM(end as isize)));
        SendMessageW(edit, EM_SCROLLCARET_MSG, Some(WPARAM(0)), Some(LPARAM(0)));
    }
}

unsafe fn copy_to_clipboard(hwnd: HWND, path: &Path) {
    unsafe {
        let text = read_tail(path);
        let wtext = wide(&text);
        let bytes = wtext.len() * size_of::<u16>();
        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, bytes) else {
            return;
        };
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            let _ = GlobalFree(Some(hmem));
            return;
        }
        std::ptr::copy_nonoverlapping(wtext.as_ptr(), ptr, wtext.len());
        let _ = GlobalUnlock(hmem);
        if OpenClipboard(Some(hwnd)).is_err() {
            let _ = GlobalFree(Some(hmem));
            return;
        }
        let ok = EmptyClipboard().is_ok()
            && SetClipboardData(CF_UNICODETEXT_FMT, Some(HANDLE(hmem.0))).is_ok();
        let _ = CloseClipboard();
        if !ok {
            let _ = GlobalFree(Some(hmem));
        }
    }
}

unsafe fn run(path: PathBuf) {
    unsafe {
        let inst = GetModuleHandleW(None).unwrap_or_default();
        let class = w!("HopLogViewer");
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wndproc),
            hInstance: inst.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassExW(&wc);

        let dark = is_dark_theme();
        let bg_brush = CreateSolidBrush(if dark { rgb(28, 28, 28) } else { rgb(246, 246, 246) });
        let ctx = Box::into_raw(Box::new(Ctx {
            path,
            edit: HWND::default(),
            btn_copy: HWND::default(),
            btn_file: HWND::default(),
            btn_close: HWND::default(),
            font_mono: make_font("Consolas", 14),
            font_ui: make_font("Segoe UI", 14),
            last_text: String::new(),
            dark,
            bg_brush,
        }));

        let Ok(hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("Журнал Hop"),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            760,
            520,
            None,
            None,
            Some(inst.into()),
            Some(ctx as *const _),
        ) else {
            let b = Box::from_raw(ctx);
            let _ = DeleteObject(b.font_mono.into());
            let _ = DeleteObject(b.font_ui.into());
            let _ = DeleteObject(b.bg_brush.into());
            return;
        };

        HWND_OPEN.store(hwnd.0 as isize, Ordering::SeqCst);
        apply_dark_titlebar(hwnd, dark);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_KEYDOWN && (msg.wParam.0 as u16) == VK_ESCAPE.0 {
                let _ = DestroyWindow(hwnd);
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let b = Box::from_raw(ctx);
        let _ = DeleteObject(b.font_mono.into());
        let _ = DeleteObject(b.font_ui.into());
        let _ = DeleteObject(b.bg_brush.into());
    }
}

unsafe fn get_ctx<'a>(hwnd: HWND) -> Option<&'a mut Ctx> {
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
                let font_mono = c.font_mono;
                let font_ui = c.font_ui;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, c as *mut Ctx as isize);
                let inst = GetModuleHandleW(None).unwrap_or_default();

                let edit = CreateWindowExW(
                    WS_EX_CLIENTEDGE,
                    w!("EDIT"),
                    w!(""),
                    WS_CHILD
                        | WS_VISIBLE
                        | WS_VSCROLL
                        | WS_HSCROLL
                        | WINDOW_STYLE((ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY) as u32),
                    0,
                    0,
                    100,
                    100,
                    Some(hwnd),
                    Some(HMENU(ID_EDIT as isize as *mut _)),
                    Some(inst.into()),
                    None,
                )
                .unwrap_or_default();
                SendMessageW(edit, WM_SETFONT, Some(WPARAM(font_mono.0 as usize)), Some(LPARAM(1)));
                SendMessageW(edit, EM_SETLIMITTEXT_MSG, Some(WPARAM(0)), Some(LPARAM(0)));

                let mk_btn = |title: PCWSTR, id: i32| -> HWND {
                    let b = CreateWindowExW(
                        WINDOW_EX_STYLE(0),
                        w!("BUTTON"),
                        title,
                        WS_CHILD | WS_VISIBLE | WINDOW_STYLE(BS_PUSHBUTTON as u32),
                        0,
                        0,
                        100,
                        28,
                        Some(hwnd),
                        Some(HMENU(id as isize as *mut _)),
                        Some(inst.into()),
                        None,
                    )
                    .unwrap_or_default();
                    SendMessageW(b, WM_SETFONT, Some(WPARAM(font_ui.0 as usize)), Some(LPARAM(1)));
                    b
                };
                let btn_copy = mk_btn(w!("Копировать"), ID_COPY);
                let btn_file = mk_btn(w!("Открыть файл…"), ID_OPEN_FILE);
                let btn_close = mk_btn(w!("Закрыть"), ID_CLOSE);

                if let Some(c) = get_ctx(hwnd) {
                    c.edit = edit;
                    c.btn_copy = btn_copy;
                    c.btn_file = btn_file;
                    c.btn_close = btn_close;
                }
                layout_children(hwnd, edit, btn_copy, btn_file, btn_close);
                reload_text(hwnd, true);
                let _ = SetTimer(Some(hwnd), TIMER_REFRESH, 1000, None);
                LRESULT(0)
            }
            WM_SIZE => {
                if let Some((e, bc, bf, bcl)) =
                    get_ctx(hwnd).map(|c| (c.edit, c.btn_copy, c.btn_file, c.btn_close))
                {
                    layout_children(hwnd, e, bc, bf, bcl);
                }
                LRESULT(0)
            }
            WM_TIMER => {
                if wp.0 == TIMER_REFRESH {
                    reload_text(hwnd, false);
                }
                LRESULT(0)
            }
            WM_ERASEBKGND => {
                if let Some(bg) = get_ctx(hwnd).map(|c| c.bg_brush) {
                    let mut rc = RECT::default();
                    let _ = GetClientRect(hwnd, &mut rc);
                    let _ = FillRect(HDC(wp.0 as *mut _), &rc, bg);
                    return LRESULT(1);
                }
                DefWindowProcW(hwnd, msg, wp, lp)
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
                if let Some((dark, bg)) = get_ctx(hwnd).map(|c| (c.dark, c.bg_brush))
                    && dark
                {
                    let hdc = HDC(wp.0 as *mut _);
                    let _ = SetTextColor(hdc, rgb(235, 235, 235));
                    let _ = SetBkColor(hdc, rgb(28, 28, 28));
                    return LRESULT(bg.0 as isize);
                }
                DefWindowProcW(hwnd, msg, wp, lp)
            }
            WM_COMMAND => {
                let id = (wp.0 & 0xffff) as i32;
                let code = ((wp.0 >> 16) & 0xffff) as u32;
                if code == BN_CLICKED
                    && let Some(path) = get_ctx(hwnd).map(|c| c.path.clone())
                {
                    match id {
                        ID_COPY => copy_to_clipboard(hwnd, &path),
                        ID_OPEN_FILE => {
                            let p = wide(&path.as_os_str().to_string_lossy());
                            ShellExecuteW(
                                None,
                                w!("open"),
                                PCWSTR(p.as_ptr()),
                                PCWSTR::null(),
                                PCWSTR::null(),
                                SW_SHOWNORMAL,
                            );
                        }
                        ID_CLOSE => {
                            let _ = DestroyWindow(hwnd);
                        }
                        _ => {}
                    }
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                let _ = KillTimer(Some(hwnd), TIMER_REFRESH);
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
}
