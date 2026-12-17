//! Окно диагностики Hop. Сбор отчёта и восстановление прокси работают в фоне.

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};

use hop_core::Core;
use hop_core::applog::log;
use windows::Win32::Foundation::{
    ERROR_CLASS_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus, VK_ESCAPE};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::w;

use crate::dialog::{child, set_text};
use crate::logview::{apply_dark_titlebar, is_dark_theme, make_font, rgb};

const OPENING: isize = -1;
static HWND_OPEN: AtomicIsize = AtomicIsize::new(0);
const WM_WORK_DONE: u32 = WM_APP + 1;
const WM_BRING_FORWARD: u32 = WM_APP + 2;
const ID_REPORT: i32 = 101;
const ID_STATUS: i32 = 102;
const ID_REFRESH: i32 = 103;
const ID_COPY: i32 = 104;
const ID_RECOVER: i32 = 105;
const ID_CLOSE: i32 = 106;

#[derive(Clone)]
enum Source {
    Live(Arc<Core>),
    #[cfg(test)]
    Static(String),
}

impl Source {
    fn report(&self) -> String {
        match self {
            Source::Live(core) => crate::ag::extended_report(core),
            #[cfg(test)]
            Source::Static(report) => report.clone(),
        }
    }

    fn recovery_core(&self) -> Option<Arc<Core>> {
        match self {
            Source::Live(core) => Some(core.clone()),
            #[cfg(test)]
            Source::Static(_) => None,
        }
    }
}

enum Completion {
    Report(String),
    Recovery(anyhow::Result<()>),
}

struct Ctx {
    source: Source,
    report_view: HWND,
    status: HWND,
    refresh: HWND,
    copy: HWND,
    recover: HWND,
    close: HWND,
    report: String,
    refreshing: bool,
    recovering: bool,
    recovery_status: bool,
    completions: Arc<Mutex<Vec<Completion>>>,
    dark: bool,
    background: HBRUSH,
    report_font: HFONT,
}

impl Drop for Ctx {
    fn drop(&mut self) {
        unsafe {
            let _ = DeleteObject(self.background.into());
            let _ = DeleteObject(self.report_font.into());
        }
    }
}

struct OpenGuard(isize);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        let _ = HWND_OPEN.compare_exchange(self.0, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

pub fn open(core: Arc<Core>) {
    let mut guard = match HWND_OPEN.compare_exchange(0, OPENING, Ordering::SeqCst, Ordering::SeqCst)
    {
        Ok(_) => OpenGuard(OPENING),
        Err(raw) if raw > 0 => {
            let hwnd = HWND(raw as *mut _);
            let _ = unsafe { PostMessageW(Some(hwnd), WM_BRING_FORWARD, WPARAM(0), LPARAM(0)) };
            return;
        }
        Err(_) => return,
    };
    if let Err(error) = std::thread::Builder::new()
        .name("hop-diagnostics-window".into())
        .spawn(move || {
            if let Err(error) = unsafe { run(Source::Live(core), Some(&mut guard)) } {
                report_open_error(&error);
            }
        })
    {
        report_open_error(&error);
    }
}

pub fn close() {
    let raw = HWND_OPEN.load(Ordering::SeqCst);
    if raw > 0 {
        let hwnd = HWND(raw as *mut _);
        let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
    }
}

/// Запускает окно с заданным текстом и отключённым восстановлением до его закрытия.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn show_static_report(report: &str) -> windows::core::Result<()> {
    unsafe { run(Source::Static(report.to_owned()), None) }
}

fn report_open_error(error: &dyn std::fmt::Display) {
    log(format!("не удалось открыть диагностику Hop: {error}"));
    unsafe {
        MessageBoxW(
            None,
            w!("Не удалось открыть окно диагностики."),
            w!("Hop"),
            MB_OK | MB_ICONERROR,
        );
    }
}

unsafe fn initial_rect() -> (i32, i32, i32, i32) {
    unsafe {
        let mut cursor = POINT::default();
        let _ = GetCursorPos(&mut cursor);
        let mut monitor = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        let work = if GetMonitorInfoW(
            MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST),
            &mut monitor,
        )
        .as_bool()
        {
            monitor.rcWork
        } else {
            RECT {
                right: GetSystemMetrics(SM_CXSCREEN),
                bottom: GetSystemMetrics(SM_CYSCREEN),
                ..Default::default()
            }
        };
        let width = (work.right - work.left).clamp(1, 760);
        let height = (work.bottom - work.top).clamp(1, 500);
        let x = work.left + (work.right - work.left - width) / 2;
        let y = work.top + (work.bottom - work.top - height) / 3;
        (x, y, width, height)
    }
}

unsafe fn run(source: Source, guard: Option<&mut OpenGuard>) -> windows::core::Result<()> {
    unsafe {
        let instance = GetModuleHandleW(None)?;
        let class = w!("HopDiagnosticsWindow");
        let window_class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: HBRUSH((COLOR_BTNFACE.0 + 1) as isize as *mut _),
            lpszClassName: class,
            ..Default::default()
        };
        if RegisterClassExW(&window_class) == 0 {
            let error = GetLastError();
            if error != ERROR_CLASS_ALREADY_EXISTS {
                return Err(windows::core::Error::from_hresult(error.to_hresult()));
            }
        }
        let dark = is_dark_theme();
        let mut state = Box::new(Ctx {
            source,
            report_view: HWND::default(),
            status: HWND::default(),
            refresh: HWND::default(),
            copy: HWND::default(),
            recover: HWND::default(),
            close: HWND::default(),
            report: String::new(),
            refreshing: false,
            recovering: false,
            recovery_status: false,
            completions: Arc::new(Mutex::new(Vec::new())),
            dark,
            background: if dark {
                CreateSolidBrush(rgb(28, 28, 28))
            } else {
                HBRUSH::default()
            },
            report_font: make_font("Consolas", 14),
        });
        let (x, y, width, height) = initial_rect();
        let hwnd = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            class,
            w!("Диагностика Hop"),
            WS_OVERLAPPEDWINDOW,
            x,
            y,
            width,
            height,
            None,
            None,
            Some(instance.into()),
            Some(std::ptr::from_mut(state.as_mut()).cast()),
        )?;
        if let Some(guard) = guard {
            guard.0 = hwnd.0 as isize;
            HWND_OPEN.store(guard.0, Ordering::SeqCst);
        }
        apply_dark_titlebar(hwnd, dark);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(Some(state.report_view));
        start_refresh(hwnd);

        let mut message = MSG::default();
        loop {
            match GetMessageW(&mut message, None, 0, 0).0 {
                0 => return Ok(()),
                -1 => {
                    let error = windows::core::Error::from_thread();
                    let _ = DestroyWindow(hwnd);
                    return Err(error);
                }
                _ => {}
            }
            if message.message == WM_KEYDOWN && message.wParam.0 as u16 == VK_ESCAPE.0 {
                let _ = DestroyWindow(hwnd);
                continue;
            }
            if !IsDialogMessageW(hwnd, &message).as_bool() {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
}

unsafe fn ctx<'a>(hwnd: HWND) -> Option<&'a mut Ctx> {
    unsafe { (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Ctx).as_mut() }
}

unsafe fn layout(hwnd: HWND) {
    unsafe {
        let Some([report, status, refresh, copy, recover, close]) = ctx(hwnd).map(|c| {
            [
                c.report_view,
                c.status,
                c.refresh,
                c.copy,
                c.recover,
                c.close,
            ]
        }) else {
            return;
        };
        let mut rect = RECT::default();
        if GetClientRect(hwnd, &mut rect).is_err() {
            return;
        }
        let width = rect.right;
        let height = rect.bottom;
        let pad = 12;
        let button_height = 28;
        let gap = 8;
        let inside = (width - pad * 2).max(1);
        let bottom_row = (height - pad - button_height).max(0);
        let narrow = inside < 488;
        let top_row = if narrow {
            (bottom_row - button_height - gap).max(0)
        } else {
            bottom_row
        };
        let status_y = (top_row - if narrow { 40 } else { 28 }).max(0);
        let _ = MoveWindow(report, pad, pad, inside, (status_y - pad * 2).max(1), false);
        let _ = MoveWindow(status, pad, status_y, inside, top_row - status_y, false);
        if narrow {
            let half = ((inside - gap) / 2).max(1);
            let right = pad + half + gap;
            let _ = MoveWindow(refresh, pad, top_row, half, button_height, false);
            let _ = MoveWindow(copy, right, top_row, half, button_height, false);
            let _ = MoveWindow(recover, pad, bottom_row, half, button_height, false);
            let _ = MoveWindow(close, right, bottom_row, half, button_height, false);
        } else {
            let _ = MoveWindow(refresh, pad, top_row, 98, button_height, false);
            let _ = MoveWindow(copy, pad + 106, top_row, 128, button_height, false);
            let _ = MoveWindow(recover, pad + 242, top_row, 154, button_height, false);
            let _ = MoveWindow(close, width - pad - 84, top_row, 84, button_height, false);
        }
        let _ = RedrawWindow(
            Some(hwnd),
            None,
            None,
            RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN,
        );
    }
}

unsafe fn update_buttons(hwnd: HWND) {
    unsafe {
        let Some(buttons) = ctx(hwnd).map(|c| {
            [
                (c.refresh, !c.refreshing && !c.recovering),
                (c.copy, !c.report.is_empty()),
                (
                    c.recover,
                    !c.recovering && c.source.recovery_core().is_some(),
                ),
            ]
        }) else {
            return;
        };
        for (button, enabled) in buttons {
            let _ = EnableWindow(button, enabled);
        }
    }
}

fn start_worker(
    hwnd: HWND,
    completions: Arc<Mutex<Vec<Completion>>>,
    work: impl FnOnce() -> Completion + Send + 'static,
) -> std::io::Result<()> {
    let raw = hwnd.0 as isize;
    std::thread::Builder::new()
        .name("hop-diagnostics-worker".into())
        .spawn(move || {
            let result = work();
            completions.lock().unwrap().push(result);
            let target = HWND(raw as *mut _);
            let _ = unsafe { PostMessageW(Some(target), WM_WORK_DONE, WPARAM(0), LPARAM(0)) };
        })?;
    Ok(())
}

unsafe fn start_refresh(hwnd: HWND) {
    unsafe {
        let Some(c) = ctx(hwnd) else { return };
        if c.refreshing || c.recovering {
            return;
        }
        let source = c.source.clone();
        match start_worker(hwnd, c.completions.clone(), move || {
            Completion::Report(source.report())
        }) {
            Ok(()) => {
                c.refreshing = true;
                c.recovery_status = false;
                set_text(c.status, "Собираю отчёт…");
                update_buttons(hwnd);
            }
            Err(error) => {
                log(format!("не удалось запустить сбор диагностики: {error}"));
                set_text(
                    c.status,
                    "Не удалось запустить сбор отчёта. Попробуйте ещё раз.",
                );
            }
        }
    }
}

fn recover_hop_proxy(core: &Core) -> anyhow::Result<()> {
    crate::sysproxy::query_applied()?;
    core.set_system_proxy(false)?;
    anyhow::ensure!(
        !crate::sysproxy::query_applied()?,
        "Системный прокси Hop остался включён"
    );
    crate::popover::notify_updated();
    Ok(())
}

unsafe fn start_recovery(hwnd: HWND) {
    unsafe {
        let Some(core) = ctx(hwnd).and_then(|c| {
            if c.recovering {
                None
            } else {
                c.source.recovery_core()
            }
        }) else {
            return;
        };
        if MessageBoxW(
            Some(hwnd),
            w!(
                "Hop выключит свой системный прокси и восстановит прежние параметры прокси Windows, если они доступны.\n\nПродолжить?"
            ),
            w!("Восстановить интернет"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
        ) != IDYES
        {
            return;
        }
        let Some(c) = ctx(hwnd) else { return };
        match start_worker(hwnd, c.completions.clone(), move || {
            Completion::Recovery(recover_hop_proxy(&core))
        }) {
            Ok(()) => {
                c.recovering = true;
                c.recovery_status = true;
                set_text(c.status, "Восстанавливаю настройки прокси…");
                update_buttons(hwnd);
            }
            Err(error) => {
                log(format!(
                    "не удалось запустить восстановление прокси: {error}"
                ));
                set_text(
                    c.status,
                    "Не удалось запустить восстановление. Попробуйте ещё раз.",
                );
            }
        }
    }
}

unsafe fn finish_work(hwnd: HWND) {
    unsafe {
        let Some(results) = ctx(hwnd).map(|c| std::mem::take(&mut *c.completions.lock().unwrap()))
        else {
            return;
        };
        for result in results {
            let Some(c) = ctx(hwnd) else { return };
            match result {
                Completion::Report(report) => {
                    c.refreshing = false;
                    c.report = report;
                    let display = c.report.replace("\r\n", "\n").replace('\n', "\r\n");
                    let report_view = c.report_view;
                    let status = c.status;
                    let status_text = (!c.recovery_status).then_some(if c.report.is_empty() {
                        "Отчёт пуст"
                    } else {
                        "Отчёт готов"
                    });
                    set_text(report_view, &display);
                    if let Some(status_text) = status_text {
                        set_text(status, status_text);
                    }
                }
                Completion::Recovery(result) => {
                    c.recovering = false;
                    let status = match result {
                        Ok(()) => {
                            "Прокси Hop выключен. Обновите отчёт, чтобы проверить подключение."
                        }
                        Err(error) => {
                            log(format!("не удалось восстановить системный прокси: {error}"));
                            "Не удалось восстановить настройки прокси. Попробуйте ещё раз."
                        }
                    };
                    set_text(c.status, status);
                }
            }
        }
        update_buttons(hwnd);
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, message: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match message {
            WM_CREATE => {
                let create = &*(lp.0 as *const CREATESTRUCTW);
                let state = create.lpCreateParams.cast::<Ctx>();
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state as isize);
                let report_view = child(
                    hwnd,
                    w!("EDIT"),
                    "",
                    WS_TABSTOP.0
                        | WS_VSCROLL.0
                        | WS_HSCROLL.0
                        | (ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY) as u32,
                    WS_EX_CLIENTEDGE.0,
                    (0, 0, 0, 0),
                    ID_REPORT,
                );
                let report_font = (*state).report_font;
                if !report_font.is_invalid() {
                    SendMessageW(
                        report_view,
                        WM_SETFONT,
                        Some(WPARAM(report_font.0 as usize)),
                        Some(LPARAM(1)),
                    );
                }
                let status = child(hwnd, w!("STATIC"), "", 0, 0, (0, 0, 0, 0), ID_STATUS);
                let button =
                    |label, id| child(hwnd, w!("BUTTON"), label, WS_TABSTOP.0, 0, (0, 0, 0, 0), id);
                let refresh = button("Обновить", ID_REFRESH);
                let copy = button("Скопировать отчёт", ID_COPY);
                let recover = button("Восстановить интернет", ID_RECOVER);
                let close = button("Закрыть", ID_CLOSE);
                if [report_view, status, refresh, copy, recover, close]
                    .iter()
                    .any(HWND::is_invalid)
                {
                    return LRESULT(-1);
                }
                let c = &mut *state;
                c.report_view = report_view;
                c.status = status;
                c.refresh = refresh;
                c.copy = copy;
                c.recover = recover;
                c.close = close;
                update_buttons(hwnd);
                layout(hwnd);
                LRESULT(0)
            }
            WM_GETMINMAXINFO => {
                let sizes = &mut *(lp.0 as *mut MINMAXINFO);
                sizes.ptMinTrackSize.x = 370;
                sizes.ptMinTrackSize.y = 240;
                LRESULT(0)
            }
            WM_SIZE => {
                layout(hwnd);
                LRESULT(0)
            }
            WM_BRING_FORWARD => {
                if IsIconic(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                }
                let _ = SetForegroundWindow(hwnd);
                LRESULT(0)
            }
            WM_COMMAND if (wp.0 >> 16) & 0xffff == BN_CLICKED as usize => {
                match (wp.0 & 0xffff) as i32 {
                    ID_REFRESH => start_refresh(hwnd),
                    ID_COPY => {
                        if let Some((report, status)) = ctx(hwnd)
                            .filter(|c| !c.report.is_empty())
                            .map(|c| (c.report.clone(), c.status))
                        {
                            let status_text = if crate::clipboard::copy_text(Some(hwnd), &report) {
                                "Отчёт скопирован"
                            } else {
                                "Не удалось скопировать отчёт. Попробуйте ещё раз."
                            };
                            set_text(status, status_text);
                        }
                    }
                    ID_RECOVER => start_recovery(hwnd),
                    ID_CLOSE => {
                        let _ = DestroyWindow(hwnd);
                    }
                    _ => {}
                }
                LRESULT(0)
            }
            WM_WORK_DONE => {
                finish_work(hwnd);
                LRESULT(0)
            }
            WM_ERASEBKGND if ctx(hwnd).is_some_and(|c| c.dark) => {
                let mut rect = RECT::default();
                let _ = GetClientRect(hwnd, &mut rect);
                if let Some(c) = ctx(hwnd) {
                    let _ = FillRect(HDC(wp.0 as *mut _), &rect, c.background);
                }
                LRESULT(1)
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT if ctx(hwnd).is_some_and(|c| c.dark) => {
                let hdc = HDC(wp.0 as *mut _);
                let _ = SetTextColor(hdc, rgb(235, 235, 235));
                let _ = SetBkColor(hdc, rgb(28, 28, 28));
                LRESULT(ctx(hwnd).map_or(0, |c| c.background.0 as isize))
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, message, wp, lp),
        }
    }
}
