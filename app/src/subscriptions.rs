//! Windows UI for service routes and subscription maintenance.

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};

use hop_core::Core;
use hop_core::subscription::{Choices, Status};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::w;

use crate::dialog::{dialog_child, get_text, native_dialog, set_text};

const OPENING: isize = -1;
static WINDOW: AtomicIsize = AtomicIsize::new(0);
const WORK_DONE: u32 = WM_APP + 1;
const SHOW_AGAIN: u32 = WM_APP + 2;
const STATUS_TIMER: usize = 1;
const IMPORT_CLIPBOARD: i32 = 101;
const IMPORT_URL: i32 = 102;
const REFRESH: i32 = 103;
const CHECK: i32 = 104;
const DELETE: i32 = 105;
const CLAUDE: i32 = 106;
const CODEX: i32 = 107;
const ANTIGRAVITY: i32 = 108;
const REPORT: i32 = 109;
const FEEDBACK: i32 = 110;
const ROUTE_HINT: i32 = 111;
const URL_EDIT: i32 = 112;
const URL_ERROR: i32 = 113;
const COMBOS: [i32; 3] = [CLAUDE, CODEX, ANTIGRAVITY];

#[derive(Clone)]
enum Source {
    Live(Arc<Core>),
    #[cfg(test)]
    Static(Arc<Mutex<Status>>),
}

struct ViewStatus {
    subscription: Status,
    regular_exit: bool,
}

enum Action {
    Clipboard,
    Import(String),
    Refresh,
    Check,
    Delete,
    Apply(Choices),
}

impl Action {
    fn progress(&self) -> &'static str {
        match self {
            Action::Clipboard | Action::Import(_) => "Импортирую подписку…",
            Action::Refresh => "Обновляю подписку…",
            Action::Check => "Запускаю проверку…",
            Action::Delete => "Удаляю подписку…",
            Action::Apply(_) => "Сохраняю маршруты…",
        }
    }
}

impl Source {
    fn status(&self) -> ViewStatus {
        match self {
            Source::Live(core) => ViewStatus {
                subscription: core.subscription_status(),
                regular_exit: crate::view::has_regular_exit(&core.snapshot()),
            },
            #[cfg(test)]
            Source::Static(source) => ViewStatus {
                subscription: source.lock().unwrap().clone(),
                regular_exit: false,
            },
        }
    }

    fn execute(&self, action: Action) -> String {
        match self {
            // Ошибки загрузки и разбора могут содержать исходный адрес. Интерфейс
            // показывает только сообщение о действии, без исходного текста ошибки.
            Source::Live(core) => match action {
                Action::Clipboard => match crate::clipboard::read_text() {
                    Some(text) if !text.trim().is_empty() => import(core, &text),
                    _ => "Скопируйте ссылки или HTTPS-адрес подписки и повторите импорт.".into(),
                },
                Action::Import(text) => import(core, &text),
                Action::Refresh => match core.refresh_subscription() {
                    Ok(count) => format!("Подписка обновлена. Серверов — {count}"),
                    Err(_) => {
                        "Не удалось обновить подписку. Проверьте подключение и повторите.".into()
                    }
                },
                Action::Check => {
                    core.check_subscription();
                    "Проверка запущена. Результаты появятся в статистике.".into()
                }
                Action::Delete => {
                    if core.clear_subscription().is_ok() {
                        "Подписка удалена".into()
                    } else {
                        "Не удалось удалить подписку. Попробуйте ещё раз.".into()
                    }
                }
                Action::Apply(choices) => {
                    if core.set_subscription(choices).is_ok() {
                        "Маршруты сохранены".into()
                    } else {
                        "Не удалось сохранить маршруты. Проверьте выбор и повторите.".into()
                    }
                }
            },
            #[cfg(test)]
            Source::Static(source) => {
                let mut fixture = source.lock().unwrap();
                match action {
                    Action::Apply(choices) => fixture.choices = choices,
                    Action::Delete => *fixture = Status::default(),
                    _ => {}
                }
                "Работа с тестовой подпиской завершена".into()
            }
        }
    }
}

fn import(core: &Core, text: &str) -> String {
    match core.import_subscription(text.trim()) {
        Ok(count) => format!("Импортировано серверов — {count}"),
        Err(_) => "Не удалось импортировать подписку. Проверьте ссылки или адрес.".into(),
    }
}

enum Completion {
    Poll {
        revision: u64,
        status: ViewStatus,
    },
    Action {
        feedback: String,
        status: ViewStatus,
    },
}

struct State {
    source: Source,
    live_window: bool,
    status: Option<ViewStatus>,
    busy: bool,
    polling: bool,
    revision: u64,
    results: Arc<Mutex<Vec<Completion>>>,
}

struct OpenGuard;

impl Drop for OpenGuard {
    fn drop(&mut self) {
        WINDOW.store(0, Ordering::SeqCst);
    }
}

pub fn open(core: Arc<Core>) {
    let guard = match WINDOW.compare_exchange(0, OPENING, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => OpenGuard,
        Err(raw) if raw > 0 => {
            post(raw, SHOW_AGAIN);
            return;
        }
        Err(_) => return,
    };
    if std::thread::Builder::new()
        .name("hop-subscription-window".into())
        .spawn(move || {
            let _guard = guard;
            if show(Source::Live(core), true).is_err() {
                show_open_error();
            }
        })
        .is_err()
    {
        show_open_error();
    }
}

pub fn close() {
    let raw = WINDOW.load(Ordering::SeqCst);
    if raw > 0 {
        post(raw, WM_CLOSE);
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn show_static_subscription(status: Status) -> windows::core::Result<()> {
    show(Source::Static(Arc::new(Mutex::new(status))), false)
}

fn post(raw: isize, message: u32) {
    let _ = unsafe { PostMessageW(Some(HWND(raw as *mut _)), message, WPARAM(0), LPARAM(0)) };
}

fn show_open_error() {
    unsafe {
        MessageBoxW(
            None,
            w!("Не удалось открыть подписку."),
            w!("Hop"),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn show(source: Source, live_window: bool) -> windows::core::Result<()> {
    let mut state = State {
        source,
        live_window,
        status: None,
        busy: false,
        polling: false,
        revision: 0,
        results: Arc::new(Mutex::new(Vec::new())),
    };
    unsafe {
        native_dialog(
            None,
            (326, 251),
            Some(window_proc),
            LPARAM(std::ptr::from_mut(&mut state) as isize),
        )?;
    }
    Ok(())
}

unsafe fn state<'a>(hwnd: HWND) -> Option<&'a mut State> {
    unsafe { (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut State).as_mut() }
}

unsafe fn item(hwnd: HWND, id: i32) -> HWND {
    unsafe { GetDlgItem(Some(hwnd), id).unwrap_or_default() }
}

unsafe fn note(hwnd: HWND, text: &str) {
    unsafe { set_text(item(hwnd, FEEDBACK), text) }
}

fn spawn_work(
    hwnd: HWND,
    results: Arc<Mutex<Vec<Completion>>>,
    work: impl FnOnce() -> Completion + Send + 'static,
) -> bool {
    let raw = hwnd.0 as isize;
    std::thread::Builder::new()
        .name("hop-subscription-worker".into())
        .spawn(move || {
            let completion = work();
            results.lock().unwrap().push(completion);
            post(raw, WORK_DONE);
        })
        .is_ok()
}

unsafe fn poll(hwnd: HWND) {
    unsafe {
        let Some(s) = state(hwnd) else { return };
        if s.busy || s.polling {
            return;
        }
        let source = s.source.clone();
        let revision = s.revision;
        s.polling = spawn_work(hwnd, s.results.clone(), move || Completion::Poll {
            revision,
            status: source.status(),
        });
    }
}

unsafe fn start_action(hwnd: HWND, action: Action) {
    unsafe {
        let Some(s) = state(hwnd) else { return };
        if s.busy {
            return;
        }
        let source = s.source.clone();
        let progress = action.progress();
        s.busy = spawn_work(hwnd, s.results.clone(), move || {
            let feedback = source.execute(action);
            Completion::Action {
                feedback,
                status: source.status(),
            }
        });
        if s.busy {
            s.revision = s.revision.wrapping_add(1);
            note(hwnd, progress);
        } else {
            note(hwnd, "Не удалось запустить операцию. Попробуйте ещё раз.");
        }
        update_buttons(hwnd);
    }
}

unsafe fn combo_choice(hwnd: HWND, id: i32) -> String {
    unsafe {
        match SendMessageW(item(hwnd, id), CB_GETCURSEL, None, None).0 {
            ..=0 => "off".into(),
            1 => "auto".into(),
            index => (index - 1).to_string(),
        }
    }
}

unsafe fn form_choices(hwnd: HWND) -> Choices {
    unsafe {
        Choices {
            claude: combo_choice(hwnd, CLAUDE),
            codex: combo_choice(hwnd, CODEX),
            antigravity: combo_choice(hwnd, ANTIGRAVITY),
        }
    }
}

unsafe fn update_buttons(hwnd: HWND) {
    unsafe {
        let form = form_choices(hwnd);
        let Some((idle, has_servers, has_url, has_changes)) = state(hwnd).map(|s| {
            let status = s.status.as_ref().map(|v| &v.subscription);
            (
                !s.busy,
                status.is_some_and(|status| !status.servers.is_empty()),
                status.is_some_and(|status| status.can_refresh),
                status.is_some_and(|status| status.choices != form),
            )
        }) else {
            return;
        };
        for (id, enabled) in [
            (IMPORT_CLIPBOARD, idle),
            (IMPORT_URL, idle),
            (REFRESH, idle && has_url),
            (CHECK, idle && has_servers),
            (DELETE, idle && (has_servers || has_url)),
            (IDOK.0, idle && has_servers && has_changes),
        ] {
            let _ = EnableWindow(item(hwnd, id), enabled);
        }
        for id in COMBOS {
            let _ = EnableWindow(item(hwnd, id), idle && has_servers);
        }
    }
}

unsafe fn fill_combo(hwnd: HWND, id: i32, selected: &str, servers: &[String]) {
    unsafe {
        let combo = item(hwnd, id);
        SendMessageW(combo, CB_RESETCONTENT, None, None);
        let modes = ["Обычный Hop", "Авто по подписке"];
        let count = if servers.is_empty() { 1 } else { modes.len() };
        for label in modes[..count]
            .iter()
            .copied()
            .chain(servers.iter().map(String::as_str))
        {
            let wide = label
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect::<Vec<_>>();
            SendMessageW(
                combo,
                CB_ADDSTRING,
                None,
                Some(LPARAM(wide.as_ptr() as isize)),
            );
        }
        let index = match selected {
            "auto" if !servers.is_empty() => 1,
            "off" => 0,
            value => value
                .parse::<usize>()
                .ok()
                .filter(|index| (1..=servers.len()).contains(index))
                .map_or(0, |index| index + 1),
        };
        SendMessageW(combo, CB_SETCURSEL, Some(WPARAM(index)), None);
    }
}

unsafe fn render_status(hwnd: HWND, incoming: ViewStatus) {
    unsafe {
        let Some(s) = state(hwnd) else { return };
        let previous = s.status.replace(incoming);
        let current = s.status.as_ref().unwrap();
        let choices_changed = previous.as_ref().is_none_or(|prev| {
            prev.subscription.servers != current.subscription.servers
                || prev.subscription.choices != current.subscription.choices
        });
        let report_changed = previous
            .as_ref()
            .is_none_or(|prev| prev.subscription.report != current.subscription.report);
        let combo_data = choices_changed.then(|| {
            (
                current.subscription.choices.clone(),
                current.subscription.servers.clone(),
            )
        });
        let report = report_changed.then(|| current.subscription.report.clone());
        let regular_exit = current.regular_exit;

        if let Some((choices, labels)) = combo_data {
            let values = [&choices.claude, &choices.codex, &choices.antigravity];
            for (id, value) in COMBOS.into_iter().zip(values) {
                fill_combo(hwnd, id, value, &labels);
            }
        }
        if let Some(report) = report {
            let visible: String = if report.is_empty() {
                "Подписка пока не добавлена".into()
            } else {
                report.replace("\r\n", "\n").replace('\n', "\r\n")
            };
            let list = item(hwnd, REPORT);
            let top = SendMessageW(list, LB_GETTOPINDEX, None, None).0.max(0) as usize;
            SendMessageW(list, WM_SETREDRAW, Some(WPARAM(0)), None);
            SendMessageW(list, LB_RESETCONTENT, None, None);
            for line in visible.lines() {
                let text: Vec<_> = line.encode_utf16().chain([0]).collect();
                SendMessageW(list, LB_ADDSTRING, None, Some(LPARAM(text.as_ptr() as isize)));
            }
            SendMessageW(list, LB_SETTOPINDEX, Some(WPARAM(top)), None);
            SendMessageW(list, WM_SETREDRAW, Some(WPARAM(1)), None);
            let _ = windows::Win32::Graphics::Gdi::InvalidateRect(Some(list), None, true);
        }
        let hint = if regular_exit {
            "Smart DNS имеет приоритет для выбранных в нём сервисов."
        } else {
            "Без обычного сервера Hop выберите подписку для всех трёх сервисов. Smart DNS имеет приоритет для выбранных в нём сервисов."
        };
        set_text(item(hwnd, ROUTE_HINT), hint);
        update_buttons(hwnd);
    }
}

unsafe fn finish_work(hwnd: HWND) {
    unsafe {
        let Some(results) = state(hwnd).map(|s| std::mem::take(&mut *s.results.lock().unwrap()))
        else {
            return;
        };
        for result in results {
            let Some(s) = state(hwnd) else { return };
            match result {
                Completion::Poll { revision, status } => {
                    s.polling = false;
                    if revision == s.revision && !s.busy {
                        render_status(hwnd, status);
                    }
                }
                Completion::Action { feedback, status } => {
                    s.busy = false;
                    render_status(hwnd, status);
                    note(hwnd, &feedback);
                    crate::popover::notify_updated();
                }
            }
        }
    }
}

unsafe fn apply(hwnd: HWND) {
    unsafe {
        let choices = form_choices(hwnd);
        let Some(status) = state(hwnd).and_then(|s| s.status.as_ref()) else {
            return;
        };
        if status.subscription.choices == choices {
            return;
        }
        let selected = [&choices.claude, &choices.codex, &choices.antigravity]
            .into_iter()
            .filter(|choice| choice.as_str() != "off")
            .count();
        if !status.regular_exit && (1..3).contains(&selected) {
            note(
                hwnd,
                "Выберите подписку для всех трёх сервисов или добавьте обычный сервер Hop.",
            );
            return;
        }
        start_action(hwnd, Action::Apply(choices));
    }
}

unsafe fn button(hwnd: HWND, text: &str, rect: (i32, i32, i32, i32), id: i32) {
    unsafe {
        dialog_child(hwnd, w!("BUTTON"), text, WS_TABSTOP.0, 0, rect, id);
    }
}

unsafe fn build_form(hwnd: HWND) {
    unsafe {
        set_text(hwnd, "Подписка Hop");
        button(hwnd, "Импорт из буфера", (8, 8, 89, 15), IMPORT_CLIPBOARD);
        button(hwnd, "Импорт по URL…", (102, 8, 85, 15), IMPORT_URL);
        button(hwnd, "Обновить", (192, 8, 59, 15), REFRESH);
        button(hwnd, "Проверить", (256, 8, 62, 15), CHECK);

        for (index, (label, id)) in ["Claude", "Codex", "Antigravity"]
            .into_iter()
            .zip(COMBOS)
            .enumerate()
        {
            let y = 35 + index as i32 * 20;
            // Windows использует предыдущую статическую подпись как имя поля.
            dialog_child(hwnd, w!("STATIC"), label, 0, 0, (8, y + 2, 68, 10), -1);
            dialog_child(
                hwnd,
                w!("COMBOBOX"),
                "",
                WS_TABSTOP.0 | WS_VSCROLL.0 | CBS_DROPDOWNLIST as u32,
                0,
                (81, y, 237, 85),
                id,
            );
            fill_combo(hwnd, id, "off", &[]);
        }
        dialog_child(hwnd, w!("STATIC"), "", 0, 0, (8, 95, 310, 20), ROUTE_HINT);
        dialog_child(
            hwnd,
            w!("STATIC"),
            "Статистика",
            0,
            0,
            (8, 122, 310, 10),
            -1,
        );
        dialog_child(
            hwnd,
            w!("LISTBOX"),
            "",
            WS_TABSTOP.0 | WS_VSCROLL.0 | (LBS_NOINTEGRALHEIGHT | LBS_HASSTRINGS) as u32,
            WS_EX_CLIENTEDGE.0,
            (8, 134, 310, 65),
            REPORT,
        );
        dialog_child(hwnd, w!("STATIC"), "", 0, 0, (8, 203, 310, 20), FEEDBACK);
        button(hwnd, "Удалить подписку…", (8, 229, 94, 15), DELETE);
        button(hwnd, "Сохранить", (193, 229, 59, 15), IDOK.0);
        button(hwnd, "Закрыть", (259, 229, 59, 15), IDCANCEL.0);
        update_buttons(hwnd);
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    unsafe {
        match msg {
            WM_INITDIALOG => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, lp.0);
                if state(hwnd).is_some_and(|s| s.live_window) {
                    WINDOW.store(hwnd.0 as isize, Ordering::SeqCst);
                }
                build_form(hwnd);
                let _ = SetTimer(Some(hwnd), STATUS_TIMER, 2_000, None);
                poll(hwnd);
                let _ = SetFocus(Some(item(hwnd, IMPORT_CLIPBOARD)));
                0
            }
            SHOW_AGAIN => {
                if IsIconic(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                }
                let _ = SetForegroundWindow(hwnd);
                1
            }
            WM_TIMER if wp.0 == STATUS_TIMER => {
                poll(hwnd);
                1
            }
            WORK_DONE => {
                finish_work(hwnd);
                1
            }
            WM_DESTROY => {
                let _ = KillTimer(Some(hwnd), STATUS_TIMER);
                0
            }
            WM_CLOSE => {
                let _ = EndDialog(hwnd, 0);
                1
            }
            WM_COMMAND => {
                let id = (wp.0 & 0xffff) as i32;
                let code = (wp.0 >> 16) & 0xffff;
                if COMBOS.contains(&id) && code == CBN_SELCHANGE as usize {
                    update_buttons(hwnd);
                    return 1;
                }
                if code != BN_CLICKED as usize {
                    return 0;
                }
                match id {
                    id if id == IDCANCEL.0 => {
                        let _ = EndDialog(hwnd, 0);
                    }
                    id if id == IDOK.0 => apply(hwnd),
                    IMPORT_CLIPBOARD => start_action(hwnd, Action::Clipboard),
                    IMPORT_URL => {
                        if let Some(url) = ask_url(hwnd) {
                            start_action(hwnd, Action::Import(url));
                        }
                    }
                    REFRESH => start_action(hwnd, Action::Refresh),
                    CHECK => start_action(hwnd, Action::Check),
                    DELETE => {
                        if MessageBoxW(
                            Some(hwnd),
                            w!(
                                "Удалить подписку и вернуть обычный маршрут Hop для Claude, Codex и Antigravity?"
                            ),
                            w!("Удалить подписку"),
                            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION,
                        ) == IDYES
                        {
                            start_action(hwnd, Action::Delete);
                        }
                    }
                    _ => return 0,
                }
                1
            }
            _ => 0,
        }
    }
}

unsafe fn ask_url(owner: HWND) -> Option<String> {
    unsafe {
        let mut url = String::new();
        match native_dialog(
            Some(owner),
            (272, 82),
            Some(url_proc),
            LPARAM(std::ptr::from_mut(&mut url) as isize),
        ) {
            Ok(result) if result == IDOK.0 as isize => Some(url),
            Ok(_) => None,
            Err(_) => {
                note(owner, "Не удалось открыть ввод адреса.");
                None
            }
        }
    }
}

unsafe extern "system" fn url_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    unsafe {
        match msg {
            WM_INITDIALOG => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, lp.0);
                set_text(hwnd, "Импорт подписки по URL");
                dialog_child(
                    hwnd,
                    w!("STATIC"),
                    "HTTPS-адрес подписки",
                    0,
                    0,
                    (8, 8, 256, 10),
                    -1,
                );
                let input = dialog_child(
                    hwnd,
                    w!("EDIT"),
                    "",
                    WS_TABSTOP.0 | (ES_PASSWORD | ES_AUTOHSCROLL) as u32,
                    WS_EX_CLIENTEDGE.0,
                    (8, 21, 256, 14),
                    URL_EDIT,
                );
                dialog_child(
                    hwnd,
                    w!("STATIC"),
                    "Адрес скрыт при вводе",
                    0,
                    0,
                    (8, 40, 256, 12),
                    URL_ERROR,
                );
                dialog_child(
                    hwnd,
                    w!("BUTTON"),
                    "Импортировать",
                    WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32,
                    0,
                    (123, 60, 77, 15),
                    IDOK.0,
                );
                button(hwnd, "Отмена", (206, 60, 58, 15), IDCANCEL.0);
                SendMessageW(hwnd, DM_SETDEFID, Some(WPARAM(IDOK.0 as usize)), None);
                let _ = SetFocus(Some(input));
                0
            }
            WM_CLOSE => {
                let _ = EndDialog(hwnd, 0);
                1
            }
            WM_COMMAND if (wp.0 >> 16) & 0xffff == BN_CLICKED as usize => {
                match (wp.0 & 0xffff) as i32 {
                    id if id == IDOK.0 => {
                        let url = get_text(item(hwnd, URL_EDIT)).trim().to_owned();
                        if url
                            .strip_prefix("https://")
                            .is_some_and(|rest| !rest.is_empty())
                        {
                            *(GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut String) = url;
                            let _ = EndDialog(hwnd, IDOK.0 as isize);
                        } else {
                            set_text(
                                item(hwnd, URL_ERROR),
                                "Введите адрес, начинающийся с https://.",
                            );
                            let _ = SetFocus(Some(item(hwnd, URL_EDIT)));
                        }
                        1
                    }
                    id if id == IDCANCEL.0 => {
                        let _ = EndDialog(hwnd, 0);
                        1
                    }
                    _ => 0,
                }
            }
            _ => 0,
        }
    }
}
