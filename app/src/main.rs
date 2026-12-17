#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ag;
mod autorun;
mod clipboard;
mod diagnostics;
mod dialog;
mod logview;
mod netif;
mod paths;
mod platform;
mod popover;
mod subscriptions;
mod supervisor;
mod sysproxy;
mod syswatch;
mod view;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hop_core::Core;
use hop_core::applog::log;
use hop_core::settings::ExitSetting;
use hop_core::state::{Event, Notice, Snapshot};
use paths::Paths;
use platform::WinPlatform;
use popover::PopAction;
use tao::event::{Event as TaoEvent, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW, SW_SHOWNORMAL};
use windows::core::{PCWSTR, w};

/// Один экземпляр: именованный мьютекс. None — уже запущен.
fn single_instance() -> Option<HANDLE> {
    unsafe {
        let h = CreateMutexW(None, false, w!("Local\\hop-proxy")).ok()?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            return None;
        }
        Some(h)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn show_error_box(msg: &str) {
    let text = wide(msg);
    let title = wide("Hop — ошибка запуска");
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

enum Ui {
    Snap(Snapshot),
    TrayClick,
    Pop(PopAction),
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn toast(text: String) {
    std::thread::spawn(move || {
        if let Err(e) = notify_rust::Notification::new()
            .summary("Hop")
            .body(&text)
            .show()
        {
            log(format!("уведомление не показано: {e}"));
        }
    });
}

fn show_notice(n: Notice, snap: Snapshot) {
    match n {
        Notice::ExitSwitched(k) => {
            let name = view::exit_label(&snap, k);
            toast(format!("Новый выход Hop — {name}"));
        }
        Notice::AllBad => toast("Hop: нет связи ни через один сервер".into()),
        Notice::Recovered => toast("Hop: связь восстановлена".into()),
        Notice::ConfigRejected(e) => toast(format!("Hop: конфиг не принят — {e}")),
        Notice::UpdateAvailable(u) => {
            toast(format!("Доступна новая версия Hop — {}", u.version));
        }
    }
}

fn open_https_url(url: &str) {
    if !url.starts_with("https://") {
        log(format!("отклонён небезопасный URL: {url}"));
        return;
    }
    let wurl = wide(url);
    unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            PCWSTR(wurl.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

fn shell_open(path: &Path) {
    let p = wide(&path.as_os_str().to_string_lossy());
    unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            PCWSTR(p.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

fn apply(tray: &TrayIcon, s: &Snapshot) {
    let _ = tray.set_icon(Some(view::icon(s.level())));
    let _ = tray.set_tooltip(Some(view::tooltip(s)));
    popover::notify_updated();
}

fn main() {
    if let Some(result) = ag::command() {
        if let Err(error) = result {
            eprintln!("Hop: {error}");
            std::process::exit(1);
        }
        return;
    }
    let Some(_mutex) = single_instance() else {
        return;
    };
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--recover-proxy-on-boot")) {
        if sysproxy::recover_on_boot().is_err() || !autorun::points_here() {
            return;
        }
    }
    autorun::sync_path();
    let paths = Paths::resolve();
    if !paths.sing_box_exe().is_file() {
        let msg = format!(
            "Не удалось запустить Hop:\n\nНе найден файл bin\\sing-box.exe ({}).\nРаспакуйте архив Hop полностью, вместе с папкой bin.",
            paths.sing_box_exe().display()
        );
        log(&msg);
        show_error_box(&msg);
        return;
    }
    let core = match Core::start(paths.to_core(), Arc::new(WinPlatform)) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            let msg = format!("Не удалось запустить Hop:\n\n{e}");
            log(&msg);
            show_error_box(&msg);
            return;
        }
    };
    let mut syswatch = Some(syswatch::SysWatch::start(core.clone()));
    ag::monitor(Arc::downgrade(&core));

    let event_loop = EventLoopBuilder::<Ui>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let p_tray = event_loop.create_proxy();
    TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left | MouseButton::Right,
            button_state: MouseButtonState::Up,
            ..
        } = e
        {
            let _ = p_tray.send_event(Ui::TrayClick);
        }
    }));

    let p_pop = event_loop.create_proxy();
    let pop_dispatch: Arc<dyn Fn(PopAction) + Send + Sync> = Arc::new(move |a| {
        let _ = p_pop.send_event(Ui::Pop(a));
    });

    let suppress_until = Arc::new(AtomicU64::new(0));
    {
        let rx = core.subscribe();
        let suppress = suppress_until.clone();
        let core2 = core.clone();
        let startup_err = core.snapshot().config_error;
        std::thread::spawn(move || {
            if let Some(e) = startup_err {
                show_notice(Notice::ConfigRejected(e), core2.snapshot());
            }
            for ev in rx {
                match ev {
                    Event::Changed(s) => {
                        if proxy.send_event(Ui::Snap(s)).is_err() {
                            break;
                        }
                    }
                    Event::Notice(n) => {
                        if matches!(n, Notice::ExitSwitched(_))
                            && now_ms() < suppress.load(Ordering::SeqCst)
                        {
                            continue;
                        }
                        show_notice(n, core2.snapshot());
                    }
                }
            }
        });
    }

    let mut tray: Option<TrayIcon> = None;
    let mut last = core.snapshot();
    let core_loop = core.clone();
    let (exit_tx, exit_rx) = std::sync::mpsc::channel::<ExitSetting>();
    {
        let core_exit = core.clone();
        let sup_exit = suppress_until.clone();
        std::thread::spawn(move || {
            while let Ok(setting) = exit_rx.recv() {
                sup_exit.store(now_ms() + 60_000, Ordering::SeqCst);
                if let Err(e) = core_exit.set_exit(setting) {
                    log(format!("выбор выхода не применён: {e}"));
                }
                sup_exit.store(now_ms() + 2_000, Ordering::SeqCst);
            }
        });
    }

    let (ads_tx, ads_rx) = std::sync::mpsc::channel::<()>();
    {
        let core_ads = core.clone();
        let p_ads = event_loop.create_proxy();
        std::thread::spawn(move || {
            while ads_rx.recv().is_ok() {
                let want = !core_ads.ads_block_enabled();
                if let Err(e) = core_ads.set_ads_block(want) {
                    log(format!("блокировка рекламы не изменена: {e}"));
                }
                let _ = p_ads.send_event(Ui::Snap(core_ads.snapshot()));
            }
        });
    }

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;

        let mut handle_action = |action: PopAction,
                             tray_ref: &mut Option<TrayIcon>,
                             last_snap: &Snapshot,
                             flow_ref: &mut ControlFlow| {
            match action {
                PopAction::Exit(s) => {
                    let _ = exit_tx.send(s);
                }
                PopAction::OpenSettings => dialog::open(core_loop.clone()),
                PopAction::OpenDiagnostics => diagnostics::open(core_loop.clone()),
                PopAction::OpenSubscription => subscriptions::open(core_loop.clone()),
                PopAction::CheckNow => {
                    core_loop.check_now();
                    if core_loop.snapshot().subscription_active {
                        core_loop.check_subscription();
                    }
                }
                PopAction::OpenLog => logview::open(core_loop.paths().app_log()),
                PopAction::OpenConfig => shell_open(&core_loop.paths().config()),
                PopAction::ToggleAutorun => {
                    let want = !autorun::is_enabled();
                    if let Err(e) = autorun::set(want) {
                        log(format!("автозапуск не изменён: {e}"));
                    }
                }
                PopAction::ToggleSysproxy => {
                    let want = !core_loop.system_proxy_enabled();
                    if let Err(e) = core_loop.set_system_proxy(want) {
                        log(format!("системный прокси не изменён: {e}"));
                    }
                }
                PopAction::ToggleAds => {
                    let _ = ads_tx.send(());
                }
                PopAction::CopyMainProxy | PopAction::CopyAgProxy | PopAction::CopyDiagnostics => {}
                PopAction::OpenUpdate => {
                    if let Some(upd) = last_snap
                        .available_update
                        .clone()
                        .or_else(|| core_loop.snapshot().available_update)
                    {
                        let safe_url = hop_core::updater::sanitize_release_url(&upd.url);
                        open_https_url(&safe_url);
                    }
                }
                PopAction::Quit => {
                    popover::close();
                    diagnostics::close();
                    subscriptions::close();
                    *tray_ref = None;
                    if let Some(mut sw) = syswatch.take() {
                        sw.stop();
                    }
                    core_loop.shutdown();
                    *flow_ref = ControlFlow::Exit;
                    return;
                }
            }
            if let Some(t) = tray_ref.as_ref() {
                apply(t, last_snap);
            }
        };

        match event {
            TaoEvent::NewEvents(StartCause::Init) => {
                match TrayIconBuilder::new()
                    .with_icon(view::icon(last.level()))
                    .with_tooltip(view::tooltip(&last))
                    .build()
                {
                    Ok(t) => {
                        apply(&t, &last);
                        tray = Some(t);
                        if !last.has_any() && !last.subscription_active {
                            dialog::open(core_loop.clone());
                        }
                    }
                    Err(e) => {
                        let msg = format!("Значок в трее не создан: {e}");
                        log(&msg);
                        if let Some(mut sw) = syswatch.take() {
                            sw.stop();
                        }
                        core_loop.shutdown();
                        *flow = ControlFlow::Exit;
                    }
                }
            }
            TaoEvent::UserEvent(Ui::Snap(s)) => {
                last = s;
                if let Some(t) = &tray {
                    apply(t, &last);
                }
            }
            TaoEvent::UserEvent(Ui::TrayClick) => {
                popover::toggle(core_loop.clone(), pop_dispatch.clone());
            }
            TaoEvent::UserEvent(Ui::Pop(a)) => {
                handle_action(a, &mut tray, &last, flow);
            }
            _ => {}
        }
    });
}
