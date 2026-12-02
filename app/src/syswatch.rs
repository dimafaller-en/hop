//! Наблюдатель системных событий Windows: смена сети/маршрута и сон/пробуждение.
//!
//! Все Win32-колбэки строго lock-free (только атомарные флаги и `Thread::unpark`),
//! а сглаживание (debounce) и вызов `Core` выполняются в отдельном потоке.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{JoinHandle, Thread};
use std::time::{Duration, Instant};

use hop_core::Core;
use hop_core::applog::log;
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, RegisterSuspendResumeNotification,
    UnregisterSuspendResumeNotification,
};
use windows::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
};

const NET_DEBOUNCE: Duration = Duration::from_millis(700);
const WAKE_DEBOUNCE: Duration = Duration::from_millis(1200);
const WAKE_DEDUP_WINDOW: Duration = Duration::from_secs(5);

struct WatchCtx {
    net_dirty: AtomicBool,
    wake_pending: AtomicBool,
    saw_suspend: AtomicBool,
    stop: AtomicBool,
    worker: OnceLock<Thread>,
}

fn wake_worker(ctx: &WatchCtx) {
    if let Some(t) = ctx.worker.get() {
        t.unpark();
    }
}

unsafe fn mark_net_dirty(caller_ctx: *const c_void) {
    if caller_ctx.is_null() {
        return;
    }
    // SAFETY: `caller_ctx` указывает на `WatchCtx`, живой до завершения `stop()`,
    // который сначала отменяет все подписки через `CancelMibChangeNotify2`.
    let ctx = unsafe { &*(caller_ctx as *const WatchCtx) };
    ctx.net_dirty.store(true, Ordering::Release);
    wake_worker(ctx);
}

unsafe extern "system" fn route_cb(
    caller_ctx: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _notif_type: MIB_NOTIFICATION_TYPE,
) {
    unsafe { mark_net_dirty(caller_ctx) };
}

unsafe extern "system" fn iface_cb(
    caller_ctx: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notif_type: MIB_NOTIFICATION_TYPE,
) {
    unsafe { mark_net_dirty(caller_ctx) };
}

unsafe extern "system" fn unicast_cb(
    caller_ctx: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _notif_type: MIB_NOTIFICATION_TYPE,
) {
    unsafe { mark_net_dirty(caller_ctx) };
}

unsafe extern "system" fn power_cb(
    caller_ctx: *const c_void,
    event_type: u32,
    _setting: *const c_void,
) -> u32 {
    if caller_ctx.is_null() {
        return ERROR_SUCCESS.0;
    }
    // SAFETY: `caller_ctx` указывает на `WatchCtx`, живой до `UnregisterSuspendResumeNotification` в `stop()`.
    let ctx = unsafe { &*(caller_ctx as *const WatchCtx) };
    match event_type {
        PBT_APMSUSPEND => {
            ctx.saw_suspend.store(true, Ordering::Release);
        }
        PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC => {
            ctx.wake_pending.store(true, Ordering::Release);
            wake_worker(ctx);
        }
        _ => {}
    }
    ERROR_SUCCESS.0
}

fn run_debounce(ctx: &WatchCtx, core: &Core) {
    let mut net_deadline: Option<Instant> = None;
    let mut wake_deadline: Option<Instant> = None;
    let mut last_wake_at: Option<Instant> = None;

    loop {
        if ctx.stop.load(Ordering::Acquire) {
            break;
        }

        let now = Instant::now();
        if ctx.net_dirty.swap(false, Ordering::AcqRel) {
            net_deadline = Some(now + NET_DEBOUNCE);
        }
        if ctx.wake_pending.swap(false, Ordering::AcqRel) {
            wake_deadline = Some(now + WAKE_DEBOUNCE);
        }

        let now = Instant::now();
        if wake_deadline.is_some_and(|d| now >= d) {
            wake_deadline = None;
            let saw_suspend = ctx.saw_suspend.swap(false, Ordering::AcqRel);
            let outside_dedup = last_wake_at.is_none_or(|t| now.duration_since(t) >= WAKE_DEDUP_WINDOW);
            if saw_suspend || outside_dedup {
                last_wake_at = Some(now);
                core.notify_wake();
            }
        }
        if net_deadline.is_some_and(|d| now >= d) {
            net_deadline = None;
            core.notify_network_change();
        }

        if ctx.stop.load(Ordering::Acquire) {
            break;
        }
        if ctx.net_dirty.load(Ordering::Acquire) || ctx.wake_pending.load(Ordering::Acquire) {
            continue;
        }

        let next = match (net_deadline, wake_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match next {
            Some(deadline) => {
                let wait = deadline.saturating_duration_since(Instant::now());
                if !wait.is_zero() {
                    std::thread::park_timeout(wait);
                }
            }
            None => std::thread::park(),
        }
    }
}

pub struct SysWatch {
    power_handle: Option<HPOWERNOTIFY>,
    power_params_ptr: Option<*mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS>,
    mib_handles: Vec<HANDLE>,
    ctx: Arc<WatchCtx>,
    ctx_raw: Option<*const WatchCtx>,
    worker: Option<JoinHandle<()>>,
}

impl SysWatch {
    pub fn start(core: Arc<Core>) -> SysWatch {
        let ctx = Arc::new(WatchCtx {
            net_dirty: AtomicBool::new(false),
            wake_pending: AtomicBool::new(false),
            saw_suspend: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            worker: OnceLock::new(),
        });

        let ctx_t = ctx.clone();
        let worker = std::thread::Builder::new()
            .name("syswatch".to_string())
            .spawn(move || run_debounce(&ctx_t, &core))
            .expect("не удалось запустить поток syswatch");
        let _ = ctx.worker.set(worker.thread().clone());

        let ctx_raw = Arc::into_raw(ctx.clone());
        let ctx_void = ctx_raw as *const c_void;

        let mut mib_handles = Vec::new();
        let mut h = HANDLE::default();
        // SAFETY: `route_cb` не блокируется и не освобождает `ctx_void`; отменяется через `CancelMibChangeNotify2` в `stop()`.
        if unsafe { NotifyRouteChange2(AF_INET, Some(route_cb), ctx_void, false, &mut h) }
            == NO_ERROR
        {
            mib_handles.push(h);
        } else {
            log("syswatch: NotifyRouteChange2 не зарегистрирован");
        }

        let mut h = HANDLE::default();
        // SAFETY: аналогично `NotifyRouteChange2`.
        if unsafe {
            NotifyIpInterfaceChange(AF_INET, Some(iface_cb), Some(ctx_void), false, &mut h)
        } == NO_ERROR
        {
            mib_handles.push(h);
        } else {
            log("syswatch: NotifyIpInterfaceChange не зарегистрирован");
        }

        let mut h = HANDLE::default();
        // SAFETY: аналогично `NotifyRouteChange2`.
        if unsafe {
            NotifyUnicastIpAddressChange(AF_INET, Some(unicast_cb), Some(ctx_void), false, &mut h)
        } == NO_ERROR
        {
            mib_handles.push(h);
        } else {
            log("syswatch: NotifyUnicastIpAddressChange не зарегистрирован");
        }

        let params_ptr = Box::into_raw(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(power_cb),
            Context: ctx_void as *mut c_void,
        }));
        let mut power_handle = None;
        let mut power_params_ptr = None;
        // SAFETY: `params_ptr` валиден до `UnregisterSuspendResumeNotification` и освобождения в `stop()`.
        match unsafe {
            RegisterSuspendResumeNotification(
                HANDLE(params_ptr as *mut c_void),
                DEVICE_NOTIFY_CALLBACK,
            )
        } {
            Ok(hp) => {
                power_handle = Some(hp);
                power_params_ptr = Some(params_ptr);
            }
            Err(e) => {
                log(format!("syswatch: RegisterSuspendResumeNotification не удался: {e}"));
                // SAFETY: регистрация не удалась, указатель никому не передан.
                unsafe { drop(Box::from_raw(params_ptr)) };
            }
        }

        SysWatch {
            power_handle,
            power_params_ptr,
            mib_handles,
            ctx,
            ctx_raw: Some(ctx_raw),
            worker: Some(worker),
        }
    }

    pub fn stop(&mut self) {
        let mut all_unregistered = true;
        if let Some(hp) = self.power_handle.take() {
            // SAFETY: отписываемся строго вне колбэков; после возврата `power_cb` больше не вызывается.
            let res = unsafe { UnregisterSuspendResumeNotification(hp) };
            if res.is_ok() {
                if let Some(params_ptr) = self.power_params_ptr.take() {
                    // SAFETY: `power_handle` отменён успешно.
                    unsafe {
                        drop(Box::from_raw(params_ptr));
                    }
                }
            } else {
                all_unregistered = false;
                let _ = self.power_params_ptr.take();
            }
        } else if let Some(params_ptr) = self.power_params_ptr.take() {
            unsafe {
                drop(Box::from_raw(params_ptr));
            }
        }
        for h in self.mib_handles.drain(..) {
            // SAFETY: отменяем все MIB-подписки строго вне колбэков и без блокировок.
            let st = unsafe { CancelMibChangeNotify2(h) };
            if st != windows::Win32::Foundation::NO_ERROR {
                all_unregistered = false;
            }
        }

        self.ctx.stop.store(true, Ordering::Release);
        wake_worker(&self.ctx);
        if let Some(jh) = self.worker.take() {
            let _ = jh.join();
        }

        if let Some(raw) = self.ctx_raw.take()
            && all_unregistered
        {
            // SAFETY: все колбэки успешно отменены, а рабочий поток завершён.
            unsafe {
                drop(Arc::from_raw(raw));
            }
        }
    }
}

impl Drop for SysWatch {
    fn drop(&mut self) {
        self.stop();
    }
}
