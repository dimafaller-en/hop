//! Фоновый наблюдатель пробуждения ото сна (`CLOCK_BOOTTIME` vs `CLOCK_MONOTONIC`)
//! и смены сетевых маршрутов/адресов (`ip -4 monitor route address` с polling fallback).

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hop_core::Core;
use hop_core::applog::log;

use crate::netif;

const WAKE_THRESHOLD_NS: i128 = 3_000_000_000;
const WAKE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
const NET_DEBOUNCE: Duration = Duration::from_millis(800);
const POLL_INTERVAL: Duration = Duration::from_secs(5);

struct WatchState {
    stop: bool,
    net_dirty: bool,
    fallback_poll: bool,
    child_pid: Option<libc::pid_t>,
}

/// Управляет фоновыми потоками отслеживания сна и смены сети на Linux.
pub struct SysWatch {
    shared: Arc<(Mutex<WatchState>, Condvar)>,
    stopped: AtomicBool,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl SysWatch {
    /// Запускает фоновое отслеживание пробуждения и смены сети.
    pub fn start(core: Arc<Core>) -> Self {
        let shared = Arc::new((
            Mutex::new(WatchState {
                stop: false,
                net_dirty: false,
                fallback_poll: false,
                child_pid: None,
            }),
            Condvar::new(),
        ));

        let shared_mon = shared.clone();
        let monitor_thread = thread::spawn(move || run_ip_monitor(&shared_mon));

        let shared_watch = shared.clone();
        let watch_thread = thread::spawn(move || run_watch_loop(&shared_watch, &core));

        Self {
            shared,
            stopped: AtomicBool::new(false),
            threads: Mutex::new(vec![monitor_thread, watch_thread]),
        }
    }

    /// Останавливает фоновые потоки и завершает дочерний `ip monitor`.
    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        {
            let (lock, cvar) = &*self.shared;
            let mut st = lock.lock().unwrap();
            st.stop = true;
            if let Some(pid) = st.child_pid
                && pid > 0
            {
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            cvar.notify_all();
        }
        let handles = std::mem::take(&mut *self.threads.lock().unwrap());
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for SysWatch {
    fn drop(&mut self) {
        self.stop();
    }
}

fn read_clock_ns(clock_id: libc::clockid_t) -> Option<i128> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(clock_id, &mut ts) };
    if rc != 0 {
        return None;
    }
    Some(i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec))
}

fn boottime_monotonic_delta_ns() -> Option<i128> {
    let boot = read_clock_ns(libc::CLOCK_BOOTTIME)?;
    let mono = read_clock_ns(libc::CLOCK_MONOTONIC)?;
    Some(boot - mono)
}

fn run_ip_monitor(shared: &Arc<(Mutex<WatchState>, Condvar)>) {
    let (lock, cvar) = &**shared;
    if lock.lock().unwrap().stop {
        return;
    }

    let mut child = match Command::new("ip")
        .args(["-4", "monitor", "route", "address"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            log(format!(
                "syswatch: ip monitor недоступен ({e}), включаю опрос сети раз в 5с"
            ));
            let mut st = lock.lock().unwrap();
            st.fallback_poll = true;
            cvar.notify_all();
            return;
        }
    };

    let pid = child.id() as libc::pid_t;
    {
        let mut st = lock.lock().unwrap();
        if st.stop {
            drop(st);
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        st.child_pid = Some(pid);
    }

    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            if lock.lock().unwrap().stop {
                break;
            }
            match line {
                Ok(text) if !text.trim().is_empty() => {
                    let mut st = lock.lock().unwrap();
                    if st.stop {
                        break;
                    }
                    st.net_dirty = true;
                    cvar.notify_all();
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }

    {
        let mut st = lock.lock().unwrap();
        st.child_pid = None;
        if !st.stop && !st.fallback_poll {
            log("syswatch: ip monitor завершился, переключаюсь на опрос сети раз в 5с");
            st.fallback_poll = true;
            cvar.notify_all();
        }
    }
    let _ = child.wait();
}

fn run_watch_loop(shared: &Arc<(Mutex<WatchState>, Condvar)>, core: &Core) {
    let (lock, cvar) = &**shared;
    let mut prev_delta_ns = boottime_monotonic_delta_ns();
    let mut last_wake_check = Instant::now();
    let mut net_deadline: Option<Instant> = None;
    let mut last_poll = Instant::now();
    let mut last_poll_sig = netif::network_signature();

    let mut st = lock.lock().unwrap();
    loop {
        if st.stop {
            break;
        }

        let now = Instant::now();
        if st.net_dirty {
            st.net_dirty = false;
            net_deadline = Some(now + NET_DEBOUNCE);
        }

        let mut trigger_net = false;
        if let Some(dl) = net_deadline
            && now >= dl
        {
            net_deadline = None;
            trigger_net = true;
        }

        let do_wake_check = now.duration_since(last_wake_check) >= WAKE_CHECK_INTERVAL;
        if do_wake_check {
            last_wake_check = now;
        }

        let do_poll = st.fallback_poll && now.duration_since(last_poll) >= POLL_INTERVAL;
        if do_poll {
            last_poll = now;
        }
        let fallback_poll = st.fallback_poll;

        if trigger_net || do_wake_check || do_poll {
            drop(st);

            if do_wake_check
                && let Some(cur_delta_ns) = boottime_monotonic_delta_ns()
            {
                if let Some(prev) = prev_delta_ns {
                    let jump = cur_delta_ns - prev;
                    if jump > WAKE_THRESHOLD_NS {
                        log(format!(
                            "syswatch: обнаружено пробуждение системы (+{:.1}с), обновляю сеть",
                            jump as f64 / 1_000_000_000.0
                        ));
                        core.notify_wake();
                    }
                }
                prev_delta_ns = Some(cur_delta_ns);
            }

            if trigger_net {
                if netif::physical_default_interface().is_some() {
                    log("syswatch: обнаружена смена сети/маршрута");
                    core.notify_network_change();
                }
            }

            if do_poll {
                let sig = netif::network_signature();
                if sig != last_poll_sig {
                    last_poll_sig = sig.clone();
                    if sig.is_some() {
                        log("syswatch: обнаружена смена сети (polling)");
                        core.notify_network_change();
                    }
                }
            }

            st = lock.lock().unwrap();
            continue;
        }

        let mut wait_dur = WAKE_CHECK_INTERVAL.saturating_sub(now.duration_since(last_wake_check));
        if let Some(dl) = net_deadline {
            wait_dur = wait_dur.min(dl.saturating_duration_since(now));
        }
        if fallback_poll {
            let poll_rem = POLL_INTERVAL.saturating_sub(now.duration_since(last_poll));
            wait_dur = wait_dur.min(poll_rem);
        }
        if wait_dur.is_zero() {
            wait_dur = Duration::from_millis(50);
        }

        let (guard, _) = cvar.wait_timeout(st, wait_dur).unwrap();
        st = guard;
    }
}
