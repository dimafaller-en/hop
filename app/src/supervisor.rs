//! Запуск и надзор за sing-box.

use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows::core::PCWSTR;

use hop_core::applog::{log, rotate_if_big};
use hop_core::state::State;
use hop_core::{CorePaths, SingBoxController};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const BACKOFF: [u64; 5] = [1, 2, 5, 10, 30];
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const STABLE_AFTER: Duration = Duration::from_secs(120);

/// Job Object с KILL_ON_JOB_CLOSE: закрылись мы — закрылся sing-box.
pub(crate) struct Job(HANDLE);
unsafe impl Send for Job {}
unsafe impl Sync for Job {}

impl Job {
    pub(crate) fn new() -> Result<Job> {
        unsafe {
            let h = CreateJobObjectW(None, PCWSTR::null())?;
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )?;
            Ok(Job(h))
        }
    }
    pub(crate) fn assign(&self, child: &Child) -> Result<()> {
        unsafe {
            AssignProcessToJobObject(self.0, HANDLE(child.as_raw_handle()))?;
        }
        Ok(())
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct Inner {
    paths: CorePaths,
    state: Arc<State>,
    stop: AtomicBool,
    job: Job,
    ports: Mutex<Vec<u16>>,
    restart_req: AtomicBool,
    /// true — sing-box остановлен (нет настроенных серверов или конфиг не принят).
    blocked: AtomicBool,
    on_ready: Box<dyn Fn() + Send + Sync>,
}

pub struct Supervisor {
    inner: Arc<Inner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

fn port_open(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

impl Supervisor {
    /// Ротирует журналы и запускает поток надзора за sing-box.
    pub fn start(
        paths: CorePaths,
        state: Arc<State>,
        blocked: bool,
        ports: Vec<u16>,
        on_ready: Box<dyn Fn() + Send + Sync>,
    ) -> Result<Supervisor> {
        for p in [paths.sing_box_log(), paths.sing_box_stderr_log()] {
            rotate_if_big(&p);
        }
        let inner = Arc::new(Inner {
            paths,
            state,
            stop: AtomicBool::new(false),
            job: Job::new().context("Job Object")?,
            ports: Mutex::new(ports),
            restart_req: AtomicBool::new(false),
            blocked: AtomicBool::new(blocked),
            on_ready,
        });
        let inner2 = inner.clone();
        let handle = thread::spawn(move || run_loop(&inner2));
        Ok(Supervisor {
            inner,
            thread: Mutex::new(Some(handle)),
        })
    }
}

impl SingBoxController for Supervisor {
    fn set_ports(&self, ports: Vec<u16>) {
        *self.inner.ports.lock().unwrap() = ports;
    }

    /// Разблокировать и (пере)запустить sing-box без паузы.
    fn restart(&self) {
        let was_blocked = self.inner.blocked.swap(false, Ordering::SeqCst);
        if !was_blocked {
            self.inner.restart_req.store(true, Ordering::SeqCst);
        }
    }

    /// Остановить sing-box и держать его выключенным (например, когда удалены все серверы).
    fn pause(&self) {
        self.inner.blocked.store(true, Ordering::SeqCst);
        self.inner.restart_req.store(true, Ordering::SeqCst);
    }

    /// Остановить sing-box и дождаться потока.
    fn stop(&self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        SingBoxController::stop(self);
    }
}

impl Inner {
    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn set_status(&self, ready: bool, error: Option<String>) {
        self.state.update(|s| {
            s.singbox.ready = ready;
            s.singbox.error = error;
        });
    }

    fn sleep(&self, d: Duration) -> bool {
        let end = Instant::now() + d;
        while Instant::now() < end {
            if self.stopping() {
                return false;
            }
            thread::sleep(Duration::from_millis(100));
        }
        !self.stopping()
    }

    fn spawn(&self) -> Result<Child> {
        let p = &self.paths;
        let out_path = p.sing_box_stderr_log();
        let out = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&out_path)
            .with_context(|| format!("журнал {}", out_path.display()))?;
        let data_dir = std::path::absolute(&p.data_dir)?;
        let cfg_path = std::path::absolute(p.sing_box_config())?;
        let exe = if p.sing_box_exe.components().count() > 1 {
            std::path::absolute(&p.sing_box_exe)?
        } else {
            p.sing_box_exe.clone()
        };
        let mut cmd = Command::new(&exe);
        cmd.arg("run")
            .arg("-c")
            .arg(&cfg_path)
            .arg("-D")
            .arg(&data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(out))
            .current_dir(&data_dir)
            .creation_flags(CREATE_NO_WINDOW);
        let mut child = cmd.spawn()?;
        if let Err(e) = self.job.assign(&child) {
            log(format!("не удалось добавить sing-box в Job Object: {e}"));
            kill(&mut child);
            return Err(e.context("Job Object: процесс не присоединён, остановлен"));
        }
        Ok(child)
    }
}

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn run_loop(inner: &Inner) {
    let _ = fs::create_dir_all(inner.paths.logs());
    let mut attempt = 0usize;

    while !inner.stopping() {
        if inner.blocked.load(Ordering::SeqCst) {
            inner.set_status(false, None);
            inner.restart_req.store(false, Ordering::SeqCst);
            attempt = 0;
            while inner.blocked.load(Ordering::SeqCst) {
                if !inner.sleep(Duration::from_millis(200)) {
                    return;
                }
            }
            continue;
        }

        let started = Instant::now();
        let mut immediate = false;
        let ports = inner.ports.lock().unwrap().clone();
        let failure: Option<String> = 'run: {
            if let Some(port) = ports.iter().copied().find(|&pt| port_open(pt)) {
                let msg = format!("порт {port} занят");
                log(format!("sing-box: {msg}"));
                break 'run Some(msg);
            }
            let mut child = match inner.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let msg = format!("sing-box не запустился: {e}");
                    log(&msg);
                    break 'run Some(msg);
                }
            };
            log("sing-box: запущен");

            let ready_end = Instant::now() + READY_TIMEOUT;
            let mut ready = false;
            while Instant::now() < ready_end {
                if inner.stopping() {
                    kill(&mut child);
                    return;
                }
                if inner.blocked.load(Ordering::SeqCst) {
                    kill(&mut child);
                    log("sing-box: остановлен");
                    immediate = true;
                    break 'run None;
                }
                if let Ok(Some(st)) = child.try_wait() {
                    let msg = format!("sing-box завершился при старте ({st})");
                    log(&msg);
                    break 'run Some(msg);
                }
                // После сна клиенты сразу используют и основной порт, и порт Antigravity.
                if ports.iter().copied().all(port_open) {
                    ready = true;
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
            if !ready {
                kill(&mut child);
                let msg = format!("sing-box не поднялся за {} с", READY_TIMEOUT.as_secs());
                log(&msg);
                break 'run Some(msg);
            }
            log("sing-box: готов");
            inner.set_status(true, None);
            (inner.on_ready)();

            loop {
                if inner.stopping() {
                    kill(&mut child);
                    inner.set_status(false, None);
                    log("sing-box: остановлен");
                    return;
                }
                if inner.blocked.load(Ordering::SeqCst) {
                    kill(&mut child);
                    inner.restart_req.store(false, Ordering::SeqCst);
                    log("sing-box: остановлен");
                    immediate = true;
                    break None;
                }
                if inner.restart_req.swap(false, Ordering::SeqCst) {
                    kill(&mut child);
                    log("sing-box: перезапуск по запросу");
                    immediate = true;
                    break None;
                }
                if let Ok(Some(st)) = child.try_wait() {
                    let msg = format!("sing-box завершился ({st})");
                    log(&msg);
                    break Some(msg);
                }
                thread::sleep(Duration::from_millis(200));
            }
        };

        if immediate {
            attempt = 0;
            inner.set_status(false, None);
            continue;
        }
        if started.elapsed() >= STABLE_AFTER {
            attempt = 0;
        }
        let delay = BACKOFF[attempt.min(BACKOFF.len() - 1)];
        attempt += 1;
        let err = failure.unwrap_or_else(|| "sing-box остановился".into());
        inner.set_status(false, Some(format!("{err}; повтор через {delay} с")));
        log(format!("sing-box: повторный запуск через {delay} с"));
        if !inner.sleep(Duration::from_secs(delay)) {
            return;
        }
    }
}
