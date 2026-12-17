//! Фоновый демон `hop daemon`: flock, Unix-сокет (JSON-lines), сигналы и рассылка событий.

use std::fs::{self, File, OpenOptions};
use std::io::BufReader;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use hop_core::applog::{self, log};
use hop_core::pac::PAC_URL;
use hop_core::settings::Settings;
use hop_core::state::{Event, Snapshot};
use hop_core::{Core, Platform};

use crate::ipc::unix::{read_json_line, write_json_line};
use crate::ipc::{
    DaemonEvent, DaemonState, DetectedProxyDto, NoticeDto, Request, Response, SnapshotDto,
    UserConfigDto, encode_line,
};
use crate::migrate;
use crate::paths::LinuxPaths;
use crate::platform::LinuxPlatform;
use crate::service::{ServiceManager, ServiceMode};
use crate::sysproxy;
use crate::syswatch::SysWatch;

static SIGNAL_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(_sig: libc::c_int) {
    let fd = SIGNAL_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = libc::write(fd, &byte as *const u8 as *const libc::c_void, 1);
        }
    }
}

struct SignalPipe {
    rd: RawFd,
    wr: RawFd,
}

impl SignalPipe {
    fn install() -> Result<Self> {
        let mut fds = [-1 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()).context("pipe2");
        }
        let pipe = Self {
            rd: fds[0],
            wr: fds[1],
        };
        SIGNAL_PIPE_WR.store(pipe.wr, Ordering::SeqCst);

        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            if libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error()).context("sigaction SIGTERM");
            }
            if libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error()).context("sigaction SIGINT");
            }
        }
        Ok(pipe)
    }

    fn wake(&self) {
        let byte: u8 = 1;
        unsafe {
            let _ = libc::write(self.wr, &byte as *const u8 as *const libc::c_void, 1);
        }
    }
}

impl Drop for SignalPipe {
    fn drop(&mut self) {
        SIGNAL_PIPE_WR.store(-1, Ordering::SeqCst);
        unsafe {
            let _ = libc::close(self.rd);
            let _ = libc::close(self.wr);
        }
    }
}

struct LockGuard {
    _file: File,
    pid_path: PathBuf,
    sock_path: PathBuf,
}

impl LockGuard {
    fn acquire(paths: &LinuxPaths) -> Result<Self> {
        fs::create_dir_all(&paths.runtime_dir)
            .with_context(|| format!("не удалось создать {}", paths.runtime_dir.display()))?;
        let lock_path = paths.lock_path();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .with_context(|| format!("не удалось открыть lock-файл {}", lock_path.display()))?;

        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(e) if e == libc::EWOULDBLOCK || e == libc::EAGAIN) {
                bail!("демон hop уже запущен ({})", lock_path.display());
            }
            return Err(err).with_context(|| format!("flock {}", lock_path.display()));
        }

        let pid_path = paths.pid_path();
        let _ = fs::write(&pid_path, format!("{}\n", std::process::id()));

        Ok(Self {
            _file: file,
            pid_path,
            sock_path: paths.socket_path(),
        })
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.sock_path);
        let _ = fs::remove_file(&self.pid_path);
    }
}

struct DaemonCtx {
    paths: LinuxPaths,
    core: Arc<Core>,
    platform: Arc<LinuxPlatform>,
    service_mode: ServiceMode,
    service_enabled: bool,
    subscribers: Mutex<Vec<UnixStream>>,
    config_requests: Mutex<()>,
    subscription_requests: Mutex<()>,
    shutdown: AtomicBool,
    signal_pipe: SignalPipe,
}

impl DaemonCtx {
    fn build_state(&self, snap: &Snapshot) -> DaemonState {
        DaemonState {
            snapshot: SnapshotDto::from(snap),
            config: UserConfigDto::from(self.core.current_config()),
            system_proxy_setting: self.core.system_proxy_enabled(),
            sysproxy_applied: self.platform.sysproxy_is_applied(),
            service_mode: self.service_mode.as_str().to_string(),
            service_enabled: self.service_enabled,
        }
    }

    fn broadcast_line(&self, line: &str) {
        use std::io::Write;
        let mut subs = self.subscribers.lock().unwrap();
        subs.retain_mut(|stream| stream.write_all(line.as_bytes()).is_ok() && stream.flush().is_ok());
    }
}

/// Запускает демон `hop` и блокирует поток до получения `SIGTERM`/`SIGINT` или `Request::Shutdown`.
pub fn run() -> Result<()> {
    let paths = LinuxPaths::resolve()?;
    let sing_box_exe = paths
        .find_sing_box()
        .context("не найден бинарник sing-box (проверьте PATH или ~/.local/share/hop/bin/sing-box)")?;
    let core_paths = paths.to_core(sing_box_exe);

    fs::create_dir_all(&core_paths.config_dir)?;
    fs::create_dir_all(&core_paths.data_dir)?;
    fs::create_dir_all(&core_paths.logs_dir)?;

    let _lock = LockGuard::acquire(&paths)?;
    applog::init(&core_paths.app_log());
    log("daemon: запуск");

    if let Err(e) = migrate::migrate_if_needed(&paths, &core_paths) {
        log(format!("миграция завершилась с ошибкой: {e}"));
    }

    let initial_settings = Settings::load(&core_paths.settings());
    sysproxy::recover_stale_backup(&paths, initial_settings.system_proxy, PAC_URL);

    // Удаляем осиротевший сокет только после захвата flock.
    let sock_path = paths.socket_path();
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }

    let signal_pipe = SignalPipe::install()?;
    let hop_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
    let svc = ServiceManager::new(paths.clone(), hop_exe);
    let service_mode = svc.mode();
    let service_enabled = svc.is_enabled();

    let platform = Arc::new(LinuxPlatform::with_paths(paths.clone()));
    let core = Arc::new(Core::start(core_paths, platform.clone())?);
    let rx = core.subscribe();
    let syswatch = SysWatch::start(core.clone());

    let listener = bind_private_socket(&sock_path)?;
    listener.set_nonblocking(true)?;
    log(format!("daemon: слушаю сокет {}", sock_path.display()));

    let ctx = Arc::new(DaemonCtx {
        paths,
        core,
        platform,
        service_mode,
        service_enabled,
        subscribers: Mutex::new(Vec::new()),
        config_requests: Mutex::new(()),
        subscription_requests: Mutex::new(()),
        shutdown: AtomicBool::new(false),
        signal_pipe,
    });

    let ctx_events = ctx.clone();
    let events_thread = thread::spawn(move || {
        // The thread owns a reference to Core, which retains the event sender.
        // Waiting for channel disconnection here would deadlock daemon shutdown.
        while !ctx_events.shutdown.load(Ordering::Acquire) {
            let ev = match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(event) => event,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let resp = match ev {
                Event::Changed(snap) => {
                    Response::Event(DaemonEvent::State(ctx_events.build_state(&snap)))
                }
                Event::Notice(notice) => {
                    Response::Event(DaemonEvent::Notice(NoticeDto::from(&notice)))
                }
            };
            if let Ok(line) = encode_line(&resp) {
                ctx_events.broadcast_line(&line);
            }
        }
    });

    accept_loop(&listener, &ctx);
    ctx.shutdown.store(true, Ordering::Release);

    log("daemon: остановка");
    syswatch.stop();
    ctx.core.shutdown();
    drop(listener);
    let _ = events_thread.join();
    log("daemon: остановлен");
    Ok(())
}

fn bind_private_socket(sock_path: &Path) -> Result<UnixListener> {
    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("не удалось привязать Unix-сокет {}", sock_path.display()))?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("не удалось выставить права 0600 на {}", sock_path.display()))?;
    Ok(listener)
}

fn accept_loop(listener: &UnixListener, ctx: &Arc<DaemonCtx>) {
    let listener_fd = listener.as_raw_fd();
    let signal_fd = ctx.signal_pipe.rd;

    while !ctx.shutdown.load(Ordering::SeqCst) {
        let mut fds = [
            libc::pollfd {
                fd: listener_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: signal_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            log(format!("daemon: poll ошибка: {err}"));
            break;
        }

        if fds[1].revents & libc::POLLIN != 0 {
            ctx.shutdown.store(true, Ordering::SeqCst);
            break;
        }

        if fds[0].revents & libc::POLLIN != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let ctx_client = ctx.clone();
                        thread::spawn(move || handle_client(stream, &ctx_client));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        log(format!("daemon: accept ошибка: {e}"));
                        break;
                    }
                }
            }
        }
    }
}

fn handle_client(mut stream: UnixStream, ctx: &DaemonCtx) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = match stream.try_clone() {
        Ok(s) => BufReader::new(s),
        Err(_) => return,
    };

    let req: Request = match read_json_line(&mut reader) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(_) => {
            let _ = write_json_line(&mut stream, &Response::Error("Некорректный запрос IPC".into()));
            return;
        }
    };

    if matches!(req, Request::Subscribe) {
        let initial = Response::State(ctx.build_state(&ctx.core.snapshot()));
        if write_json_line(&mut stream, &initial).is_err() {
            return;
        }
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        ctx.subscribers.lock().unwrap().push(stream);
        return;
    }

    let resp = dispatch_request(req, ctx);
    let _ = write_json_line(&mut stream, &resp);
}

fn dispatch_request(req: Request, ctx: &DaemonCtx) -> Response {
    // Smart DNS reads the current configuration before changing one field.
    let _config_guard = matches!(
        &req,
        Request::SaveConfig(_) | Request::SetSmartDns { .. } | Request::ImportProfile { .. }
    )
    .then(|| ctx.config_requests.lock().unwrap());
    match req {
        Request::GetState => Response::State(ctx.build_state(&ctx.core.snapshot())),
        Request::Subscribe => unreachable!(),
        Request::SetExit(exit) => match ctx.core.set_exit(exit) {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error(e.to_string()),
        },
        Request::SaveConfig(cfg) => match ctx.core.save_config(cfg.into()) {
            Ok(()) => {
                sync_proxy_env(ctx);
                Response::Ok
            }
            Err(e) => Response::Error(e.to_string()),
        },
        Request::SetSmartDns { config } => {
            let mut cfg = ctx.core.current_config();
            match config {
                Some(dns) => cfg.smart_dns = dns,
                None => cfg.smart_dns.enabled = false,
            }
            match ctx.core.save_config(cfg) {
                Ok(()) => {
                    sync_proxy_env(ctx);
                    Response::Ok
                }
                Err(e) => Response::Error(e.to_string()),
            }
        }
        Request::CheckNow => {
            ctx.core.check_now();
            Response::Ok
        }
        Request::DetectProxies => {
            let list = ctx
                .core
                .detect_local_proxies()
                .iter()
                .map(DetectedProxyDto::from)
                .collect();
            Response::Proxies(list)
        }
        Request::SetSystemProxy(on) => match ctx.core.set_system_proxy(on) {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error(e.to_string()),
        },
        Request::GetDiagnostics => Response::Diagnostics(ctx.core.diagnostics_report()),
        Request::Subscription(action) => match subscription_request(action, ctx) {
            Ok(reply) => Response::Subscription(reply),
            Err(error) => Response::Error(error.to_string()),
        },
        Request::ExportProfile { include_servers } => {
            let profile = ctx.core.export_profile(include_servers);
            match profile.to_json_pretty() {
                Ok(json) => Response::ProfileJson(json),
                Err(e) => Response::Error(e.to_string()),
            }
        }
        Request::ImportProfile {
            json,
            allow_custom_dns,
        } => {
            if !allow_custom_dns {
                use hop_core::profile::HopProfile;
                match HopProfile::from_json_str(&json)
                    .and_then(|profile| {
                        crate::ipc::require_custom_dns_consent(&profile.settings.smart_dns, false)
                    })
                {
                    Ok(()) => {}
                    Err(e) => return Response::Error(e.to_string()),
                }
            }
            match ctx.core.import_profile_str(&json) {
                Ok(outcome) => {
                    sync_proxy_env(ctx);
                    let state_resp =
                        Response::Event(DaemonEvent::State(ctx.build_state(&ctx.core.snapshot())));
                    if let Ok(line) = encode_line(&state_resp) {
                        ctx.broadcast_line(&line);
                    }
                    Response::ProfileImported {
                        servers_imported: outcome.servers_imported,
                        has_any_server: outcome.has_any_server,
                    }
                }
                Err(e) => Response::Error(e.to_string()),
            }
        }
        Request::ReloadService => {
            ctx.core.check_now();
            Response::Ok
        }
        Request::Shutdown => {
            ctx.shutdown.store(true, Ordering::SeqCst);
            ctx.signal_pipe.wake();
            Response::Ok
        }
    }
}

fn subscription_request(
    action: crate::subscription::Action,
    ctx: &DaemonCtx,
) -> Result<crate::subscription::Reply> {
    use crate::subscription::{Action, MAX_SOURCE_BYTES, Reply, Service, Target, valid_route};

    let _guard = (!matches!(action, Action::Status))
        .then(|| ctx.subscription_requests.lock().unwrap());
    let core = &ctx.core;
    let mut imported = None;
    match action {
        Action::Status => {}
        Action::Import(source) => {
            if source.0.len() > MAX_SOURCE_BYTES {
                anyhow::bail!("Источник подписки слишком большой (максимум 2 МБ)");
            }
            imported = Some(core.import_subscription(&source.0)?);
        }
        Action::Set { target, route } => {
            if !valid_route(&route) {
                anyhow::bail!("Выберите off, auto или номер сервера");
            }
            let mut choices = core.subscription_status().choices;
            match target {
                Target::All => {
                    for service in Service::ALL {
                        service.set(&mut choices, route.clone());
                    }
                }
                Target::Service(service) => service.set(&mut choices, route),
            }
            core.set_subscription(choices)?;
        }
        Action::Refresh => imported = Some(core.refresh_subscription()?),
        Action::Check => core.check_subscription(),
        Action::Clear => core.clear_subscription()?,
    }
    Ok(Reply { status: core.subscription_status(), imported })
}

fn sync_proxy_env(ctx: &DaemonCtx) {
    if ctx.core.system_proxy_enabled()
        && ctx.core.snapshot().has_any()
        && (ctx.platform.sysproxy_is_applied() || ctx.paths.proxy_env_path().exists())
    {
        let updated = ctx.core.current_config();
        if let Err(e) =
            sysproxy::write_proxy_env(&ctx.paths, updated.main_port, updated.antigravity_port)
        {
            log(format!("daemon: не удалось обновить proxy.env: {e}"));
        }
    }
}
