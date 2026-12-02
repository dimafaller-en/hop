//! Управление фоновой службой `hop daemon` через `systemd --user` или fallback (`setsid` + PID/lock).

use std::path::{Path, PathBuf};

/// Режим работы фонового сервиса Hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceMode {
    Systemd,
    Pid,
    Standalone,
}

impl ServiceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::Pid => "pid",
            Self::Standalone => "standalone",
        }
    }
}

/// Результат проверки доступности `systemd --user`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemdAvailability {
    pub available: bool,
    pub reason: Option<String>,
    pub hint: Option<String>,
}

/// Путь к user-юниту `~/.config/systemd/user/hop.service`.
pub fn systemd_unit_path(home: &Path) -> PathBuf {
    home.join(".config/systemd/user/hop.service")
}

/// Генерирует содержимое `hop.service` для `systemd --user`.
pub fn render_systemd_unit(hop_exe: &Path) -> String {
    let exe = escape_systemd_arg(&hop_exe.to_string_lossy());
    format!(
        "[Unit]\n\
         Description=Hop AI Proxy Daemon\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         ExecStart=\"{exe}\" daemon\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

fn escape_systemd_arg(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Проверяет, принадлежит ли `hop.service` старому `hop-unix.sh` (`ExecStart` запускает `sing-box`).
pub fn is_legacy_unit_content(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("ExecStart=") && trimmed.contains("sing-box")
    })
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::env;
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail};

    use super::{
        ServiceMode, SystemdAvailability, is_legacy_unit_content, render_systemd_unit,
        systemd_unit_path,
    };
    use crate::paths::LinuxPaths;

    const UNIT_NAME: &str = "hop.service";

    pub fn detect_systemd_user() -> SystemdAvailability {
        let has_runtime = env::var_os("XDG_RUNTIME_DIR").is_some_and(|v| !v.is_empty());
        let has_dbus = env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
        if !has_runtime || !has_dbus {
            let mut missing = Vec::new();
            if !has_runtime {
                missing.push("XDG_RUNTIME_DIR");
            }
            if !has_dbus {
                missing.push("DBUS_SESSION_BUS_ADDRESS");
            }
            return SystemdAvailability {
                available: false,
                reason: Some(format!("не заданы переменные: {}", missing.join(", "))),
                hint: Some(
                    "Если сессия открыта через su/sudo, войдите напрямую (ssh/логин) или включите \
                     linger: `sudo loginctl enable-linger $USER` и задайте XDG_RUNTIME_DIR/DBUS_SESSION_BUS_ADDRESS."
                        .into(),
                ),
            };
        }

        match Command::new("systemctl")
            .args(["--user", "show-environment"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(out) if out.status.success() => SystemdAvailability {
                available: true,
                reason: None,
                hint: None,
            },
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                SystemdAvailability {
                    available: false,
                    reason: Some(if err.is_empty() {
                        format!("systemctl --user вернул код {}", out.status)
                    } else {
                        err
                    }),
                    hint: Some(
                        "Для работы user-сервисов без активной GUI-сессии выполните: \
                         `sudo loginctl enable-linger $USER` (при работе через su/sudo используйте прямую сессию)."
                            .into(),
                    ),
                }
            }
            Err(e) => SystemdAvailability {
                available: false,
                reason: Some(format!("не удалось запустить systemctl: {e}")),
                hint: Some("Будет использован фоновый режим через setsid и PID-файл.".into()),
            },
        }
    }

    pub fn stop_legacy_systemd_unit_if_needed() {
        let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from) else {
            return;
        };
        let unit = systemd_unit_path(&home);
        let Ok(content) = fs::read_to_string(&unit) else {
            return;
        };
        if !is_legacy_unit_content(&content) {
            return;
        }
        if detect_systemd_user().available {
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", UNIT_NAME])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    pub struct ServiceManager {
        paths: LinuxPaths,
        hop_exe: PathBuf,
        systemd: SystemdAvailability,
    }

    impl ServiceManager {
        pub fn new(paths: LinuxPaths, hop_exe: PathBuf) -> Self {
            let systemd = detect_systemd_user();
            Self {
                paths,
                hop_exe,
                systemd,
            }
        }

        pub fn systemd_info(&self) -> &SystemdAvailability {
            &self.systemd
        }

        pub fn mode(&self) -> ServiceMode {
            if self.systemd.available {
                ServiceMode::Systemd
            } else if self.is_pid_running() {
                ServiceMode::Pid
            } else {
                ServiceMode::Standalone
            }
        }

        pub fn install_unit(&self) -> Result<PathBuf> {
            let home = env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .context("не задана переменная HOME")?;
            let unit_path = systemd_unit_path(&home);
            if let Some(parent) = unit_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let content = render_systemd_unit(&self.hop_exe);
            fs::write(&unit_path, content)
                .with_context(|| format!("не удалось записать {}", unit_path.display()))?;
            fs::set_permissions(&unit_path, fs::Permissions::from_mode(0o644))?;
            systemctl_user(&["daemon-reload"])?;
            Ok(unit_path)
        }

        pub fn start(&self) -> Result<()> {
            if self.systemd.available {
                self.install_unit()?;
                systemctl_user(&["start", UNIT_NAME])?;
                return Ok(());
            }
            self.start_fallback()
        }

        pub fn stop(&self) -> Result<()> {
            if self.systemd.available {
                let _ = systemctl_user(&["stop", UNIT_NAME]);
            }
            self.stop_fallback()
        }

        pub fn restart(&self) -> Result<()> {
            if self.systemd.available {
                self.install_unit()?;
                systemctl_user(&["restart", UNIT_NAME])?;
                return Ok(());
            }
            let _ = self.stop_fallback();
            self.start_fallback()
        }

        pub fn enable(&self) -> Result<()> {
            if !self.systemd.available {
                let reason = self.systemd.reason.as_deref().unwrap_or("systemd --user недоступен");
                bail!("автозапуск через systemd невозможен: {reason}");
            }
            self.install_unit()?;
            systemctl_user(&["enable", "--now", UNIT_NAME])?;
            Ok(())
        }

        pub fn disable(&self) -> Result<()> {
            if !self.systemd.available {
                return Ok(());
            }
            systemctl_user(&["disable", "--now", UNIT_NAME])?;
            Ok(())
        }

        pub fn is_active(&self) -> bool {
            if self.systemd.available
                && Command::new("systemctl")
                    .args(["--user", "is-active", "--quiet", UNIT_NAME])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            {
                return true;
            }
            self.is_pid_running() || is_lock_held(&self.paths.lock_path())
        }

        pub fn is_enabled(&self) -> bool {
            if !self.systemd.available {
                return false;
            }
            Command::new("systemctl")
                .args(["--user", "is-enabled", "--quiet", UNIT_NAME])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }

        fn is_pid_running(&self) -> bool {
            let Some(pid) = read_pid(&self.paths.pid_path()) else {
                return false;
            };
            unsafe { libc::kill(pid, 0) == 0 }
        }

        fn start_fallback(&self) -> Result<()> {
            if is_lock_held(&self.paths.lock_path()) {
                return Ok(());
            }
            fs::create_dir_all(&self.paths.logs_dir)?;
            let log_path = self.paths.logs_dir.join("hop-daemon.stderr.log");
            let stderr_file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .with_context(|| format!("не удалось открыть {}", log_path.display()))?;

            let mut cmd = Command::new(&self.hop_exe);
            cmd.arg("daemon")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(stderr_file));

            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }

            let child = cmd.spawn().context("не удалось запустить фоновый hop daemon")?;
            let pid = child.id();
            fs::create_dir_all(&self.paths.runtime_dir)?;
            fs::write(self.paths.pid_path(), format!("{pid}\n"))?;
            Ok(())
        }

        fn stop_fallback(&self) -> Result<()> {
            let pid_path = self.paths.pid_path();
            let Some(pid) = read_pid(&pid_path) else {
                return Ok(());
            };
            unsafe {
                let _ = libc::kill(pid, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let alive = unsafe { libc::kill(pid, 0) == 0 };
                if !alive {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            let _ = fs::remove_file(&pid_path);
            Ok(())
        }
    }

    fn systemctl_user(args: &[&str]) -> Result<()> {
        let out = Command::new("systemctl")
            .arg("--user")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("не удалось выполнить systemctl --user {}", args.join(" ")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            bail!(
                "systemctl --user {} завершился с ошибкой: {}",
                args.join(" "),
                if err.is_empty() {
                    out.status.to_string()
                } else {
                    err
                }
            );
        }
        Ok(())
    }

    fn read_pid(path: &Path) -> Option<libc::pid_t> {
        let raw = fs::read_to_string(path).ok()?;
        let pid: i32 = raw.trim().parse().ok()?;
        if pid > 0 { Some(pid) } else { None }
    }

    /// Запускает службу `hop` (через `systemd --user` или PID-fallback) и ждёт готовности `hop.sock`.
    pub fn start_or_spawn(paths: &LinuxPaths) -> Result<()> {
        use std::os::unix::net::UnixStream;

        let sock_path = paths.socket_path();
        if UnixStream::connect(&sock_path).is_ok() {
            return Ok(());
        }

        let hop_exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
        let mgr = ServiceManager::new(paths.clone(), hop_exe);
        if !mgr.is_active() {
            mgr.start()?;
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if UnixStream::connect(&sock_path).is_ok() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }

        let stderr_log = paths.logs_dir.join("hop-daemon.stderr.log");
        bail!(
            "демон hop не открыл сокет {} за 5 секунд (проверьте журнал {})",
            sock_path.display(),
            stderr_log.display()
        )
    }

    /// Проверяет, удерживается ли эксклюзивная блокировка `flock` на `hop.lock`.
    pub fn is_lock_held(lock_path: &Path) -> bool {
        let Ok(file) = OpenOptions::new().read(true).open(lock_path) else {
            return false;
        };
        let fd = file.as_raw_fd();
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            unsafe {
                let _ = libc::flock(fd, libc::LOCK_UN);
            }
            false
        } else {
            let err = std::io::Error::last_os_error().raw_os_error();
            matches!(err, Some(e) if e == libc::EWOULDBLOCK || e == libc::EAGAIN)
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{
    ServiceManager, detect_systemd_user, is_lock_held, start_or_spawn,
    stop_legacy_systemd_unit_if_needed,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_systemd_unit_with_quoted_path() {
        let unit = render_systemd_unit(Path::new("/usr/local/bin/hop"));
        assert!(unit.contains("ExecStart=\"/usr/local/bin/hop\" daemon"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("RestartSec=3"));
        assert!(unit.contains("After=network-online.target"));
        assert!(unit.contains("WantedBy=default.target"));
    }

    #[test]
    fn detects_legacy_singbox_unit() {
        let legacy = "[Service]\nExecStart=\"/usr/bin/sing-box\" run -c \"/home/u/.config/hop/sing-box.json\"\n";
        let modern = "[Service]\nExecStart=\"/usr/local/bin/hop\" daemon\n";
        assert!(is_legacy_unit_content(legacy));
        assert!(!is_legacy_unit_content(modern));
    }
}
