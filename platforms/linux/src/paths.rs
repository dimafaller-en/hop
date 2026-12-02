//! XDG-пути для Linux и поиск бинарника `sing-box`.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use hop_core::CorePaths;
use hop_core::paths::SING_BOX_BIN_NAME;

/// Набор каталогов Hop в Linux (по спецификации XDG Base Directory).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl LinuxPaths {
    /// Вычисляет XDG-каталоги и при необходимости создаёт fallback `runtime_dir` (`/tmp/hop-<uid>`).
    pub fn resolve() -> Result<Self> {
        let home = home_dir().context("не задана переменная окружения HOME")?;
        let xdg_runtime = env::var_os("XDG_RUNTIME_DIR");
        let runtime_dir = resolve_runtime_dir(xdg_runtime.as_deref(), current_uid())?;
        Ok(Self::from_env_parts(
            &home,
            env::var_os("XDG_CONFIG_HOME").as_deref(),
            env::var_os("XDG_DATA_HOME").as_deref(),
            env::var_os("XDG_STATE_HOME").as_deref(),
            runtime_dir,
        ))
    }

    fn from_env_parts(
        home: &Path,
        xdg_config: Option<&std::ffi::OsStr>,
        xdg_data: Option<&std::ffi::OsStr>,
        xdg_state: Option<&std::ffi::OsStr>,
        runtime_dir: PathBuf,
    ) -> Self {
        let config_base = xdg_or(xdg_config, home.join(".config"));
        let data_base = xdg_or(xdg_data, home.join(".local/share"));
        let state_base = xdg_or(xdg_state, home.join(".local/state"));
        Self {
            config_dir: config_base.join("hop"),
            data_dir: data_base.join("hop"),
            logs_dir: state_base.join("hop").join("logs"),
            runtime_dir,
        }
    }

    /// Преобразует в `CorePaths` для передачи в `hop_core::Core::start`.
    pub fn to_core(&self, sing_box_exe: PathBuf) -> CorePaths {
        CorePaths::new(
            self.data_dir.clone(),
            self.config_dir.clone(),
            self.logs_dir.clone(),
            sing_box_exe,
        )
    }

    pub fn socket_path(&self) -> PathBuf {
        self.runtime_dir.join("hop.sock")
    }

    pub fn lock_path(&self) -> PathBuf {
        self.runtime_dir.join("hop.lock")
    }

    pub fn pid_path(&self) -> PathBuf {
        self.runtime_dir.join("hop.pid")
    }

    pub fn sysproxy_backup_path(&self) -> PathBuf {
        self.config_dir.join("sysproxy-backup.json")
    }

    pub fn proxy_env_path(&self) -> PathBuf {
        self.config_dir.join("proxy.env")
    }

    pub fn legacy_singbox_config(&self) -> PathBuf {
        self.config_dir.join("sing-box.json")
    }

    pub fn legacy_meta_env(&self) -> PathBuf {
        self.config_dir.join("meta.env")
    }

    /// Ищет `sing-box` в стандартных расположениях и `PATH`.
    pub fn find_sing_box(&self) -> Option<PathBuf> {
        find_sing_box_with_data_dir(Some(&self.data_dir))
    }
}

/// Ищет `sing-box` в `PATH`, системных каталогах, `~/.local/bin`, `data_dir/bin` и рядом с бинарником.
pub fn find_sing_box() -> Option<PathBuf> {
    let data_dir = LinuxPaths::resolve().ok().map(|p| p.data_dir);
    find_sing_box_with_data_dir(data_dir.as_deref())
}

fn find_sing_box_with_data_dir(data_dir: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();

    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.join("bin").join(SING_BOX_BIN_NAME));
        candidates.push(exe_dir.join(SING_BOX_BIN_NAME));
    }

    if let Some(dir) = data_dir {
        candidates.push(dir.join("bin").join(SING_BOX_BIN_NAME));
    }

    if let Some(home) = home_dir() {
        candidates.push(home.join(".local/bin").join(SING_BOX_BIN_NAME));
    }

    candidates.push(PathBuf::from("/usr/local/bin").join(SING_BOX_BIN_NAME));
    candidates.push(PathBuf::from("/usr/bin").join(SING_BOX_BIN_NAME));

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            if !dir.as_os_str().is_empty() {
                candidates.push(dir.join(SING_BOX_BIN_NAME));
            }
        }
    }

    candidates.into_iter().find(|p| is_executable_file(p))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn home_dir() -> Option<PathBuf> {
    let raw = env::var_os("HOME")?;
    if raw.is_empty() {
        return None;
    }
    Some(PathBuf::from(raw))
}

/// Раскрывает ведущую `~` или `~/` в пути через `HOME` (если переменная задана).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(home) = home_dir() {
        if trimmed == "~" {
            return home;
        }
        if let Some(rest) = trimmed.strip_prefix("~/") {
            return home.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

/// Путь по умолчанию для сохранения/чтения `.hop` профиля в интерфейсе.
pub fn default_hop_profile_path() -> String {
    if home_dir().is_some() {
        "~/hop-config.hop".to_string()
    } else {
        "./hop-config.hop".to_string()
    }
}

fn xdg_or(val: Option<&std::ffi::OsStr>, fallback: PathBuf) -> PathBuf {
    match val {
        Some(v) if !v.is_empty() => {
            let p = PathBuf::from(v);
            if p.is_absolute() || v.to_str().is_some_and(|s| s.starts_with('/')) {
                p
            } else {
                fallback
            }
        }
        _ => fallback,
    }
}

fn resolve_runtime_dir(xdg_runtime: Option<&std::ffi::OsStr>, uid: u32) -> Result<PathBuf> {
    if let Some(raw) = xdg_runtime
        && !raw.is_empty()
    {
        let p = PathBuf::from(raw);
        if p.is_absolute() && p.is_dir() {
            return Ok(p);
        }
    }

    let fallback = env::temp_dir().join(format!("hop-{uid}"));
    ensure_private_runtime_dir(&fallback, uid)?;
    Ok(fallback)
}

fn ensure_private_runtime_dir(dir: &Path, uid: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if !dir.exists() {
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(dir)
                .with_context(|| format!("не удалось создать runtime_dir {}", dir.display()))?;
        }
        let meta = fs::symlink_metadata(dir)
            .with_context(|| format!("не удалось прочитать метаданные {}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            anyhow::bail!("runtime_dir {} не является обычным каталогом", dir.display());
        }
        if meta.uid() != uid {
            anyhow::bail!(
                "runtime_dir {} принадлежит другому пользователю (uid={}, ожидался {uid})",
                dir.display(),
                meta.uid()
            );
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("не удалось выставить права 0700 на {}", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = uid;
        fs::create_dir_all(dir)
            .with_context(|| format!("не удалось создать runtime_dir {}", dir.display()))?;
    }
    Ok(())
}

fn current_uid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::getuid() }
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[allow(dead_code)]
fn _os_string_unused(_: OsString) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_xdg_and_fallback_paths() {
        let home = PathBuf::from("/home/tester");
        let rt = PathBuf::from("/run/user/1000");

        let p = LinuxPaths::from_env_parts(&home, None, None, None, rt.clone());
        assert_eq!(p.config_dir, PathBuf::from("/home/tester/.config/hop"));
        assert_eq!(p.data_dir, PathBuf::from("/home/tester/.local/share/hop"));
        assert_eq!(p.logs_dir, PathBuf::from("/home/tester/.local/state/hop/logs"));
        assert_eq!(p.runtime_dir, rt);

        assert_eq!(p.socket_path(), PathBuf::from("/run/user/1000/hop.sock"));
        assert_eq!(p.lock_path(), PathBuf::from("/run/user/1000/hop.lock"));
        assert_eq!(p.pid_path(), PathBuf::from("/run/user/1000/hop.pid"));
        assert_eq!(
            p.sysproxy_backup_path(),
            PathBuf::from("/home/tester/.config/hop/sysproxy-backup.json")
        );
        assert_eq!(
            p.proxy_env_path(),
            PathBuf::from("/home/tester/.config/hop/proxy.env")
        );
        assert_eq!(
            p.legacy_singbox_config(),
            PathBuf::from("/home/tester/.config/hop/sing-box.json")
        );
        assert_eq!(
            p.legacy_meta_env(),
            PathBuf::from("/home/tester/.config/hop/meta.env")
        );

        let sb = PathBuf::from("/usr/bin/sing-box");
        let core = p.to_core(sb.clone());
        assert_eq!(core.data_dir, p.data_dir);
        assert_eq!(core.config_dir, p.config_dir);
        assert_eq!(core.logs_dir, p.logs_dir);
        assert_eq!(core.sing_box_exe, sb);
    }

    #[test]
    fn ignores_relative_xdg_values() {
        let home = PathBuf::from("/home/tester");
        let rt = PathBuf::from("/tmp/hop-1000");
        let p = LinuxPaths::from_env_parts(
            &home,
            Some(std::ffi::OsStr::new("relative/cfg")),
            Some(std::ffi::OsStr::new("")),
            Some(std::ffi::OsStr::new("/var/state")),
            rt,
        );
        assert_eq!(p.config_dir, PathBuf::from("/home/tester/.config/hop"));
        assert_eq!(p.data_dir, PathBuf::from("/home/tester/.local/share/hop"));
        assert_eq!(p.logs_dir, PathBuf::from("/var/state/hop/logs"));
    }
}
