//! Базовые папки приложения: бинарники рядом с exe, конфиги/логи portable или в %LOCALAPPDATA%\Hop.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct Paths {
    /// Папка с bin/ (рядом с exe или заданная через --home / HOP_HOME).
    pub app_dir: PathBuf,
    /// Папка для config/ и logs/ (portable рядом с exe либо %LOCALAPPDATA%\Hop).
    pub data_dir: PathBuf,
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".hop-write-probe-{}", std::process::id()));
    match OpenOptions::new().create(true).write(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

impl Paths {
    /// `--home <путь>` → `HOP_HOME` → папка exe (portable, с откатом в `%LOCALAPPDATA%\Hop` при read-only).
    pub fn resolve() -> Paths {
        let args: Vec<String> = std::env::args().collect();
        let mut from_arg = None;
        let mut i = 1;
        while i < args.len() {
            if args[i] == "--home" {
                from_arg = args.get(i + 1).cloned();
                break;
            }
            if let Some(v) = args[i].strip_prefix("--home=") {
                from_arg = Some(v.to_string());
                break;
            }
            i += 1;
        }
        if let Some(home) = from_arg
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOP_HOME").map(PathBuf::from))
        {
            return Paths::from_home(home);
        }
        let app_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let data_dir = if is_dir_writable(&app_dir) {
            app_dir.clone()
        } else {
            std::env::var_os("LOCALAPPDATA")
                .map(|d| PathBuf::from(d).join("Hop"))
                .unwrap_or_else(|| app_dir.clone())
        };
        Paths { app_dir, data_dir }
    }

    pub fn from_home(home: impl Into<PathBuf>) -> Paths {
        let h = home.into();
        Paths {
            app_dir: h.clone(),
            data_dir: h,
        }
    }

    pub fn bin(&self) -> PathBuf {
        self.app_dir.join("bin")
    }
    pub fn config(&self) -> PathBuf {
        self.data_dir.join("config")
    }
    pub fn logs(&self) -> PathBuf {
        self.data_dir.join("logs")
    }
    pub fn sing_box_exe(&self) -> PathBuf {
        self.bin().join("sing-box.exe")
    }
    pub fn sing_box_config(&self) -> PathBuf {
        self.config().join("sing-box.json")
    }
    pub fn sing_box_config_new(&self) -> PathBuf {
        self.config().join("sing-box.new.json")
    }
    pub fn settings(&self) -> PathBuf {
        self.config().join("settings.json")
    }
    pub fn servers(&self) -> PathBuf {
        self.config().join("servers.json")
    }
    pub fn app_log(&self) -> PathBuf {
        self.logs().join("hop.log")
    }
    pub fn sing_box_stderr_log(&self) -> PathBuf {
        self.logs().join("sing-box.stderr.log")
    }
    pub fn sing_box_log(&self) -> PathBuf {
        self.logs().join("sing-box.log")
    }
}
