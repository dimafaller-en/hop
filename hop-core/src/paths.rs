//! Кросс-платформенные пути к данным, конфигам, журналам и бинарнику `sing-box`.

use std::path::{Path, PathBuf};

#[cfg(windows)]
pub const SING_BOX_BIN_NAME: &str = "sing-box.exe";
#[cfg(not(windows))]
pub const SING_BOX_BIN_NAME: &str = "sing-box";

/// Набор путей ядра, задаваемый платформенным слоем.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorePaths {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub sing_box_exe: PathBuf,
}

impl CorePaths {
    pub fn new(
        data_dir: impl Into<PathBuf>,
        config_dir: impl Into<PathBuf>,
        logs_dir: impl Into<PathBuf>,
        sing_box_exe: impl Into<PathBuf>,
    ) -> Self {
        Self {
            data_dir: data_dir.into(),
            config_dir: config_dir.into(),
            logs_dir: logs_dir.into(),
            sing_box_exe: sing_box_exe.into(),
        }
    }

    pub fn with_data_and_bin(
        data_dir: impl Into<PathBuf>,
        sing_box_exe: impl Into<PathBuf>,
    ) -> Self {
        let data_dir = data_dir.into();
        Self {
            config_dir: data_dir.join("config"),
            logs_dir: data_dir.join("logs"),
            data_dir,
            sing_box_exe: sing_box_exe.into(),
        }
    }

    pub fn from_home(home: impl Into<PathBuf>) -> Self {
        let home = home.into();
        let sing_box_exe = home.join("bin").join(SING_BOX_BIN_NAME);
        Self::with_data_and_bin(home, sing_box_exe)
    }

    pub fn config(&self) -> PathBuf {
        self.config_dir.clone()
    }

    pub fn logs(&self) -> PathBuf {
        self.logs_dir.clone()
    }

    pub fn sing_box_exe(&self) -> &Path {
        &self.sing_box_exe
    }

    pub fn sing_box_config(&self) -> PathBuf {
        self.config_dir.join("sing-box.json")
    }

    pub fn sing_box_config_new(&self) -> PathBuf {
        self.config_dir.join("sing-box.new.json")
    }

    pub fn settings(&self) -> PathBuf {
        self.config_dir.join("settings.json")
    }

    pub fn servers(&self) -> PathBuf {
        self.config_dir.join("servers.json")
    }

    pub fn app_log(&self) -> PathBuf {
        self.logs_dir.join("hop.log")
    }

    pub fn sing_box_stderr_log(&self) -> PathBuf {
        self.logs_dir.join("sing-box.stderr.log")
    }

    pub fn sing_box_log(&self) -> PathBuf {
        self.logs_dir.join("sing-box.log")
    }

    pub fn ads_ruleset(&self) -> PathBuf {
        self.config_dir.join("ads.srs")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_home_builds_standard_layout() {
        let home = PathBuf::from("hop-home");
        let p = CorePaths::from_home(&home);
        assert_eq!(p.data_dir, home);
        assert_eq!(p.config(), home.join("config"));
        assert_eq!(p.logs(), home.join("logs"));
        assert_eq!(p.sing_box_exe(), home.join("bin").join(SING_BOX_BIN_NAME));
        assert_eq!(p.sing_box_config(), home.join("config").join("sing-box.json"));
        assert_eq!(p.sing_box_config_new(), home.join("config").join("sing-box.new.json"));
        assert_eq!(p.settings(), home.join("config").join("settings.json"));
        assert_eq!(p.servers(), home.join("config").join("servers.json"));
        assert_eq!(p.app_log(), home.join("logs").join("hop.log"));
        assert_eq!(p.sing_box_stderr_log(), home.join("logs").join("sing-box.stderr.log"));
        assert_eq!(p.sing_box_log(), home.join("logs").join("sing-box.log"));
        assert_eq!(p.ads_ruleset(), home.join("config").join("ads.srs"));
    }

    #[test]
    fn with_data_and_bin_and_new_respect_custom_dirs() {
        let p = CorePaths::with_data_and_bin("data", "/usr/bin/sing-box");
        assert_eq!(p.data_dir, PathBuf::from("data"));
        assert_eq!(p.config(), PathBuf::from("data").join("config"));
        assert_eq!(p.logs(), PathBuf::from("data").join("logs"));
        assert_eq!(p.sing_box_exe(), Path::new("/usr/bin/sing-box"));

        let custom = CorePaths::new("data", "etc/hop", "var/log/hop", "sing-box");
        assert_eq!(custom.config(), PathBuf::from("etc/hop"));
        assert_eq!(custom.logs(), PathBuf::from("var/log/hop"));
        assert_eq!(custom.settings(), PathBuf::from("etc/hop").join("settings.json"));
        assert_eq!(custom.app_log(), PathBuf::from("var/log/hop").join("hop.log"));
        assert_eq!(custom.sing_box_exe(), Path::new("sing-box"));
    }
}
