//! Реализация `hop_core::Platform` для Linux.

use std::sync::Arc;

use anyhow::Result;
use hop_core::pac::{PAC_URL, settings_pac_url};
use hop_core::settings::Settings;
use hop_core::state::State;
use hop_core::{CorePaths, Platform, SingBoxController};

use crate::paths::LinuxPaths;
use crate::sysproxy::{self, SysproxyStatus};

/// Платформенный слой Linux для `hop_core::Core`.
pub struct LinuxPlatform {
    paths: Option<LinuxPaths>,
}

impl Default for LinuxPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxPlatform {
    pub fn new() -> Self {
        Self {
            paths: LinuxPaths::resolve().ok(),
        }
    }

    pub fn with_paths(paths: LinuxPaths) -> Self {
        Self { paths: Some(paths) }
    }

    fn linux_paths(&self, core_paths: Option<&CorePaths>) -> Option<LinuxPaths> {
        if let Some(p) = &self.paths {
            return Some(p.clone());
        }
        core_paths.map(|cp| LinuxPaths {
            config_dir: cp.config_dir.clone(),
            data_dir: cp.data_dir.clone(),
            logs_dir: cp.logs_dir.clone(),
            runtime_dir: cp.data_dir.clone(),
        })
    }
}

impl Platform for LinuxPlatform {
    fn physical_default_interface(&self) -> Option<String> {
        crate::netif::physical_default_interface()
    }

    fn network_signature(&self) -> Option<String> {
        crate::netif::network_signature()
    }

    fn supports_sysproxy(&self) -> bool {
        true
    }

    fn sysproxy_is_applied(&self) -> bool {
        let Some(paths) = self.linux_paths(None) else {
            return false;
        };
        matches!(sysproxy::status(&paths, PAC_URL), SysproxyStatus::Applied)
    }

    fn sysproxy_apply(&self, paths: &CorePaths) -> Result<()> {
        let linux_paths = self
            .linux_paths(Some(paths))
            .ok_or_else(|| anyhow::anyhow!("не удалось определить XDG-пути Linux"))?;
        let st = Settings::load(&paths.settings());
        sysproxy::apply(
            &linux_paths,
            &settings_pac_url(&st),
            st.main_port,
            st.antigravity_port,
        )
    }

    fn sysproxy_restore(&self, paths: &CorePaths, _main_port: u16) -> Result<()> {
        let linux_paths = self
            .linux_paths(Some(paths))
            .ok_or_else(|| anyhow::anyhow!("не удалось определить XDG-пути Linux"))?;
        sysproxy::restore(&linux_paths, PAC_URL)
    }

    fn needs_pac_server(&self) -> bool {
        true
    }

    fn supports_dns_sni(&self) -> bool {
        false
    }

    fn start_supervisor(
        &self,
        paths: CorePaths,
        state: Arc<State>,
        blocked: bool,
        ports: Vec<u16>,
        on_ready: Box<dyn Fn() + Send + Sync>,
    ) -> Result<Arc<dyn SingBoxController>> {
        #[cfg(target_os = "linux")]
        {
            let sup = crate::supervisor::Supervisor::start(paths, state, blocked, ports, on_ready)?;
            Ok(Arc::new(sup))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (paths, state, blocked, ports, on_ready);
            anyhow::bail!("LinuxPlatform поддерживается только на Linux")
        }
    }
}
