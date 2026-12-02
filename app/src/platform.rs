//! Платформенная реализация `hop_core::Platform` для Windows.

use std::sync::Arc;

use anyhow::Result;
use hop_core::state::State;
use hop_core::{CorePaths, Platform, SingBoxController};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

use crate::supervisor::Supervisor;
use crate::{netif, sysproxy};

pub struct WinPlatform;

fn read_os_version() -> String {
    let arch = std::env::consts::ARCH;
    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", KEY_READ)
    else {
        return format!("Windows ({arch})");
    };

    let build = key
        .get_value::<String, _>("CurrentBuildNumber")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let display_version = key
        .get_value::<String, _>("DisplayVersion")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            key.get_value::<String, _>("ReleaseId")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let ubr = key.get_value::<u32, _>("UBR").ok();
    let product_name = key
        .get_value::<String, _>("ProductName")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let os_name = match build {
        Some(b) if b >= 22000 => "Windows 11".to_string(),
        Some(b) if b >= 10240 => "Windows 10".to_string(),
        _ => product_name.unwrap_or_else(|| "Windows".to_string()),
    };

    let head = match display_version {
        Some(ver) => format!("{os_name} {ver}"),
        None => os_name,
    };

    let tail = match (build, ubr) {
        (Some(b), Some(u)) => format!("build {b}.{u}, {arch}"),
        (Some(b), None) => format!("build {b}, {arch}"),
        (None, _) => arch.to_string(),
    };

    format!("{head} ({tail})")
}

impl Platform for WinPlatform {
    fn app_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn os_version(&self) -> String {
        read_os_version()
    }

    fn physical_default_interface(&self) -> Option<String> {
        netif::physical_default_interface()
    }

    fn network_signature(&self) -> Option<String> {
        netif::physical_default_network().map(|(_, s)| s)
    }

    fn supports_sysproxy(&self) -> bool {
        true
    }

    fn sysproxy_is_applied(&self) -> bool {
        sysproxy::is_applied()
    }

    fn sysproxy_apply(&self, paths: &CorePaths) -> Result<()> {
        sysproxy::apply(paths)
    }

    fn sysproxy_restore(&self, paths: &CorePaths, main_port: u16) -> Result<()> {
        sysproxy::restore(paths, main_port)
    }

    fn needs_pac_server(&self) -> bool {
        true
    }

    fn supports_dns_sni(&self) -> bool {
        true
    }

    fn start_supervisor(
        &self,
        paths: CorePaths,
        state: Arc<State>,
        blocked: bool,
        ports: Vec<u16>,
        on_ready: Box<dyn Fn() + Send + Sync>,
    ) -> Result<Arc<dyn SingBoxController>> {
        Ok(Arc::new(Supervisor::start(
            paths, state, blocked, ports, on_ready,
        )?))
    }
}
