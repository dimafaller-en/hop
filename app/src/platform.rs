//! Платформенная реализация `hop_core::Platform` для Windows.

use std::sync::Arc;

use anyhow::Result;
use hop_core::state::State;
use hop_core::{CorePaths, Platform, SingBoxController};

use crate::supervisor::Supervisor;
use crate::{netif, sysproxy};

pub struct WinPlatform;

impl Platform for WinPlatform {
    fn physical_default_interface(&self) -> Option<String> {
        netif::physical_default_interface()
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
