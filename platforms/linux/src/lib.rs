//! Платформенный крейт Hop для Linux (демон, IPC, сервис, миграция, TUI и CLI).

pub mod cli;
pub mod clipboard;
pub mod ipc;
pub mod migrate;
pub mod netif;
pub mod paths;
pub mod platform;
pub mod service;
pub mod subscription;
pub mod sysproxy;
pub mod tui;

#[cfg(target_os = "linux")]
mod conflicts;
#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod supervisor;
#[cfg(target_os = "linux")]
pub mod syswatch;
