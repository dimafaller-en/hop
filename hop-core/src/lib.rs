//! Кросс-платформенное ядро Hop (без UI и ОС-специфики).

pub mod ads;
pub mod ag_diag;
pub mod applog;
pub mod checker;
pub mod core;
pub mod diag;
pub mod hy2;
mod magic;
pub mod pac;
pub mod paths;
pub mod profile;
pub mod proxy_link;
pub mod settings;
pub mod singbox_config;
pub mod sni;
pub mod state;
pub mod subscription;
pub mod trojan;
pub mod updater;
pub mod vless;

pub use core::{Core, Platform, SingBoxController, UserConfig};
pub use paths::CorePaths;
