//! Кросс-платформенное ядро Hop (без UI и ОС-специфики).

pub mod applog;
pub mod checker;
pub mod core;
pub mod diag;
pub mod hy2;
pub mod pac;
pub mod paths;
pub mod settings;
pub mod singbox_config;
pub mod state;
pub mod trojan;
pub mod updater;
pub mod vless;

pub use core::{Core, Platform, SingBoxController, UserConfig};
pub use paths::CorePaths;
