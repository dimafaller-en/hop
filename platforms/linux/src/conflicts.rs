//! Локальная диагностика. В отчёт попадают только известные имена и номера портов.

use std::env;
use std::path::PathBuf;

use hop_core::diag::check_ports;
use hop_core::pac::PORT_PAC;
use hop_core::proxy_link::{ProxyLink, ProxyProto};
use hop_core::settings::{Servers, Settings, validate_ports};
use hop_core::state::ExitKind;

use crate::ipc::DaemonState;
use crate::paths::LinuxPaths;
use crate::sysproxy;

pub(crate) fn report(paths: &LinuxPaths, daemon: Option<&DaemonState>) -> String {
    let (main, ag, proxy_link, has_fallback) = if let Some(state) = daemon {
        (
            state.config.main_port,
            state.config.antigravity_port,
            state.config.proxy_link.clone(),
            state.snapshot.fallback_name.is_some(),
        )
    } else {
        let paths = paths.to_core(PathBuf::from("sing-box"));
        let settings = Settings::load(&paths.settings());
        let servers = Servers::load(&paths.servers());
        (
            settings.main_port,
            settings.antigravity_port,
            servers.proxy.map(|server| server.link).unwrap_or_default(),
            servers.fallback.is_some(),
        )
    };
    let mut lines = Vec::new();
    if let Err(error) = validate_ports(main, ag) {
        lines.push(error.to_string());
    }
    let fallback_port = ExitKind::Fallback.check_port();
    if has_fallback && [main, ag].contains(&fallback_port) {
        lines.push(format!(
            "Порт {fallback_port} нужен для проверки резервного сервера."
        ));
    }
    if !proxy_link.trim().is_empty() {
        let fallback_ports = has_fallback.then_some(fallback_port);
        match ProxyLink::parse(&proxy_link) {
            Ok(proxy)
                if proxy.is_loopback_or_local()
                    && proxy.conflicts_with_hop_ports(main, ag, fallback_ports.as_slice()) =>
            {
                lines.push(format!(
                    "Внешний прокси указывает на локальный порт Hop {}.",
                    proxy.port
                ));
            }
            Ok(_) => {}
            Err(_) => lines.push("В настройках Hop указан некорректный внешний прокси.".into()),
        }
    }
    if daemon.is_none_or(|state| !state.snapshot.singbox.ready) {
        let mut occupied: Vec<u16> = check_ports(main, ag, ExitKind::Proxy.check_port())
            .into_iter()
            .filter(|port| port.open && (daemon.is_none() || port.port != PORT_PAC))
            .map(|port| port.port)
            .collect();
        occupied.sort_unstable();
        occupied.dedup();
        if !occupied.is_empty() {
            let state = if daemon.is_some() {
                "sing-box не готов"
            } else {
                "Демон Hop недоступен"
            };
            let ports = occupied
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!(
                "{state}. На 127.0.0.1 открыты порты {ports}. Проверьте, какая программа их заняла."
            ));
        }
    }

    let other_desktops = sysproxy::other_proxy_sources();
    if !other_desktops.is_empty() {
        lines.push(format!(
            "В {} выбран другой системный прокси.",
            other_desktops.join(" и "),
        ));
    }
    if daemon.is_some_and(|state| state.system_proxy_setting && !state.sysproxy_applied) {
        lines.push("Системный прокси включён в Hop, но не применён в окружении.".into());
    }

    let overridden: Vec<_> = [
        ("http_proxy", main),
        ("https_proxy", main),
        ("all_proxy", main),
        ("HTTP_PROXY", main),
        ("HTTPS_PROXY", main),
        ("ALL_PROXY", main),
        ("HOP_AG_PROXY", ag),
    ]
    .into_iter()
    .filter_map(|(name, port)| {
        env::var_os(name)
            .is_some_and(|value| {
                conflicts_with_env(&value.to_string_lossy(), port, name != "HOP_AG_PROXY")
            })
            .then_some(name)
    })
    .collect();
    if !overridden.is_empty() {
        lines.push(format!(
            "Прокси из окружения отличается от Hop ({}).",
            overridden.join(", "),
        ));
    }
    for name in ["no_proxy", "NO_PROXY"] {
        if env::var(name).is_ok_and(|value| value.trim() == "*") {
            lines.push(format!("{name} может отключать прокси для всех адресов."));
        }
    }
    if lines.is_empty() {
        lines.push("В проверенных настройках конфликтов не найдено.".into());
    }
    format!("=== Возможные конфликты прокси ===\n{}\n", lines.join("\n"))
}

fn conflicts_with_env(value: &str, expected_port: u16, supports_socks: bool) -> bool {
    !value.trim().is_empty()
        && !ProxyLink::parse(value).is_ok_and(|proxy| {
            let supported = proxy.proto == ProxyProto::Http
                || (supports_socks
                    && matches!(
                        proxy.proto,
                        ProxyProto::Socks5 | ProxyProto::Socks4 | ProxyProto::Socks4a
                    ));
            supported
                && proxy.host == "127.0.0.1"
                && proxy.port == expected_port
                && proxy.username.is_none()
                && proxy.password.is_none()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_environment_that_does_not_use_the_expected_hop_proxy() {
        for matching in [
            "",
            "http://127.0.0.1:1400",
            "http://localhost:1400/",
            "socks5://127.0.0.1:1400",
        ] {
            assert!(!conflicts_with_env(matching, 1400, true));
        }
        for conflicting in [
            "http://127.0.0.1:1414",
            "http://127.0.0.2:1400",
            "http://user:secret@proxy.example:8080",
            "invalid",
        ] {
            assert!(conflicts_with_env(conflicting, 1400, true));
        }
        assert!(conflicts_with_env("socks5://127.0.0.1:1414", 1414, false));
    }
}
