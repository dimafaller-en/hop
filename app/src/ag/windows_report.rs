use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hop_core::pac::{PORT_PAC, is_hop_pac_url};
use hop_core::singbox_config::PORT_CLASH;
use windows::Win32::Networking::WinInet::{
    PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_PROXY,
};

use super::browser;
use super::network::{HOP_DNS_IP, Network, Ports, has_proxy_self_connection};

#[derive(Default)]
pub(super) struct Findings {
    pub(super) summary: Vec<&'static str>,
    pub(super) details: Vec<String>,
}

impl Findings {
    fn line(&mut self, name: &str, state: &str) {
        self.details.push(format!("{name} — {state}"));
    }
}

pub(super) fn inspect(ports: &Ports, main: u16, ag: u16, wants_pac: bool, ready: bool) -> Findings {
    let mut out = Findings::default();
    let main_listener = loopback(ports, main);
    let ag_listener = loopback(ports, ag);
    let pac = loopback(ports, PORT_PAC);
    let pac_owned = pac.flatten() == Some(std::process::id());

    for (name, listener) in [
        ("Основной вход Hop", main_listener),
        ("Вход Antigravity", ag_listener),
    ] {
        out.line(name, listening(listener));
    }
    if ready && (main_listener == Some(None) || ag_listener == Some(None)) {
        out.summary
            .push("Один из прокси-входов Hop не слушает TCP.");
    }
    if main_listener
        .flatten()
        .zip(ag_listener.flatten())
        .is_some_and(|(a, b)| a != b)
    {
        out.summary
            .push("Основной вход и вход Antigravity заняты разными процессами.");
    }

    match crate::sysproxy::read() {
        Ok(config) => {
            let pac_active = config.flags & PROXY_TYPE_AUTO_PROXY_URL != 0;
            let hop_pac = pac_active && is_hop_pac_url(&config.pac_url);
            let state = match (pac_active, hop_pac) {
                (false, _) => "не включён",
                (true, true) => "включён PAC Hop",
                (true, false) => "включён другой PAC",
            };
            out.line("Системный PAC", state);
            if hop_pac && pac == Some(None) {
                out.summary
                    .push("В Windows включён PAC Hop, его локальный сервер остановлен.");
            } else if hop_pac && pac.flatten().is_some() && !pac_owned {
                out.summary
                    .push("Системный PAC Hop указывает на порт другого процесса.");
            } else if wants_pac && !hop_pac {
                out.summary
                    .push("Hop должен установить системный PAC, в Windows он не применён.");
            } else if !wants_pac && hop_pac {
                out.summary
                    .push("В настройках Hop системный прокси выключен, в Windows остался PAC Hop.");
            }
            out.line(
                "Сервер PAC Hop",
                if pac_owned {
                    "слушает"
                } else {
                    listening(pac)
                },
            );
            if config.flags & PROXY_TYPE_PROXY != 0 {
                out.line("Ручной системный прокси", "включён");
                for segment in config
                    .server
                    .split(';')
                    .filter(|entry| !entry.trim().is_empty())
                {
                    let target = segment.split_once('=').map_or(segment, |(_, value)| value);
                    append_proxy(&mut out, "Адрес ручного прокси", target, ports, main, ag);
                }
            }
            if config.flags & PROXY_TYPE_AUTO_DETECT != 0 {
                out.line("Автообнаружение прокси Windows", "включено");
            }
        }
        Err(_) => out.line("Системный прокси Windows", "состояние недоступно"),
    }

    let tcp = ports.tcp_listener(HOP_DNS_IP.into(), 53);
    let udp = ports.hop_udp_dns_listener();
    let sni = ports.tcp_listener(HOP_DNS_IP.into(), 443);
    out.line("Локальный DNS Hop по TCP", listening(tcp));
    out.line("Локальный DNS Hop по UDP", listening(udp));
    out.line("Локальный TLS-пересыльщик", listening(sni));
    if sni.flatten().is_some_and(|pid| pid != std::process::id()) {
        out.summary
            .push("Порт локального TLS-пересыльщика занят другим процессом.");
    }
    let proxy_owner = main_listener
        .flatten()
        .filter(|pid| Some(*pid) == ag_listener.flatten());
    if let Some(pid) = proxy_owner
        && loopback(ports, PORT_CLASH).flatten() == Some(pid)
        && has_proxy_self_connection(pid, [main, ag]) == Some(true)
    {
        out.summary
            .push("Процесс прокси подключён к собственному входу. Возможна петля прокси.");
    }
    if let Some(hop_pid) = proxy_owner
        && [tcp.flatten(), udp.flatten()]
            .into_iter()
            .flatten()
            .any(|pid| pid != hop_pid)
    {
        out.summary
            .push("Локальный порт DNS занят процессом, отличным от слушателя входов Hop.");
    }

    if let Some(network) = Network::read() {
        if !network.products.is_empty() {
            out.line(
                "Активные адаптеры известных VPN и туннелей",
                &network.products.into_iter().collect::<Vec<_>>().join(", "),
            );
        }
        out.line(
            "Активные туннельные интерфейсы",
            &network.tunnels.to_string(),
        );
        if network.broad_tunnel_route == Some(true) {
            out.summary.push("У туннельного адаптера есть маршрут по умолчанию или маршрут на половину адресного пространства.");
        } else if network.broad_tunnel_route.is_none() {
            out.line("Широкие маршруты туннелей", "состояние недоступно");
        }
        let dns_state = match (network.hop_dns, network.other_dns) {
            (true, true) => "на активных адаптерах указан DNS Hop и другие резолверы",
            (true, false) => "на активных адаптерах указан DNS Hop",
            (false, true) => "на активных адаптерах указаны другие резолверы",
            (false, false) => "на активных адаптерах не обнаружены адреса резолверов",
        };
        out.line("Системный DNS", dns_state);
        if network.hop_dns && udp == Some(None) {
            out.summary
                .push("На активном адаптере указан DNS Hop, но его UDP-порт свободен.");
        }
    } else {
        out.line("Сетевые интерфейсы и системный DNS", "состояние недоступно");
    }
    if browser::windows_has_dns_policy() {
        out.line("Политики разрешения имён Windows", "есть правила NRPT");
    }

    let mut has_env = false;
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        if let Ok(value) = std::env::var(name)
            && !value.trim().is_empty()
        {
            has_env = true;
            append_proxy(&mut out, name, &value, ports, main, ag);
        }
    }
    if let Ok(value) = std::env::var("NO_PROXY")
        && !value.trim().is_empty()
    {
        has_env = true;
        out.line(
            "NO_PROXY",
            if value.split(',').any(|host| host.trim() == "*") {
                "содержит исключение для всех адресов"
            } else {
                "заданы исключения для прокси"
            },
        );
    }
    if has_env {
        out.line("Область переменных прокси", "окружение процесса Hop");
    } else {
        out.line("Переменные прокси в окружении Hop", "не заданы");
    }

    let browsers = browser::read();
    if browsers.iter().any(|b| b.can_bypass) {
        out.summary
            .push("Есть настройка браузера, которая может обходить системный DNS или прокси Hop.");
    }
    if browsers.is_empty() {
        out.line(
            "Защищённый DNS браузеров",
            "в проверенных политиках и настройках явный режим не найден",
        );
    }
    for browser in browsers {
        out.line(
            &format!("{} ({})", browser.browser, browser.source),
            browser.text,
        );
    }

    out
}

fn listening(probe: Option<Option<u32>>) -> &'static str {
    match probe {
        Some(Some(_)) => "слушает",
        Some(None) => "порт свободен",
        None => "данные недоступны",
    }
}

pub(super) fn loopback(ports: &Ports, port: u16) -> Option<Option<u32>> {
    ports.tcp_listener(Ipv4Addr::LOCALHOST.into(), port)
}

enum Target {
    Localhost(u16),
    Loopback(IpAddr, u16),
    Other,
}

fn target(input: &str) -> Target {
    let (scheme, rest) = input
        .trim()
        .split_once("://")
        .unwrap_or(("http", input.trim()));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let default_port = match scheme.to_ascii_lowercase().as_str() {
        "https" => 443,
        "socks" | "socks4" | "socks5" | "socks5h" => 1080,
        _ => 80,
    };
    let parts = if host.starts_with('[') {
        host.split_once(']').and_then(|(ip, after)| {
            let port = if after.is_empty() {
                Some(default_port)
            } else {
                after.strip_prefix(':')?.parse().ok()
            };
            port.map(|port| (&ip[1..], port))
        })
    } else if let Some((host, port)) = host.split_once(':') {
        port.parse().ok().map(|port| (host, port))
    } else {
        Some((host, default_port))
    };
    let Some((host, port)) = parts.filter(|(_, port)| *port != 0) else {
        return Target::Other;
    };
    if host.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        Target::Localhost(port)
    } else if let Ok(addr) = host.parse::<IpAddr>()
        && addr.is_loopback()
    {
        Target::Loopback(addr, port)
    } else {
        Target::Other
    }
}

fn append_proxy(out: &mut Findings, label: &str, input: &str, ports: &Ports, main: u16, ag: u16) {
    let (port, listener, sni_address) = match target(input) {
        Target::Loopback(ip, port) => (
            port,
            ports.tcp_listener(ip, port),
            ip == IpAddr::V4(HOP_DNS_IP),
        ),
        Target::Localhost(port) => {
            let v4 = loopback(ports, port);
            let v6 = ports.tcp_listener(Ipv6Addr::LOCALHOST.into(), port);
            let listener = match (v4, v6) {
                (Some(Some(pid)), _) | (_, Some(Some(pid))) => Some(Some(pid)),
                (Some(None), Some(None)) => Some(None),
                _ => None,
            };
            (port, listener, false)
        }
        Target::Other => {
            out.line(label, "внешняя цель или неизвестный формат");
            return;
        }
    };
    if port == PORT_PAC || port == PORT_CLASH || (sni_address && matches!(port, 53 | 443)) {
        out.line(label, "цель — служебный порт Hop");
        let reason =
            "Прокси указывает на служебный порт Hop. Этот порт не принимает запросы прокси.";
        if !out.summary.contains(&reason) {
            out.summary.push(reason);
        }
        return;
    }
    match listener {
        Some(None) => {
            out.line(label, "локальный порт свободен");
            let reason = "У настроенного локального прокси нет TCP-слушателя.";
            if !out.summary.contains(&reason) {
                out.summary.push(reason);
            }
        }
        Some(Some(_)) if port == main || port == ag => {
            out.line(label, "цель — порт входа Hop, порт слушает")
        }
        Some(Some(_)) => out.line(label, "другой локальный порт слушает"),
        None => out.line(label, "цель локальная, состояние порта недоступно"),
    }
}
