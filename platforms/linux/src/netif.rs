//! Определение физического сетевого интерфейса маршрута по умолчанию и сигнатуры сети на Linux.

use std::net::Ipv4Addr;

const VIRTUAL_PREFIXES: &[&str] = &[
    "tun",
    "tap",
    "wg",
    "tailscale",
    "utun",
    "ppp",
    "docker",
    "veth",
    "br-",
    "virbr",
    "zt",
    "amnezia",
];

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;

/// Результат разбора вывода `ip -4 route get <addr>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpRouteGetResult {
    pub dev: String,
    pub via: Option<String>,
}

/// Одна строка таблицы маршрутизации `/proc/net/route`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcRouteEntry {
    pub iface: String,
    pub dest_hex: String,
    pub gateway_hex: String,
    pub flags: u32,
    pub metric: u32,
    pub mask_hex: String,
}

impl ProcRouteEntry {
    pub fn is_up(&self) -> bool {
        self.flags & RTF_UP != 0
    }

    pub fn has_gateway(&self) -> bool {
        (self.flags & RTF_GATEWAY != 0) && !is_zero_hex(&self.gateway_hex)
    }

    pub fn is_default(&self) -> bool {
        self.is_up() && is_zero_hex(&self.dest_hex) && is_zero_hex(&self.mask_hex)
    }

    pub fn gateway_ip(&self) -> Option<String> {
        if is_zero_hex(&self.gateway_hex) {
            None
        } else {
            format_proc_hex_ipv4(&self.gateway_hex)
        }
    }
}

fn is_zero_hex(hex: &str) -> bool {
    !hex.is_empty() && hex.bytes().all(|b| b == b'0')
}

/// Преобразует 8-символьный hex IPv4 из `/proc/net/route` в точечную запись (`192.168.1.1`).
pub fn format_proc_hex_ipv4(hex: &str) -> Option<String> {
    if hex.len() != 8 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(val.to_ne_bytes()).to_string())
}

/// Возвращает `true`, если интерфейс виртуальный (VPN, контейнер, мост, loopback или `tun_flags`).
pub fn is_virtual_iface(name: &str, has_tun_flags: bool) -> bool {
    if has_tun_flags || name.is_empty() || name == "lo" {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    VIRTUAL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Разбирает вывод `ip -4 route get 1.1.1.1`, извлекая `dev` и опциональный `via`.
pub fn parse_ip_route_get(output: &str) -> Option<IpRouteGetResult> {
    let mut dev = None;
    let mut via = None;
    let mut tokens = output.split_whitespace();
    while let Some(tok) = tokens.next() {
        match tok {
            "dev" => {
                if let Some(iface) = tokens.next() {
                    dev = Some(iface.to_string());
                }
            }
            "via" => {
                if let Some(gw) = tokens.next() {
                    via = Some(gw.to_string());
                }
            }
            _ => {}
        }
    }
    dev.map(|d| IpRouteGetResult { dev: d, via })
}

/// Разбирает содержимое `/proc/net/route`.
pub fn parse_proc_net_route(content: &str) -> Vec<ProcRouteEntry> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if idx == 0 && cols.first().copied() == Some("Iface") {
            continue;
        }
        if cols.len() < 8 {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        let Ok(metric) = cols[6].parse::<u32>() else {
            continue;
        };
        out.push(ProcRouteEntry {
            iface: cols[0].to_string(),
            dest_hex: cols[1].to_string(),
            gateway_hex: cols[2].to_string(),
            flags,
            metric,
            mask_hex: cols[7].to_string(),
        });
    }
    out
}

/// Выбирает лучший физический маршрут по записям `/proc/net/route`.
///
/// 1. Ищет маршрут по умолчанию (`0.0.0.0/0`) на физическом интерфейсе с минимальной метрикой.
/// 2. Если default-маршрут перехвачен VPN-туннелем или заменён, ищет физический интерфейс
///    с активным маршрутом через шлюз (`RTF_GATEWAY`) и минимальной метрикой.
pub fn pick_physical_default_from_routes<F>(
    entries: &[ProcRouteEntry],
    is_virtual: F,
) -> Option<&ProcRouteEntry>
where
    F: Fn(&str) -> bool,
{
    let physical_default = entries
        .iter()
        .filter(|e| e.is_default() && !is_virtual(&e.iface))
        .min_by_key(|e| e.metric);
    if physical_default.is_some() {
        return physical_default;
    }

    entries
        .iter()
        .filter(|e| e.is_up() && e.has_gateway() && !is_virtual(&e.iface))
        .min_by_key(|e| e.metric)
}

/// Имя физического интерфейса для исходящего трафика по умолчанию (минуя VPN/виртуальные интерфейсы).
pub fn physical_default_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::physical_default_interface_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Сигнатура текущей активной сети: `<iface>|gw=<gw>|resolv=<mtime_ns>:<size>`.
pub fn network_signature() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::network_signature_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::UNIX_EPOCH;

    use super::{
        IpRouteGetResult, is_virtual_iface, parse_ip_route_get, parse_proc_net_route,
        pick_physical_default_from_routes,
    };

    fn has_tun_flags(iface: &str) -> bool {
        Path::new("/sys/class/net")
            .join(iface)
            .join("tun_flags")
            .exists()
    }

    fn is_virtual(iface: &str) -> bool {
        is_virtual_iface(iface, has_tun_flags(iface))
    }

    fn query_ip_route_get() -> Option<IpRouteGetResult> {
        let out = Command::new("ip")
            .args(["-4", "route", "get", "1.1.1.1"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        parse_ip_route_get(&text)
    }

    fn read_proc_routes() -> Vec<super::ProcRouteEntry> {
        match fs::read_to_string("/proc/net/route") {
            Ok(raw) => parse_proc_net_route(&raw),
            Err(_) => Vec::new(),
        }
    }

    pub fn physical_default_interface_linux() -> Option<String> {
        if let Some(res) = query_ip_route_get()
            && !is_virtual(&res.dev)
        {
            return Some(res.dev);
        }

        let entries = read_proc_routes();
        pick_physical_default_from_routes(&entries, is_virtual).map(|e| e.iface.clone())
    }

    fn resolv_conf_signature() -> String {
        let Ok(meta) = fs::metadata("/etc/resolv.conf") else {
            return "none".into();
        };
        let len = meta.len();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{mtime}:{len}")
    }

    pub fn network_signature_linux() -> Option<String> {
        let via_hint: Option<String>;
        let iface = if let Some(res) = query_ip_route_get()
            && !is_virtual(&res.dev)
        {
            via_hint = res.via;
            res.dev
        } else {
            let entries = read_proc_routes();
            let chosen = pick_physical_default_from_routes(&entries, is_virtual)?;
            via_hint = chosen.gateway_ip();
            chosen.iface.clone()
        };

        let gw = via_hint.or_else(|| {
            let entries = read_proc_routes();
            entries
                .iter()
                .filter(|e| e.iface == iface && e.is_up() && e.has_gateway())
                .min_by_key(|e| e.metric)
                .and_then(|e| e.gateway_ip())
        });

        Some(format!(
            "{iface}|gw={}|resolv={}",
            gw.as_deref().unwrap_or("direct"),
            resolv_conf_signature()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_virtual_and_keeps_physical_interfaces() {
        for virt in [
            "lo",
            "tun0",
            "tap1",
            "wg0",
            "tailscale0",
            "utun3",
            "ppp0",
            "docker0",
            "veth1a2b3c",
            "br-abcdef",
            "virbr0",
            "zt12345",
            "amnezia0",
        ] {
            assert!(is_virtual_iface(virt, false), "{virt} must be virtual");
        }
        assert!(is_virtual_iface("eth0", true));
        assert!(!is_virtual_iface("eth0", false));
        assert!(!is_virtual_iface("enp3s0", false));
        assert!(!is_virtual_iface("wlan0", false));
        assert!(!is_virtual_iface("wlp2s0", false));
    }

    #[test]
    fn parses_ip_route_get_output() {
        let out1 = "1.1.1.1 via 192.168.1.1 dev enp3s0 src 192.168.1.42 uid 1000 \n    cache\n";
        assert_eq!(
            parse_ip_route_get(out1),
            Some(IpRouteGetResult {
                dev: "enp3s0".into(),
                via: Some("192.168.1.1".into()),
            })
        );

        let out2 = "1.1.1.1 dev wg0 src 10.0.0.2 uid 1000\n";
        assert_eq!(
            parse_ip_route_get(out2),
            Some(IpRouteGetResult {
                dev: "wg0".into(),
                via: None,
            })
        );

        assert_eq!(parse_ip_route_get("RTNETLINK answers: Network is unreachable"), None);
    }

    #[test]
    fn parses_proc_net_route_and_picks_physical_over_vpn() {
        let proc_route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let entries = parse_proc_net_route(proc_route);
        assert_eq!(entries.len(), 4);

        let picked = pick_physical_default_from_routes(&entries, |n| is_virtual_iface(n, false))
            .expect("should pick eth0 with lower metric");
        assert_eq!(picked.iface, "eth0");
        assert_eq!(picked.metric, 100);
        assert_eq!(picked.gateway_ip().as_deref(), Some("192.168.0.1"));
    }

    #[test]
    fn falls_back_to_physical_gateway_route_when_vpn_replaces_default() {
        let proc_route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wg0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
enp4s0\t0A0A0A0A\t0101A8C0\t0007\t0\t0\t100\tFFFFFFFF\t0\t0\t0
enp4s0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let entries = parse_proc_net_route(proc_route);
        let picked = pick_physical_default_from_routes(&entries, |n| is_virtual_iface(n, false))
            .expect("should pick enp4s0 via gateway route");
        assert_eq!(picked.iface, "enp4s0");
        assert_eq!(picked.gateway_ip().as_deref(), Some("192.168.1.1"));
    }
}
