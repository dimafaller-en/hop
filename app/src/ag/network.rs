//! Снимок прослушиваемых портов и DNS на активных сетевых интерфейсах Windows.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::{
    ffi::c_void,
    mem::{self, size_of},
};

use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable,
    GetIpForwardTable2, IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL,
    MIB_IPFORWARD_TABLE2, MIB_TCP_STATE_ESTAB, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_LISTENER,
    UDP_TABLE_OWNER_PID,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN};

pub(super) const HOP_DNS_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

pub(super) struct Ports {
    tcp4: Option<Vec<MIB_TCPROW_OWNER_PID>>,
    tcp6: Option<Vec<MIB_TCP6ROW_OWNER_PID>>,
    udp4: Option<Vec<MIB_UDPROW_OWNER_PID>>,
}

impl Ports {
    pub(super) fn read() -> Self {
        Self {
            tcp4: super::listeners().ok(),
            // SAFETY: эти API возвращают DWORD, за ним массив указанного типа SDK.
            tcp6: unsafe {
                table(|ptr, size| {
                    GetExtendedTcpTable(
                        Some(ptr),
                        size,
                        false,
                        AF_INET6.0.into(),
                        TCP_TABLE_OWNER_PID_LISTENER,
                        0,
                    )
                })
            },
            udp4: unsafe {
                table(|ptr, size| {
                    GetExtendedUdpTable(
                        Some(ptr),
                        size,
                        false,
                        AF_INET.0.into(),
                        UDP_TABLE_OWNER_PID,
                        0,
                    )
                })
            },
        }
    }

    pub(super) fn tcp_listener(&self, ip: IpAddr, port: u16) -> Option<Option<u32>> {
        match ip {
            IpAddr::V4(ip) => Some(self.tcp4.as_ref()?.iter().find_map(|row| {
                let addr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                (u16::from_be(row.dwLocalPort as u16) == port
                    && (addr == ip || addr.is_unspecified()))
                .then_some(row.dwOwningPid)
            })),
            IpAddr::V6(ip) => Some(self.tcp6.as_ref()?.iter().find_map(|row| {
                let addr = Ipv6Addr::from(row.ucLocalAddr);
                (u16::from_be(row.dwLocalPort as u16) == port
                    && (addr == ip || addr.is_unspecified()))
                .then_some(row.dwOwningPid)
            })),
        }
    }

    pub(super) fn hop_udp_dns_listener(&self) -> Option<Option<u32>> {
        Some(self.udp4.as_ref()?.iter().find_map(|row| {
            let addr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            (u16::from_be(row.dwLocalPort as u16) == 53
                && (addr == HOP_DNS_IP || addr.is_unspecified()))
            .then_some(row.dwOwningPid)
        }))
    }
}

/// Проверяет установленное TCP-подключение процесса к собственному входу.
pub(super) fn has_proxy_self_connection(owner: u32, ports: [u16; 2]) -> Option<bool> {
    // SAFETY: API возвращает DWORD и массив MIB_TCPROW_OWNER_PID.
    let rows = unsafe {
        table::<MIB_TCPROW_OWNER_PID>(|ptr, size| {
            GetExtendedTcpTable(
                Some(ptr),
                size,
                false,
                AF_INET.0.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        })?
    };
    Some(rows.iter().any(|row| {
        row.dwOwningPid == owner
            && row.dwState == MIB_TCP_STATE_ESTAB.0 as u32
            && Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()) == Ipv4Addr::LOCALHOST
            && ports.contains(&u16::from_be(row.dwRemotePort as u16))
    }))
}

/// SAFETY: query возвращает DWORD с числом строк и массив инициализированных T
/// сразу после него. T должен иметь выравнивание не больше DWORD.
unsafe fn table<T: Copy>(query: impl Fn(*mut c_void, *mut u32) -> u32) -> Option<Vec<T>> {
    let mut buf = vec![0u32; 1024];
    for _ in 0..3 {
        let mut size = (buf.len() * size_of::<u32>()) as u32;
        match query(buf.as_mut_ptr().cast(), &mut size) {
            122 if size <= 16 * 1024 * 1024 => {
                buf.resize((size as usize).div_ceil(size_of::<u32>()), 0)
            }
            0 => {
                let count = buf[0] as usize;
                if count > mem::size_of_val(&buf[1..]) / size_of::<T>() {
                    return None;
                }
                return Some(
                    unsafe { std::slice::from_raw_parts(buf[1..].as_ptr().cast::<T>(), count) }
                        .to_vec(),
                );
            }
            _ => return None,
        }
    }
    None
}

pub(super) struct Network {
    pub(super) products: BTreeSet<&'static str>,
    pub(super) tunnels: usize,
    pub(super) broad_tunnel_route: Option<bool>,
    pub(super) hop_dns: bool,
    pub(super) other_dns: bool,
}

impl Network {
    pub(super) fn read() -> Option<Self> {
        // GetAdaptersAddresses записывает связанные списки в буфер; u64 даёт выравнивание.
        let mut buf = vec![0u64; 2048];
        let mut size = mem::size_of_val(buf.as_slice()) as u32;
        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_FRIENDLY_NAME;
        for _ in 0..3 {
            let adapter = buf.as_mut_ptr().cast();
            // SAFETY: size ограничен выделенным буфером до вызова API.
            let status = unsafe {
                GetAdaptersAddresses(AF_UNSPEC.0.into(), flags, None, Some(adapter), &mut size)
            };
            match status {
                111 if size <= 16 * 1024 * 1024 => {
                    buf.resize((size as usize).div_ceil(size_of::<u64>()), 0);
                    size = mem::size_of_val(buf.as_slice()) as u32;
                }
                0 => {
                    let mut network = Self {
                        products: BTreeSet::new(),
                        tunnels: 0,
                        broad_tunnel_route: None,
                        hop_dns: false,
                        other_dns: false,
                    };
                    let mut tunnel_luids = BTreeSet::new();
                    // SAFETY: узлы и вложенные данные входят в валидный буфер API.
                    unsafe {
                        let mut current = adapter;
                        while let Some(row) = current.as_ref() {
                            current = row.Next;
                            if row.OperStatus != IfOperStatusUp
                                || row.IfType == IF_TYPE_SOFTWARE_LOOPBACK
                            {
                                continue;
                            }
                            let description = (!row.Description.is_null())
                                .then(|| row.Description.to_string().ok())
                                .flatten();
                            let product = description.as_deref().and_then(vpn_product);
                            if let Some(product) = product {
                                network.products.insert(product);
                            }
                            if product.is_some()
                                || matches!(row.IfType, IF_TYPE_TUNNEL | IF_TYPE_PPP)
                            {
                                network.tunnels += 1;
                                tunnel_luids.insert(row.Luid.Value);
                            }
                            let mut dns = row.FirstDnsServerAddress;
                            while let Some(server) = dns.as_ref() {
                                dns = server.Next;
                                let socket = server.Address.lpSockaddr;
                                let Some(sa) = socket.as_ref() else { continue };
                                if sa.sa_family == AF_INET
                                    && server.Address.iSockaddrLength
                                        >= size_of::<SOCKADDR_IN>() as i32
                                {
                                    let addr = Ipv4Addr::from(
                                        (*socket.cast::<SOCKADDR_IN>())
                                            .sin_addr
                                            .S_un
                                            .S_addr
                                            .to_ne_bytes(),
                                    );
                                    network.hop_dns |= addr == HOP_DNS_IP;
                                    network.other_dns |= addr != HOP_DNS_IP;
                                } else if sa.sa_family == AF_INET6 {
                                    network.other_dns = true;
                                }
                            }
                        }
                    }
                    network.broad_tunnel_route = has_broad_route(&tunnel_luids);
                    return Some(network);
                }
                _ => return None,
            }
        }
        None
    }
}

fn has_broad_route(tunnel_luids: &BTreeSet<u64>) -> Option<bool> {
    if tunnel_luids.is_empty() {
        return Some(false);
    }
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: GetIpForwardTable2 выделяет таблицу, которую освобождает FreeMibTable.
    unsafe {
        if GetIpForwardTable2(AF_UNSPEC, &mut table) != NO_ERROR || table.is_null() {
            return None;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let found = rows.iter().any(|row| {
            row.DestinationPrefix.PrefixLength <= 1
                && tunnel_luids.contains(&row.InterfaceLuid.Value)
        });
        FreeMibTable(table.cast());
        Some(found)
    }
}

fn vpn_product(description: &str) -> Option<&'static str> {
    let name = description.to_ascii_lowercase();
    [
        ("tailscale", "Tailscale"),
        ("wireguard", "WireGuard"),
        ("wintun", "Wintun"),
        ("amnezia", "Amnezia"),
        ("openvpn", "OpenVPN"),
        ("tap-windows", "TAP-Windows"),
        ("cloudflare warp", "Cloudflare WARP"),
        ("zerotier", "ZeroTier"),
        ("mullvad", "Mullvad"),
        ("protonvpn", "Proton VPN"),
        ("fortinet", "Fortinet"),
        ("anyconnect", "Cisco AnyConnect"),
        ("globalprotect", "GlobalProtect"),
    ]
    .into_iter()
    .find_map(|(marker, label)| name.contains(marker).then_some(label))
}
