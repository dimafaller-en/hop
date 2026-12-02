//! Физический сетевой адаптер маршрута по умолчанию (IPv4).
//!
//! Нужен, чтобы привязать исходящее соединение к своему серверу к реальному адаптеру,
//! минуя чужой TUN-VPN с маршрутом 0.0.0.0/0.

use std::net::Ipv4Addr;

use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry, GetUnicastIpAddressTable,
    MIB_IF_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_TABLE,
};
use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows::Win32::Networking::WinSock::AF_INET;

struct BestRoute {
    alias: String,
    luid: NET_LUID_LH,
    next_hop: Ipv4Addr,
}

fn best_physical_default_route() -> Option<BestRoute> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: функция записывает указатель на таблицу, которую освобождаем FreeMibTable.
    if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != NO_ERROR || table.is_null() {
        return None;
    }
    let mut best: Option<(u64, BestRoute)> = None;
    // SAFETY: table валиден до FreeMibTable; Table — массив из NumEntries строк.
    unsafe {
        let n = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
        for r in rows {
            let p = &r.DestinationPrefix;
            if p.PrefixLength != 0 || p.Prefix.Ipv4.sin_addr.S_un.S_addr != 0 {
                continue;
            }
            let mut ifr: MIB_IF_ROW2 = std::mem::zeroed();
            ifr.InterfaceLuid = r.InterfaceLuid;
            ifr.InterfaceIndex = r.InterfaceIndex;
            if GetIfEntry2(&mut ifr) != NO_ERROR {
                continue;
            }
            let hardware = ifr.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
            if !hardware || ifr.OperStatus != IfOperStatusUp {
                continue;
            }
            let mut ip: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            ip.Family = AF_INET;
            ip.InterfaceLuid = r.InterfaceLuid;
            let if_metric = if GetIpInterfaceEntry(&mut ip) == NO_ERROR { ip.Metric } else { 0 };
            let score = r.Metric as u64 + if_metric as u64;
            let len = ifr.Alias.iter().position(|&c| c == 0).unwrap_or(ifr.Alias.len());
            let name = String::from_utf16_lossy(&ifr.Alias[..len]);
            if name.is_empty() {
                continue;
            }
            let next_hop = Ipv4Addr::from(r.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            if best.as_ref().is_none_or(|(s, _)| score < *s) {
                best = Some((
                    score,
                    BestRoute {
                        alias: name,
                        luid: r.InterfaceLuid,
                        next_hop,
                    },
                ));
            }
        }
        FreeMibTable(table as *const _);
    }
    best.map(|(_, route)| route)
}

fn unicast_ipv4_addrs(luid: NET_LUID_LH) -> Vec<String> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: функция записывает указатель на таблицу, которую освобождаем FreeMibTable.
    if unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) } != NO_ERROR || table.is_null() {
        return Vec::new();
    }
    let mut addrs = Vec::new();
    // SAFETY: table валиден до FreeMibTable; Table — массив из NumEntries строк.
    unsafe {
        let target_luid = luid.Value;
        let n = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
        for r in rows {
            if r.InterfaceLuid.Value != target_luid {
                continue;
            }
            let ip = Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            addrs.push(format!("{ip}/{}", r.OnLinkPrefixLength));
        }
        FreeMibTable(table as *const _);
    }
    addrs.sort();
    addrs.dedup();
    addrs
}

/// Имя (Alias) физического адаптера, через который идёт маршрут по умолчанию IPv4,
/// с наименьшей суммой метрик маршрута и интерфейса. Нет такого — `None`.
pub fn physical_default_interface() -> Option<String> {
    best_physical_default_route().map(|r| r.alias)
}

/// Возвращает `(alias, signature)` для физического адаптера маршрута по умолчанию.
/// `signature` включает имя адаптера, `NextHop` лучшего маршрута `0.0.0.0/0`
/// и локальные unicast IPv4 адреса этого интерфейса. Используется только в памяти для сравнения.
pub fn physical_default_network() -> Option<(String, String)> {
    let route = best_physical_default_route()?;
    let ips = unicast_ipv4_addrs(route.luid);
    let sig = format!("{}|gw={}|ips={}", route.alias, route.next_hop, ips.join(","));
    Some((route.alias, sig))
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn show_physical_default_interface() {
        println!("physical_default_interface = {:?}", super::physical_default_interface());
    }
}
