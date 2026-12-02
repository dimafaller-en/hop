//! Физический сетевой адаптер маршрута по умолчанию (IPv4).
//!
//! Нужен, чтобы привязать исходящее соединение к своему серверу к реальному адаптеру,
//! минуя чужой TUN-VPN с маршрутом 0.0.0.0/0.

use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry, MIB_IF_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_INET;

/// Имя (Alias) физического адаптера, через который идёт маршрут по умолчанию IPv4,
/// с наименьшей суммой метрик маршрута и интерфейса. Нет такого — `None`.
pub fn physical_default_interface() -> Option<String> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: функция записывает указатель на таблицу, которую освобождаем FreeMibTable.
    if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != NO_ERROR || table.is_null() {
        return None;
    }
    let mut best: Option<(u64, String)> = None;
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
            if best.as_ref().is_none_or(|(s, _)| score < *s) {
                best = Some((score, name));
            }
        }
        FreeMibTable(table as *const _);
    }
    best.map(|(_, n)| n)
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn show_physical_default_interface() {
        println!("physical_default_interface = {:?}", super::physical_default_interface());
    }
}
