//! Системный прокси Windows через WinINET: автонастройка (PAC) на локальный сервер Hop.
//! Меняет только настройку по умолчанию (LAN) текущего пользователя.

use std::ffi::c_void;
use std::fs;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
use windows::Win32::Networking::WinInet::*;
use windows::core::PWSTR;

use hop_core::CorePaths;
use hop_core::applog::log;
use hop_core::pac::pac_url;
use hop_core::settings::{Settings, write_atomic};

/// Четыре значения настройки прокси.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conf {
    pub flags: u32,
    pub server: String,
    pub bypass: String,
    pub pac_url: String,
}

/// Точно ли запись ручного прокси (`127.0.0.1:1400` или `http=127.0.0.1:1400`) указывает на наш порт.
fn entry_is_ours(entry: &str, our_manual: &str) -> bool {
    let val = entry.split_once('=').map_or(entry, |(_, v)| v).trim();
    val.eq_ignore_ascii_case(our_manual)
}

/// Что вернуть при выходе. Чистая функция (без WinINET).
pub fn restore_target(backup: Option<&Conf>, main_port: u16) -> Conf {
    let our_manual = format!("127.0.0.1:{main_port}");
    match backup {
        None => Conf { flags: PROXY_TYPE_DIRECT, ..Conf::default() },
        Some(b) => {
            let mut c = b.clone();
            if c.flags & PROXY_TYPE_PROXY != 0 {
                let kept: Vec<&str> = c
                    .server
                    .split(';')
                    .map(str::trim)
                    .filter(|e| !e.is_empty() && !entry_is_ours(e, &our_manual))
                    .collect();
                if kept.is_empty() {
                    c.flags = (c.flags & !PROXY_TYPE_PROXY) | PROXY_TYPE_DIRECT;
                    c.server.clear();
                } else {
                    c.server = kept.join(";");
                }
            }
            c
        }
    }
}

fn is_ours(c: &Conf) -> bool {
    c.pac_url == pac_url(false) || c.pac_url == pac_url(true)
}

fn applied(c: &Conf) -> bool {
    c.flags & PROXY_TYPE_AUTO_PROXY_URL != 0 && is_ours(c)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn pwstr_to_string(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { p.to_string().unwrap_or_default() };
    let _ = unsafe { GlobalFree(Some(HGLOBAL(p.0 as *mut c_void))) };
    s
}

fn options() -> [INTERNET_PER_CONN_OPTIONW; 4] {
    [
        INTERNET_PER_CONN_OPTIONW { dwOption: INTERNET_PER_CONN_FLAGS, ..Default::default() },
        INTERNET_PER_CONN_OPTIONW { dwOption: INTERNET_PER_CONN_PROXY_SERVER, ..Default::default() },
        INTERNET_PER_CONN_OPTIONW { dwOption: INTERNET_PER_CONN_PROXY_BYPASS, ..Default::default() },
        INTERNET_PER_CONN_OPTIONW { dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL, ..Default::default() },
    ]
}

fn list(opts: &mut [INTERNET_PER_CONN_OPTIONW; 4]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: PWSTR::null(),
        dwOptionCount: opts.len() as u32,
        dwOptionError: 0,
        pOptions: opts.as_mut_ptr(),
    }
}

fn read() -> Result<Conf> {
    unsafe {
        let mut opts = options();
        let mut l = list(&mut opts);
        let mut len = l.dwSize;
        InternetQueryOptionW(
            None,
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            Some(&mut l as *mut _ as *mut c_void),
            &mut len,
        )
        .map_err(|e| anyhow!("InternetQueryOption: {e}"))?;
        Ok(Conf {
            flags: opts[0].Value.dwValue,
            server: pwstr_to_string(opts[1].Value.pszValue),
            bypass: pwstr_to_string(opts[2].Value.pszValue),
            pac_url: pwstr_to_string(opts[3].Value.pszValue),
        })
    }
}

fn write(c: &Conf) -> Result<()> {
    let mut server = wide(&c.server);
    let mut bypass = wide(&c.bypass);
    let mut pac = wide(&c.pac_url);
    unsafe {
        let mut opts = options();
        opts[0].Value.dwValue = c.flags;
        opts[1].Value.pszValue = PWSTR(server.as_mut_ptr());
        opts[2].Value.pszValue = PWSTR(bypass.as_mut_ptr());
        opts[3].Value.pszValue = PWSTR(pac.as_mut_ptr());
        let l = list(&mut opts);
        InternetSetOptionW(
            None,
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            Some(&l as *const _ as *const c_void),
            l.dwSize,
        )
        .map_err(|e| anyhow!("InternetSetOption: {e}"))?;
        let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
    }
    Ok(())
}

fn backup_path(paths: &CorePaths) -> std::path::PathBuf {
    paths.config().join("sysproxy-backup.json")
}

pub fn is_applied() -> bool {
    read().map(|c| applied(&c)).unwrap_or(false)
}

pub fn apply(paths: &CorePaths) -> Result<()> {
    let cur = read()?;
    let bp = backup_path(paths);
    if !applied(&cur) {
        write_atomic(&bp, serde_json::to_string_pretty(&cur)?.as_bytes())?;
    }
    write(&Conf {
        flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL,
        server: String::new(),
        bypass: cur.bypass,
        pac_url: pac_url(Settings::load(&paths.settings()).proxy_all_google).to_string(),
    })
}

pub fn restore(paths: &CorePaths, main_port: u16) -> Result<()> {
    if !is_applied() {
        return Ok(());
    }
    let bp = backup_path(paths);
    let (backup, remove_bp) = match fs::read_to_string(&bp) {
        Ok(s) => match serde_json::from_str::<Conf>(&s) {
            Ok(c) => (Some(c), true),
            Err(e) => {
                log(format!("системный прокси: повреждён backup ({e}), сбрасываю на DIRECT"));
                (None, false)
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, false),
        Err(e) => {
            log(format!("системный прокси: не прочитан backup ({e}), сбрасываю на DIRECT"));
            (None, false)
        }
    };
    write(&restore_target(backup.as_ref(), main_port))?;
    if remove_bp {
        let _ = fs::remove_file(&bp);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_our_port_becomes_direct() {
        let b = Conf {
            flags: PROXY_TYPE_PROXY | PROXY_TYPE_DIRECT,
            server: "127.0.0.1:1400".into(),
            bypass: "<local>".into(),
            pac_url: String::new(),
        };
        let r = restore_target(Some(&b), 1400);
        assert_eq!(r.flags & PROXY_TYPE_PROXY, 0);
        assert_ne!(r.flags & PROXY_TYPE_DIRECT, 0);
        assert_eq!(r.bypass, "<local>");
    }

    #[test]
    fn port_prefix_not_confused_and_other_protocols_kept() {
        let b1 = Conf {
            flags: PROXY_TYPE_PROXY,
            server: "127.0.0.1:14000".into(),
            ..Conf::default()
        };
        assert_eq!(restore_target(Some(&b1), 1400), b1);

        let b2 = Conf {
            flags: PROXY_TYPE_PROXY,
            server: "http=127.0.0.1:1400;https=10.0.0.1:8080".into(),
            ..Conf::default()
        };
        let r2 = restore_target(Some(&b2), 1400);
        assert_eq!(r2.flags, PROXY_TYPE_PROXY);
        assert_eq!(r2.server, "https=10.0.0.1:8080");
    }

    #[test]
    fn foreign_manual_kept_and_no_backup_is_direct() {
        let b = Conf { flags: PROXY_TYPE_PROXY, server: "10.0.0.1:8080".into(), ..Conf::default() };
        assert_eq!(restore_target(Some(&b), 1400), b);
        assert_eq!(restore_target(None, 1400).flags, PROXY_TYPE_DIRECT);
        assert_eq!(restore_target(None, 1400).pac_url, "");
    }
}
