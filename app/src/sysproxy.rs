//! Системный прокси Windows через WinINET: автонастройка (PAC) на локальный сервер Hop.
//! Меняет только настройку по умолчанию (LAN) текущего пользователя.

use std::ffi::{OsString, c_void};
use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
use windows::Win32::Networking::WinInet::*;
use windows::core::PWSTR;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE};
use winreg::types::ToRegValue;

use hop_core::CorePaths;
use hop_core::applog::log;
use hop_core::pac::{PORT_PAC, pac_url};
use hop_core::settings::{Settings, write_atomic};

const BACKUP_NAME: &str = "sysproxy-backup.json";
const RECOVERY_SWITCH: &str = "--recover-proxy-on-boot";
const RUN_ONCE_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_ONCE_NAME: &str = "Hop.SysProxyRecovery";
const HOP_PROXY_FLAGS: u32 = PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL;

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

fn list(opts: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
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
    let mut opts = options();
    opts[0].Value.dwValue = c.flags;
    opts[1].Value.pszValue = PWSTR(server.as_mut_ptr());
    opts[2].Value.pszValue = PWSTR(bypass.as_mut_ptr());
    opts[3].Value.pszValue = PWSTR(pac.as_mut_ptr());
    write_options(&mut opts)
}

fn write_pac_only(c: &Conf) -> Result<()> {
    let mut pac = wide(&c.pac_url);
    let [mut flags, _, _, mut url] = options();
    flags.Value.dwValue = c.flags;
    url.Value.pszValue = PWSTR(pac.as_mut_ptr());
    write_options(&mut [flags, url])
}

fn write_options(opts: &mut [INTERNET_PER_CONN_OPTIONW]) -> Result<()> {
    let l = list(opts);
    unsafe {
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

fn backup_path(paths: &CorePaths) -> PathBuf {
    paths.config().join(BACKUP_NAME)
}

fn recovery_command(exe: &Path, backup: &Path) -> Result<OsString> {
    for path in [exe, backup] {
        if !path.is_absolute() || path.as_os_str().encode_wide().any(|ch| ch == 0 || ch == 34) {
            bail!("недопустимый путь в команде восстановления Hop");
        }
    }
    let mut command = OsString::from("\"");
    command.push(exe);
    command.push(format!("\" {RECOVERY_SWITCH} \""));
    command.push(backup);
    command.push("\"");
    if command.encode_wide().count() > 260 {
        bail!("команда восстановления Hop превышает лимит RunOnce");
    }
    Ok(command)
}

fn set_recovery_guard(backup: &Path, arm: bool) -> Result<()> {
    let command = recovery_command(&std::env::current_exe()?, &std::path::absolute(backup)?)?;
    let command = command.to_reg_value();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let access = KEY_QUERY_VALUE | KEY_SET_VALUE;
    let key = if arm {
        hkcu.create_subkey_with_flags(RUN_ONCE_KEY, access)?.0
    } else {
        match hkcu.open_subkey_with_flags(RUN_ONCE_KEY, access) {
            Ok(key) => key,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    };
    match key.get_raw_value(RUN_ONCE_NAME) {
        Ok(existing) if existing == command => {
            if !arm {
                key.delete_value(RUN_ONCE_NAME)?;
            }
        }
        Ok(_) if arm => bail!("запись RunOnce для восстановления Hop уже занята"),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if arm {
                key.set_raw_value(RUN_ONCE_NAME, &command)?;
            }
        }
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    Ok(())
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
    let st = Settings::load(&paths.settings());
    write(&Conf {
        flags: HOP_PROXY_FLAGS,
        server: String::new(),
        bypass: cur.bypass,
        pac_url: pac_url(st.proxy_all_google || st.antigravity_magicdns).to_string(),
    })?;
    if let Err(e) = set_recovery_guard(&bp, true) {
        log(format!("системный прокси: не удалось включить восстановление RunOnce ({e})"));
    }
    Ok(())
}

fn read_backup(path: &Path) -> Option<Conf> {
    match fs::read_to_string(path) {
        Ok(contents) => match serde_json::from_str(&contents) {
            Ok(backup) => Some(backup),
            Err(e) => {
                log(format!("системный прокси: повреждён backup ({e})"));
                None
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => {
            log(format!("системный прокси: не прочитан backup ({e})"));
            None
        }
    }
}

pub fn restore(paths: &CorePaths, main_port: u16) -> Result<()> {
    let bp = backup_path(paths);
    if is_applied() {
        let backup = read_backup(&bp);
        write(&restore_target(backup.as_ref(), main_port))?;
        if backup.is_some() {
            let _ = fs::remove_file(&bp);
        }
        if let Err(e) = set_recovery_guard(&bp, false) {
            log(format!("системный прокси: не удалось снять восстановление RunOnce ({e})"));
        }
    }
    Ok(())
}

fn boot_target(current: &Conf, backup: Option<&Conf>, main_port: u16) -> Option<(Conf, bool)> {
    if !applied(current) {
        return None;
    }
    if let Some(backup) = backup
        && !applied(backup)
        && current.flags == HOP_PROXY_FLAGS
        && current.server.is_empty()
        && current.bypass == backup.bypass
    {
        return Some((restore_target(Some(backup), main_port), true));
    }
    // При отсутствии подходящей копии удаляем только собственный PAC.
    let mut target = current.clone();
    target.flags &= !PROXY_TYPE_AUTO_PROXY_URL;
    if target.flags == 0 {
        target.flags = PROXY_TYPE_DIRECT;
    }
    target.pac_url.clear();
    Some((target, false))
}

fn pac_listener_absent() -> Result<bool> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, PORT_PAC));
    match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Ok(true),
        Err(e) => Err(e).context("не удалось проверить локальный PAC-сервер"),
    }
}

/// Вызывать для команды RunOnce после захвата single_instance и до запуска ядра Hop.
pub fn recover_on_boot() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let Some(switch) = args.next() else {
        bail!("отсутствует переключатель восстановления системного прокси");
    };
    let bp = args.next().map(PathBuf::from).context("отсутствует путь к backup системного прокси")?;
    if switch != RECOVERY_SWITCH
        || args.next().is_some()
        || !bp.is_absolute()
        || bp.file_name().and_then(|name| name.to_str()) != Some(BACKUP_NAME)
    {
        bail!("недопустимые параметры восстановления системного прокси");
    }
    let current = read()?;
    if !applied(&current) || !pac_listener_absent()? {
        return Ok(());
    }
    let backup = read_backup(&bp);
    let main_port = Settings::load(&bp.with_file_name("settings.json")).main_port;
    if let Some((target, used_backup)) = boot_target(&current, backup.as_ref(), main_port)
        && read()? == current
    {
        if used_backup {
            write(&target)?;
            let _ = fs::remove_file(&bp);
        } else {
            write_pac_only(&target)?;
        }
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

    #[test]
    fn boot_ignores_foreign_or_inactive_pac() {
        let mut current = Conf {
            flags: HOP_PROXY_FLAGS,
            pac_url: "http://127.0.0.1:1403/other.pac".into(),
            ..Conf::default()
        };
        assert_eq!(boot_target(&current, None, 1400), None);
        current.pac_url = pac_url(false).into();
        current.flags = PROXY_TYPE_DIRECT;
        assert_eq!(boot_target(&current, None, 1400), None);
    }

    #[test]
    fn boot_restores_previous_proxy_for_both_hop_pac_variants() {
        let backup = Conf {
            flags: PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_PROXY,
            server: "http=127.0.0.1:1400;https=10.0.0.1:8080".into(),
            bypass: "<local>".into(),
            pac_url: "https://example.test/proxy.pac".into(),
        };
        for all_google in [false, true] {
            let current = Conf {
                flags: HOP_PROXY_FLAGS,
                bypass: backup.bypass.clone(),
                pac_url: pac_url(all_google).into(),
                ..Conf::default()
            };
            let (target, used_backup) = boot_target(&current, Some(&backup), 1400).unwrap();
            assert!(used_backup);
            assert_eq!(target.flags, backup.flags);
            assert_eq!(target.server, "https=10.0.0.1:8080");
            assert_eq!(target.bypass, backup.bypass);
            assert_eq!(target.pac_url, backup.pac_url);
        }
    }

    #[test]
    fn boot_removes_only_hop_pac_when_backup_is_missing_or_state_changed() {
        let current = Conf {
            flags: PROXY_TYPE_PROXY | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT,
            server: "10.0.0.1:8080".into(),
            bypass: "example.test".into(),
            pac_url: pac_url(true).into(),
        };
        let backup = Conf { flags: PROXY_TYPE_DIRECT, ..Conf::default() };
        for backup in [None, Some(&backup), Some(&current)] {
            let (target, used_backup) = boot_target(&current, backup, 1400).unwrap();
            assert!(!used_backup);
            assert_eq!(target.flags, PROXY_TYPE_PROXY | PROXY_TYPE_AUTO_DETECT);
            assert_eq!(target.server, current.server);
            assert_eq!(target.bypass, current.bypass);
            assert!(target.pac_url.is_empty());
        }
        let current = Conf {
            flags: PROXY_TYPE_AUTO_PROXY_URL,
            pac_url: pac_url(false).into(),
            ..Conf::default()
        };
        assert_eq!(boot_target(&current, None, 1400), Some((backup, false)));
    }

    #[test]
    fn recovery_command_quotes_both_paths_and_rejects_long_commands() {
        let exe = Path::new(r"C:\Program Files\Hop\Hop.exe");
        let backup = Path::new(r"C:\Hop Data\config\sysproxy-backup.json");
        let command = recovery_command(exe, backup).unwrap();
        assert_eq!(
            command,
            r#""C:\Program Files\Hop\Hop.exe" --recover-proxy-on-boot "C:\Hop Data\config\sysproxy-backup.json""#
        );
        assert!(recovery_command(exe, Path::new(BACKUP_NAME)).is_err());
        assert!(recovery_command(exe, &Path::new(r"C:\").join("a".repeat(260))).is_err());
    }
}
