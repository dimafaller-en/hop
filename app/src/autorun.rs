//! Автозапуск: HKCU\Software\Microsoft\Windows\CurrentVersion\Run, значение «Hop».

use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE};

const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const NAME: &str = "Hop";

fn exe_value() -> std::io::Result<String> {
    Ok(format!("\"{}\"", std::env::current_exe()?.display()))
}

pub fn is_enabled() -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(KEY, KEY_READ)
        .and_then(|k| k.get_value::<String, _>(NAME))
        .is_ok()
}

pub fn points_here() -> bool {
    let Ok(want) = exe_value() else { return false };
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(KEY, KEY_READ)
        .and_then(|k| k.get_value::<String, _>(NAME))
        .is_ok_and(|cur| cur == want)
}

pub fn set(on: bool) -> std::io::Result<()> {
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey_with_flags(KEY, KEY_SET_VALUE)?
        .0;
    if on {
        key.set_value(NAME, &exe_value()?)
    } else {
        delete(&key, NAME).map(|_| ())
    }
}

/// true, если значение было.
fn delete(key: &RegKey, name: &str) -> std::io::Result<bool> {
    match key.delete_value(name) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        r => r.map(|_| true),
    }
}

/// Если автозапуск уже включён, но Hop перенесли в другую папку — обновить путь к exe.
pub fn sync_path() {
    let _ = try_sync_path();
}

fn try_sync_path() -> std::io::Result<()> {
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(KEY, KEY_READ | KEY_SET_VALUE)?;
    let want = exe_value()?;
    let cur = key.get_value::<String, _>(NAME).ok();
    if cur.as_deref().is_some_and(|c| c != want) {
        key.set_value(NAME, &want)?;
    }
    Ok(())
}
