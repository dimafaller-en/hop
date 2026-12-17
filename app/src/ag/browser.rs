//! Режимы DoH и прокси из известных ключей. ProviderURL и шаблоны DoH не извлекаются.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use serde::Deserialize;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};

#[derive(Deserialize, Default)]
#[serde(default)]
struct BrowserState {
    dns_over_https: DnsPreferences,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DnsPreferences {
    mode: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ProxyPolicy {
    #[serde(rename = "ProxyMode")]
    mode: String,
}

pub(super) struct Observation {
    pub(super) browser: &'static str,
    pub(super) source: &'static str,
    pub(super) text: &'static str,
    pub(super) can_bypass: bool,
}

const CHROMIUM: &[(&str, &str, &str)] = &[
    (
        "Chrome",
        r"Software\Policies\Google\Chrome",
        r"Google\Chrome\User Data\Local State",
    ),
    (
        "Edge",
        r"Software\Policies\Microsoft\Edge",
        r"Microsoft\Edge\User Data\Local State",
    ),
    (
        "Brave",
        r"Software\Policies\BraveSoftware\Brave",
        r"BraveSoftware\Brave-Browser\User Data\Local State",
    ),
    (
        "Chromium",
        r"Software\Policies\Chromium",
        r"Chromium\User Data\Local State",
    ),
];

pub(super) fn read() -> Vec<Observation> {
    let mut found = Vec::new();
    let local = std::env::var_os("LOCALAPPDATA");
    for &(name, key, path) in CHROMIUM {
        for (root, scope) in [
            (HKEY_LOCAL_MACHINE, "политика компьютера"),
            (HKEY_CURRENT_USER, "политика пользователя"),
        ] {
            let Ok(key) = RegKey::predef(root).open_subkey_with_flags(key, KEY_READ) else {
                continue;
            };
            if let Ok(mode) = key.get_value::<String, _>("DnsOverHttpsMode") {
                found.push(dns_observation(name, scope, &mode));
            }
            let proxy = key
                .get_value::<String, _>("ProxySettings")
                .ok()
                .and_then(|raw| serde_json::from_str::<ProxyPolicy>(&raw).ok())
                .map(|policy| policy.mode)
                .filter(|mode| !mode.is_empty())
                .or_else(|| key.get_value::<String, _>("ProxyMode").ok());
            if let Some(mode) = proxy {
                found.push(proxy_observation(name, scope, &mode));
            }
        }
        if let Some(root) = &local
            && let Some(mode) = chromium_dns_mode(&Path::new(root).join(path))
        {
            found.push(dns_observation(name, "сохранённая настройка", &mode));
        }
    }
    for (root, scope) in [
        (HKEY_LOCAL_MACHINE, "политика компьютера"),
        (HKEY_CURRENT_USER, "политика пользователя"),
    ] {
        let Ok(key) = RegKey::predef(root)
            .open_subkey_with_flags(r"Software\Policies\Mozilla\Firefox\DNSOverHTTPS", KEY_READ)
        else {
            continue;
        };
        let Ok(enabled) = key.get_value::<u32, _>("Enabled") else {
            continue;
        };
        let mode = match (enabled, key.get_value::<u32, _>("Fallback").ok()) {
            (0, _) => "off",
            (1, Some(0)) => "secure",
            (1, Some(1)) => "automatic",
            (1, _) => "on",
            _ => "",
        };
        found.push(dns_observation("Firefox", scope, mode));
    }
    found
}

pub(super) fn windows_has_dns_policy() -> bool {
    [
        r"Software\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
    ]
    .iter()
    .any(|path| {
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(path, KEY_READ)
            .is_ok_and(|key| key.enum_keys().next().is_some_and(|result| result.is_ok()))
    })
}

fn chromium_dns_mode(path: &Path) -> Option<String> {
    // В структуру загружается только режим. Остальные поля JSON отбрасываются
    // десериализатором. Не открываем профили, хранилища логинов и историю.
    const LIMIT: u64 = 2 * 1024 * 1024;
    let file = File::open(path).ok()?;
    if file.metadata().ok()?.len() > LIMIT {
        return None;
    }
    let state: BrowserState = serde_json::from_reader(BufReader::new(file.take(LIMIT))).ok()?;
    (!state.dns_over_https.mode.is_empty()).then_some(state.dns_over_https.mode)
}

fn dns_observation(browser: &'static str, source: &'static str, mode: &str) -> Observation {
    let (text, can_bypass) = match mode {
        "secure" => ("DoH без перехода на обычный DNS", true),
        "automatic" => ("DoH с возможным переходом на обычный DNS", true),
        "on" => ("DoH включён, режим резерва не указан", true),
        "off" => ("DoH выключен", false),
        _ => ("неизвестный режим DoH", false),
    };
    Observation {
        browser,
        source,
        text,
        can_bypass,
    }
}

fn proxy_observation(browser: &'static str, source: &'static str, mode: &str) -> Observation {
    let (text, can_bypass) = match mode {
        "system" => ("использовать системный прокси", false),
        "direct" => ("открывать соединения напрямую", true),
        "auto_detect" => ("определять прокси автоматически", true),
        "fixed_servers" => ("использовать прокси из политики", true),
        "pac_script" => ("использовать PAC из политики", true),
        _ => ("неизвестный режим прокси", false),
    };
    Observation {
        browser,
        source,
        text,
        can_bypass,
    }
}
