//! Экспорт и импорт переносимых профилей настроек Hop (`.hop`).

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use chrono::Local;
use serde::{Deserialize, Serialize};

use crate::hy2;
use crate::proxy_link::ProxyLink;
use crate::settings::{
    Servers, Settings, normalize_domains, validate_ports, write_atomic,
};
use crate::trojan::TcpLink;

pub const PROFILE_FORMAT: &str = "hop-config";
pub const PROFILE_VERSION: u32 = 2;
pub const PROFILE_EXTENSION: &str = "hop";
const MAX_PROFILE_BYTES: u64 = 2 * 1024 * 1024;

/// Переносимый профиль Hop в формате JSON (`.hop`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HopProfile {
    pub format: String,
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_at: Option<String>,
    pub settings: Settings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servers: Option<Servers>,
}

/// Результат импорта профиля `.hop`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOutcome {
    pub servers_imported: bool,
    pub has_any_server: bool,
}

impl HopProfile {
    /// Сформировать профиль из текущих настроек и (опционально) серверов.
    pub fn new(mut settings: Settings, servers: Option<Servers>) -> Self {
        settings.custom_domains = normalize_domains(&settings.custom_domains).unwrap_or_default();
        settings.ads_allow = normalize_domains(&settings.ads_allow).unwrap_or_default();
        settings.check_targets = settings.check_targets.normalized();
        Self {
            format: PROFILE_FORMAT.to_string(),
            version: PROFILE_VERSION,
            exported_at: Some(Local::now().to_rfc3339()),
            settings,
            // Резерв привязан к этому устройству и не виден в форме экспорта.
            servers: servers.map(|s| Servers { fallback: None, ..s }),
        }
    }

    /// Разобрать и провалидировать JSON-содержимое файла `.hop`.
    pub fn from_json_str(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("Файл профиля .hop пуст");
        }
        if trimmed.len() as u64 > MAX_PROFILE_BYTES {
            bail!("Файл профиля .hop слишком большой (лимит 2 МБ)");
        }
        let mut profile: HopProfile = serde_json::from_str(trimmed)
            .context("Файл не является корректным профилем .hop (ошибка JSON)")?;
        if profile.format != PROFILE_FORMAT {
            bail!(
                "Неподдерживаемый формат файла: «{}» (ожидался «{PROFILE_FORMAT}»)",
                profile.format
            );
        }
        if profile.version == 0 || profile.version > PROFILE_VERSION {
            bail!(
                "Версия профиля {} не поддерживается этой версией Hop (максимум {PROFILE_VERSION})",
                profile.version
            );
        }

        if profile.version == 1 && profile.settings.smart_dns.enabled {
            bail!("Профиль .hop первой версии не поддерживает активный Smart DNS");
        }
        profile.settings.smart_dns.validate()?;
        validate_ports(profile.settings.main_port, profile.settings.antigravity_port)?;
        if !profile.settings.check_targets.any() {
            bail!("В профиле отключены все сервисы проверки (Anthropic, OpenAI, Antigravity)");
        }
        profile.settings.custom_domains = normalize_domains(&profile.settings.custom_domains)
            .context("Некорректные домены в профиле")?;
        profile.settings.ads_allow = normalize_domains(&profile.settings.ads_allow)
            .context("Некорректные исключения рекламы в профиле")?;

        if let Some(ref mut srvs) = profile.servers {
            srvs.fallback = None;
            if let Some(ref mut own) = srvs.own {
                let link = own.link.trim();
                if link.is_empty() {
                    srvs.own = None;
                } else {
                    let parsed = TcpLink::parse(link).context("Некорректная TCP-ссылка в профиле")?;
                    own.link = link.to_string();
                    if own.name.trim().is_empty() {
                        own.name = parsed.display_name();
                    }
                }
            }
            if let Some(ref mut udp) = srvs.own_udp {
                let link = udp.link.trim();
                if link.is_empty() {
                    srvs.own_udp = None;
                } else {
                    let parsed = hy2::parse(link).context("Некорректная UDP-ссылка в профиле")?;
                    udp.link = link.to_string();
                    if udp.name.trim().is_empty() {
                        udp.name = parsed.display_name();
                    }
                }
            }
            if let Some(ref mut proxy) = srvs.proxy {
                let link = proxy.link.trim();
                if link.is_empty() {
                    srvs.proxy = None;
                } else {
                    let parsed =
                        ProxyLink::parse(link).context("Некорректная ссылка прокси в профиле")?;
                    if parsed.conflicts_with_hop_ports(
                        profile.settings.main_port,
                        profile.settings.antigravity_port,
                        &[],
                    ) {
                        bail!(
                            "Внешний прокси в профиле указывает на локальный порт Hop ({})",
                            parsed.port
                        );
                    }
                    proxy.link = link.to_string();
                    if proxy.name.trim().is_empty() {
                        proxy.name = parsed.display_name();
                    }
                }
            }
        }

        Ok(profile)
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        let mut s = serde_json::to_string_pretty(self)?;
        s.push('\n');
        Ok(s)
    }

    pub fn write_to_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("не удалось создать каталог {}", parent.display()))?;
        }
        let json = self.to_json_pretty()?;
        write_atomic(path, json.as_bytes())
            .with_context(|| format!("не удалось записать профиль {}", path.display()))
    }

    pub fn read_from_file(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)
            .with_context(|| format!("не удалось открыть файл {}", path.display()))?;
        if !meta.is_file() {
            bail!("Указанный путь не является файлом: {}", path.display());
        }
        if meta.len() > MAX_PROFILE_BYTES {
            bail!("Файл профиля .hop слишком большой (лимит 2 МБ)");
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("не удалось прочитать файл {}", path.display()))?;
        Self::from_json_str(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{DomainPresets, ExitSetting, OwnServer};

    fn sample_settings() -> Settings {
        Settings {
            exit: ExitSetting::OwnUdp,
            proxy_all_google: true,
            main_port: 1500,
            antigravity_port: 1514,
            presets: DomainPresets {
                gemini: true,
                dev_ai: true,
                design: false,
            },
            custom_domains: vec!["cursor.sh".into(), "perplexity.ai".into()],
            ..Settings::default()
        }
    }

    fn sample_servers() -> Servers {
        Servers {
            own_udp: Some(OwnServer {
                link: "hysteria2://secret@udp.example.com:8443/?sni=www.bing.com&insecure=1".into(),
                name: "UDP".into(),
            }),
            own: Some(OwnServer {
                link: "vless://11111111-2222-3333-4444-555555555555@tcp.example.com:443?type=tcp&security=reality&pbk=pubkey123&sni=www.microsoft.com".into(),
                name: "TCP".into(),
            }),
            fallback: None,
            proxy: Some(OwnServer {
                link: "http://127.0.0.1:7890".into(),
                name: "Clash".into(),
            }),
        }
    }

    #[test]
    fn local_fallback_stays_out_of_portable_profiles() {
        let mut servers = sample_servers();
        servers.fallback = Some(OwnServer {
            link: "trojan://private-fallback@backup.example:443".into(),
            name: "Local only".into(),
        });
        let mut settings = sample_settings();
        settings.smart_dns.enabled = true;
        let profile = HopProfile::new(settings.clone(), Some(servers));
        assert!(profile.settings.smart_dns.active_google());
        assert!(HopProfile::new(settings, None).settings.smart_dns.active_google());
        let json = profile.to_json_pretty().unwrap();
        assert!(!json.contains("fallback"));
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value["servers"]["fallback"] = value["servers"]["own"].clone();
        let parsed = HopProfile::from_json_str(&value.to_string()).unwrap();
        assert!(parsed.servers.unwrap().fallback.is_none());
        value["settings"]["antigravity_magicdns"] = true.into();
        assert!(HopProfile::from_json_str(&value.to_string()).is_err());
    }

    #[test]
    fn roundtrip_with_and_without_servers() {
        let full = HopProfile::new(sample_settings(), Some(sample_servers()));
        let json = full.to_json_pretty().unwrap();
        let parsed = HopProfile::from_json_str(&json).unwrap();
        assert_eq!(parsed.format, PROFILE_FORMAT);
        assert_eq!(parsed.version, PROFILE_VERSION);
        assert!(parsed.servers.is_some());
        assert_eq!(parsed.settings.main_port, 1500);
        assert!(parsed.settings.proxy_all_google);
        assert_eq!(parsed.settings.antigravity_port, 1514);
        assert_eq!(parsed.settings.custom_domains, vec!["cursor.sh", "perplexity.ai"]);

        let no_srv = HopProfile::new(sample_settings(), None);
        let json_no = no_srv.to_json_pretty().unwrap();
        assert!(!json_no.contains("secret@"));
        let parsed_no = HopProfile::from_json_str(&json_no).unwrap();
        assert!(parsed_no.servers.is_none());
    }

    #[test]
    fn smart_dns_profile_roundtrip_and_legacy_import() {
        let legacy = r#"{"format":"hop-config","version":1,"settings":{"antigravity_magicdns":false}}"#;
        assert!(!HopProfile::from_json_str(legacy).unwrap().settings.smart_dns.enabled);
        assert!(HopProfile::from_json_str(&legacy.replace("false", "true")).is_err());
        let mut st = Settings::default();
        st.smart_dns.enabled = true;
        st.smart_dns.openai = true;
        st.smart_dns.claude = true;
        st.smart_dns.google = false;
        st.smart_dns.custom_url = Some("https://dns.example.net:8443/my-dns".into());
        let profile = HopProfile::new(st.clone(), None);
        let json = profile.to_json_pretty().unwrap();
        assert_eq!(HopProfile::from_json_str(&json).unwrap().settings, st);
        assert!(HopProfile::from_json_str(&json.replace("https:", "http:")).is_err());
        assert!(HopProfile::from_json_str(&json.replace("\"google\": false", "\"youtube\": true")).is_err());
    }

    #[test]
    fn rejects_invalid_format_version_and_ports() {
        assert!(HopProfile::from_json_str("").is_err());
        assert!(HopProfile::from_json_str("{}").is_err());

        let bad_fmt = r#"{"format":"other","version":1,"settings":{}}"#;
        assert!(HopProfile::from_json_str(bad_fmt).is_err());

        let bad_ver = r#"{"format":"hop-config","version":99,"settings":{}}"#;
        assert!(HopProfile::from_json_str(bad_ver).is_err());

        let mut st = sample_settings();
        st.main_port = 1402; // зарезервирован
        let bad_port = HopProfile::new(st, None).to_json_pretty().unwrap();
        assert!(HopProfile::from_json_str(&bad_port).is_err());
    }

    #[test]
    fn write_and_read_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!("hop-profile-test-{}", std::process::id()));
        let file = dir.join("backup.hop");
        let prof = HopProfile::new(sample_settings(), Some(sample_servers()));
        prof.write_to_file(&file).unwrap();
        let loaded = HopProfile::read_from_file(&file).unwrap();
        assert_eq!(loaded.settings, prof.settings);
        assert_eq!(loaded.servers, prof.servers);
        let _ = fs::remove_dir_all(&dir);
    }
}
