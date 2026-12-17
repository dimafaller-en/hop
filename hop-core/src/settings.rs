//! config/settings.json и config/servers.json.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::pac::PORT_PAC;
use crate::singbox_config::{DEFAULT_ANTIGRAVITY_PORT, DEFAULT_MAIN_PORT, PORT_CLASH};

pub const PRESET_GEMINI: &[&str] = &[
    "gemini.google.com",
    "aistudio.google.com",
    "makersuite.google.com",
    "generativelanguage.googleapis.com",
    "alkalimakersuite-pa.clients6.google.com",
];
pub const PRESET_DEV_AI: &[&str] = &[
    "cursor.sh",
    "cursor.com",
    "cursor-cdn.com",
    "copilot.github.com",
    "githubcopilot.com",
    "copilot-proxy.githubusercontent.com",
];
pub const PRESET_DESIGN: &[&str] = &["figma.com", "notion.so", "notion.site", "notion.com"];
pub const DEFAULT_ADS_ALLOW: &[&str] = &[
    "metrika.yandex.ru",
    "analytics.google.com",
    "ads.vk.com",
    "ads.yandex.ru",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ExitSetting {
    #[default]
    Auto,
    Own,
    #[serde(rename = "own_udp")]
    OwnUdp,
    #[serde(rename = "proxy")]
    Proxy,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainPresets {
    pub gemini: bool,
    pub dev_ai: bool,
    pub design: bool,
}

impl DomainPresets {
    pub fn domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.gemini {
            out.extend(PRESET_GEMINI.iter().map(|s| (*s).to_string()));
        }
        if self.dev_ai {
            out.extend(PRESET_DEV_AI.iter().map(|s| (*s).to_string()));
        }
        if self.design {
            out.extend(PRESET_DESIGN.iter().map(|s| (*s).to_string()));
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CheckTargets {
    pub anthropic: bool,
    pub openai: bool,
    pub antigravity: bool,
}

impl Default for CheckTargets {
    fn default() -> Self {
        CheckTargets {
            anthropic: true,
            openai: true,
            antigravity: true,
        }
    }
}

impl CheckTargets {
    pub fn any(&self) -> bool {
        self.anthropic || self.openai || self.antigravity
    }

    pub fn normalized(self) -> Self {
        if self.any() { self } else { Self::default() }
    }
}


/// Smart DNS uses the selected relay for both the DoH query and the TLS connection.
/// Keep only the provider choice: MagicDNS gateway IPs come from live DNS answers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmartDns {
    pub enabled: bool,
    pub custom_url: Option<String>,
    pub google: bool,
    pub openai: bool,
    pub claude: bool,
}

impl std::fmt::Debug for SmartDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmartDns")
            .field("enabled", &self.enabled)
            .field("custom", &self.custom_url.is_some())
            .field("google", &self.google)
            .field("openai", &self.openai)
            .field("claude", &self.claude)
            .finish()
    }
}

impl Default for SmartDns {
    fn default() -> Self {
        Self { enabled: false, custom_url: None, google: true, openai: false, claude: false }
    }
}

impl SmartDns {
    pub fn active_google(&self) -> bool {
        self.enabled && self.google
    }

    pub fn url(&self) -> &str {
        self.custom_url.as_deref().unwrap_or("https://dns.magicdns.ru/dns-query")
    }

    /// Use the same URL in the relay health check and in sing-box. Never echo it
    /// in errors: a provider may encode an account identifier in the path.
    pub fn endpoint(&self) -> Result<url::Url> {
        let raw = self.url();
        let invalid = || anyhow::anyhow!(
            "Укажите HTTPS-адрес Smart DNS с путём, например https://dns.example.org/dns-query. Уберите логин, пароль, параметры и фрагмент."
        );
        if raw.len() > 2048 || raw.contains('\\') || raw.chars().any(|c| c.is_control() || c.is_whitespace())
            || !raw.starts_with("https://") || !raw.is_ascii()
        {
            return Err(invalid());
        }
        let (authority, path) = raw[8..].split_once('/').ok_or_else(invalid)?;
        let url = url::Url::parse(raw).map_err(|_| invalid())?;
        if authority.is_empty() || authority.contains('@') || !url.has_host() || url.port() == Some(0) || url.path() == "/"
            || url.query().is_some() || url.fragment().is_some()
            || !url.username().is_empty() || url.password().is_some()
            || url.path().strip_prefix('/') != Some(path)
        {
            return Err(invalid());
        }
        Ok(url)
    }

    pub fn validate(&self) -> Result<()> {
        if self.enabled && !(self.google || self.openai || self.claude) {
            bail!("Выберите хотя бы один сервис для Smart DNS");
        }
        self.endpoint()?;
        Ok(())
    }
}

// Local builds before Smart DNS stored just antigravity_magicdns: true/false.
fn read_smart_dns<'de, D: serde::Deserializer<'de>>(d: D) -> Result<SmartDns, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value { Options(SmartDns), Legacy(bool) }
    Ok(match Value::deserialize(d)? {
        Value::Options(options) => options,
        Value::Legacy(enabled) => SmartDns { enabled, ..Default::default() },
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub exit: ExitSetting,
    pub check_interval_sec: u64,
    pub system_proxy: bool,
    /// Основной локальный HTTP/SOCKS прокси (по умолчанию 1400).
    pub main_port: u16,
    /// Отдельный порт для Google Antigravity IDE/CLI (по умолчанию 1414).
    pub antigravity_port: u16,
    /// Быстрые пресеты доменов.
    pub presets: DomainPresets,
    /// Направлять все известные домены Google через Hop.
    pub proxy_all_google: bool,
    #[serde(alias = "antigravity_magicdns", deserialize_with = "read_smart_dns")]
    pub smart_dns: SmartDns,
    /// Дополнительные пользовательские домены (суффиксы), направляемые через прокси.
    pub custom_domains: Vec<String>,
    /// Какие сервисы проверять для статуса выхода.
    pub check_targets: CheckTargets,
    /// Блокировка рекламы через DNS Hop (по умолчанию выключена).
    pub ads_block: bool,
    /// Исключения из блокировки рекламы (суффиксы доменов).
    pub ads_allow: Vec<String>,
    /// Пользовательский DoH-сервер (если пусто/None — DoH Яндекса).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_server: Option<String>,
    /// Bootstrap IP для DoH-сервера (если пусто/None — 77.88.8.8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_bootstrap: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            exit: ExitSetting::Auto,
            check_interval_sec: 60,
            system_proxy: true,
            main_port: DEFAULT_MAIN_PORT,
            antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
            presets: DomainPresets::default(),
            proxy_all_google: false,
            smart_dns: SmartDns::default(),
            custom_domains: Vec::new(),
            check_targets: CheckTargets::default(),
            ads_block: false,
            ads_allow: DEFAULT_ADS_ALLOW.iter().map(|s| (*s).to_string()).collect(),
            dns_server: None,
            dns_bootstrap: None,
        }
    }
}

impl Settings {
    /// Объединённый дедуплицированный список доменов из пресетов и пользовательского поля.
    pub fn effective_domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for d in self.presets.domains().into_iter().chain(self.custom_domains.iter().cloned()) {
            if seen.insert(d.clone()) {
                out.push(d);
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OwnServer {
    pub link: String,
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Servers {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<OwnServer>,
    /// UDP-сервер: Hysteria2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_udp: Option<OwnServer>,
    /// Внешний прокси (HTTP / HTTPS / SOCKS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<OwnServer>,
    /// Локальный резерв для «Авто». Используется только вместе с основными серверами.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<OwnServer>,
}

impl Servers {
    pub fn is_empty(&self) -> bool {
        self.own.is_none() && self.own_udp.is_none() && self.proxy.is_none()
    }
}

pub fn validate_smart_dns(smart_dns: &SmartDns, has_relay: bool) -> Result<()> {
    smart_dns.validate()?;
    if smart_dns.enabled && !has_relay {
        bail!("Для Smart DNS нужен свой сервер UDP или TCP");
    }
    Ok(())
}

/// Проверка пользовательских портов на диапазон и конфликты со служебными портами Hop.
pub fn validate_ports(main_port: u16, antigravity_port: u16) -> Result<()> {
    for (label, port) in [
        ("Основной порт", main_port),
        ("Порт Antigravity", antigravity_port),
    ] {
        if port < 1024 {
            bail!("{label} должен быть от 1024 до 65535");
        }
        if matches!(port, PORT_CLASH | PORT_PAC | 1411 | 1412 | 1413) {
            bail!("{label} ({port}) занят служебным портом Hop");
        }
    }
    if main_port == antigravity_port {
        bail!("Основной порт и порт Antigravity не должны совпадать");
    }
    Ok(())
}

/// Разбор и нормализация пользовательских доменов (по одному на строку, либо через запятую/точку с запятой).
pub fn parse_custom_domains(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for part in line.split([',', ';']) {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            let d = clean_domain(token)?;
            if seen.insert(d.clone()) {
                out.push(d);
            }
        }
    }
    Ok(out)
}

pub(crate) fn normalize_domains(domains: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in domains {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        let d = clean_domain(token)?;
        if seen.insert(d.clone()) {
            out.push(d);
        }
    }
    Ok(out)
}

pub(crate) fn clean_domain(raw: &str) -> Result<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if s.contains('@') {
        bail!("некорректный домен: «{raw}»");
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    while let Some(rest) = s.strip_prefix("*.") {
        s = rest.to_string();
    }
    s = s.trim_matches('.').to_string();

    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        bail!("некорректный домен: «{raw}»");
    }
    for label in s.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            bail!("некорректный домен: «{raw}»");
        }
    }
    Ok(s)
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Атомарная запись: уникальный временный файл (`create_new`) + rename.
/// На Unix ограничивает права временного файла режимом `0600` (конфиги содержат секреты).
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        create_private_dir_all(dir)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp_path = Path::new(&tmp);
    write_private_tmp(tmp_path, data).with_context(|| format!("запись {}", path.display()))?;
    if let Err(e) = fs::rename(tmp_path, path) {
        let _ = fs::remove_file(tmp_path);
        return Err(e).with_context(|| format!("замена {}", path.display()));
    }
    Ok(())
}

pub(crate) fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

pub(crate) fn ensure_private_hop_dir(dir: &Path) -> std::io::Result<()> {
    create_private_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private_tmp(tmp: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(tmp)?;
    let res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(data)
    })();
    if res.is_err() {
        drop(f);
        let _ = fs::remove_file(tmp);
    }
    res
}

fn load_json<T: for<'a> Deserialize<'a> + Default>(path: &Path) -> T {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

impl Settings {
    pub fn load(path: &Path) -> Settings {
        let mut s: Settings = load_json(path);
        if validate_ports(s.main_port, s.antigravity_port).is_err() {
            s.main_port = DEFAULT_MAIN_PORT;
            s.antigravity_port = DEFAULT_ANTIGRAVITY_PORT;
        }
        s.custom_domains = s
            .custom_domains
            .iter()
            .filter_map(|d| clean_domain(d).ok())
            .collect();
        s.ads_allow = s
            .ads_allow
            .iter()
            .filter_map(|d| clean_domain(d).ok())
            .collect();
        s.dns_server = s
            .dns_server
            .and_then(|v| {
                let t = v.trim();
                (!t.is_empty()).then(|| t.to_string())
            });
        s.dns_bootstrap = s
            .dns_bootstrap
            .and_then(|v| {
                let t = v.trim();
                (!t.is_empty()).then(|| t.to_string())
            });
        s.check_targets = s.check_targets.normalized();
        s
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_atomic(path, serde_json::to_string_pretty(self)?.as_bytes())
    }
}

impl Servers {
    pub fn load(path: &Path) -> Servers {
        load_json(path)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_atomic(path, serde_json::to_string_pretty(self)?.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_magicdns_migrates_to_google_only() {
        let settings: Settings = serde_json::from_str(r#"{"antigravity_magicdns":true}"#).unwrap();
        assert!(settings.smart_dns.active_google());
        assert!(!settings.smart_dns.claude && !settings.smart_dns.openai);
        assert_eq!(settings.smart_dns.url(), "https://dns.magicdns.ru/dns-query");
        let json = serde_json::to_string(&settings).unwrap();
        assert!(!json.contains("antigravity_magicdns"));
        assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), settings);
    }

    #[test]
    fn validate_smart_dns_url_and_selection() {
        let mut dns = SmartDns { enabled: true, google: false, ..Default::default() };
        assert!(dns.validate().is_err());
        dns.openai = true;
        for raw in [
            "", "http://example.net/query", "https://example.net:0/query",
            "https://example.net", "https:///example.net/query", "https://user@host/path",
            "https://host/path?token=secret", "https://host/path#tag", "https://host/../query",
            "https://host/a b", "file://host/path", "https://host/a\nb",
        ] {
            dns.custom_url = Some(raw.into());
            assert!(dns.validate().is_err(), "{raw}");
        }
        dns.custom_url = Some("https://dns.example.net:8443/user123/dns-query".into());
        assert_eq!(dns.endpoint().unwrap().port(), Some(8443));
        assert!(!format!("{dns:?}").contains("user123"));
    }

    #[test]
    fn defaults_and_partial_json() {
        let s: Settings = serde_json::from_str(r#"{"exit":"own","check_interval_sec":30}"#).unwrap();
        assert!(s.system_proxy);
        assert_eq!(s.exit, ExitSetting::Own);
        assert_eq!(s.main_port, 1400);
        assert_eq!(s.antigravity_port, 1414);
        assert!(s.custom_domains.is_empty());
        assert_eq!(s.check_targets, CheckTargets::default());
        assert_eq!(s.presets, DomainPresets::default());
        assert!(!s.ads_block);
        assert!(!s.smart_dns.enabled);
        assert_eq!(
            s.ads_allow,
            vec![
                "metrika.yandex.ru",
                "analytics.google.com",
                "ads.vk.com",
                "ads.yandex.ru",
            ]
        );
        assert_eq!(s.dns_server, None);
        assert_eq!(s.dns_bootstrap, None);

        let s_empty_allow: Settings = serde_json::from_str(r#"{"ads_allow":[]}"#).unwrap();
        assert!(s_empty_allow.ads_allow.is_empty());
    }

    #[test]
    fn presets_and_effective_domains() {
        let mut s = Settings::default();
        s.presets.gemini = true;
        s.presets.design = true;
        s.custom_domains = vec!["figma.com".into(), "example.org".into()];
        let eff = s.effective_domains();
        assert!(eff.contains(&"gemini.google.com".to_string()));
        assert!(eff.contains(&"figma.com".to_string()));
        assert!(eff.contains(&"example.org".to_string()));
        assert_eq!(eff.iter().filter(|d| d.as_str() == "figma.com").count(), 1);
    }

    #[test]
    fn custom_domains_parsing() {
        let list = parse_custom_domains(
            "# comment\nhttps://Cursor.sh/docs\n*.copilot.github.com, gemini.google.com\ncursor.sh\n",
        )
        .unwrap();
        assert_eq!(list, vec!["cursor.sh", "copilot.github.com", "gemini.google.com"]);
        assert!(parse_custom_domains("localhost").is_err());
        assert!(parse_custom_domains("bad domain.com").is_err());
        assert!(parse_custom_domains("-bad.com").is_err());
        assert!(parse_custom_domains("https://login.example:443@api.example/path").is_err());
    }

    #[test]
    fn port_validation() {
        assert!(validate_ports(1400, 1414).is_ok());
        assert!(validate_ports(80, 1414).is_err());
        assert!(validate_ports(1400, 1400).is_err());
        assert!(validate_ports(1402, 1414).is_err());
        assert!(validate_ports(1400, 1403).is_err());
        assert!(validate_ports(1412, 1414).is_err());
        assert!(validate_ports(1400, 1412).is_err());
    }

    #[test]
    fn proxy_setting_and_servers_serde() {
        let s: Settings = serde_json::from_str(r#"{"exit":"proxy"}"#).unwrap();
        assert_eq!(s.exit, ExitSetting::Proxy);
        assert_eq!(serde_json::to_string(&ExitSetting::Proxy).unwrap(), r#""proxy""#);

        let empty = Servers::default();
        assert!(empty.is_empty());

        let with_proxy = Servers {
            own: None,
            own_udp: None,
            fallback: None,
            proxy: Some(OwnServer {
                link: "http://127.0.0.1:7890".into(),
                name: "Clash".into(),
            }),
        };
        assert!(!with_proxy.is_empty());
        let json = serde_json::to_string(&with_proxy).unwrap();
        let decoded: Servers = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, with_proxy);
    }

    #[test]
    fn write_atomic_overwrites_and_cleans_temp_files() {
        let dir = std::env::temp_dir().join(format!("hop-atomic-clean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg_dir = dir.join("config");
        let target = cfg_dir.join("servers.json");

        write_atomic(&target, br#"{"v":1}"#).unwrap();
        write_atomic(&target, br#"{"v":2}"#).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"v":2}"#);
        let entries: Vec<_> = fs::read_dir(&cfg_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["servers.json"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_sets_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("hop-atomic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg_dir = dir.join("config");
        ensure_private_hop_dir(&cfg_dir).unwrap();
        let target = cfg_dir.join("servers.json");

        write_atomic(&target, br#"{"secret":true}"#).unwrap();
        let dir_mode = fs::metadata(&cfg_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }
}
