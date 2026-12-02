//! config/settings.json и config/servers.json.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ExitSetting {
    #[default]
    Auto,
    Own,
    #[serde(rename = "own_udp")]
    OwnUdp,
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
    /// Дополнительные пользовательские домены (суффиксы), направляемые через прокси.
    pub custom_domains: Vec<String>,
    /// Какие сервисы проверять для статуса выхода.
    pub check_targets: CheckTargets,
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
            custom_domains: Vec::new(),
            check_targets: CheckTargets::default(),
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
}

impl Servers {
    pub fn is_empty(&self) -> bool {
        self.own.is_none() && self.own_udp.is_none()
    }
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
        if matches!(port, PORT_CLASH | PORT_PAC | 1411 | 1413) {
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

fn clean_domain(raw: &str) -> Result<String> {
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

/// Атомарная запись: временный файл + rename.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    fs::write(&tmp, data).with_context(|| format!("запись {}", path.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("замена {}", path.display()))?;
    Ok(())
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
    fn defaults_and_partial_json() {
        let s: Settings = serde_json::from_str(r#"{"exit":"own","check_interval_sec":30}"#).unwrap();
        assert!(s.system_proxy);
        assert_eq!(s.exit, ExitSetting::Own);
        assert_eq!(s.main_port, 1400);
        assert_eq!(s.antigravity_port, 1414);
        assert!(s.custom_domains.is_empty());
        assert_eq!(s.check_targets, CheckTargets::default());
        assert_eq!(s.presets, DomainPresets::default());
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
    }
}
