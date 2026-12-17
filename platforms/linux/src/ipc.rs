//! IPC-протокол (JSON-lines поверх Unix-сокета) между демоном `hop` и клиентами.

use hop_core::UserConfig;
use hop_core::proxy_link::DetectedProxy;
use hop_core::settings::{CheckTargets, DomainPresets, ExitSetting, SmartDns};
use hop_core::state::{ExitCheck, ExitKind, Notice, ProbeResult, ProcStatus, Snapshot, Verdict};
use hop_core::updater::UpdateInfo;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConfigDto {
    pub own_link: String,
    pub udp_link: String,
    pub proxy_link: String,
    pub presets: DomainPresets,
    #[serde(default)]
    pub proxy_all_google: bool,
    #[serde(default)]
    pub smart_dns: SmartDns,
    pub custom_domains: Vec<String>,
    pub ads_allow: Vec<String>,
    pub check_targets: CheckTargets,
    pub main_port: u16,
    pub antigravity_port: u16,
}

impl From<&UserConfig> for UserConfigDto {
    fn from(c: &UserConfig) -> Self {
        Self {
            own_link: c.own_link.clone(),
            udp_link: c.udp_link.clone(),
            proxy_link: c.proxy_link.clone(),
            presets: c.presets,
            proxy_all_google: c.proxy_all_google,
            smart_dns: c.smart_dns.clone(),
            custom_domains: c.custom_domains.clone(),
            ads_allow: c.ads_allow.clone(),
            check_targets: c.check_targets,
            main_port: c.main_port,
            antigravity_port: c.antigravity_port,
        }
    }
}

impl From<UserConfig> for UserConfigDto {
    fn from(c: UserConfig) -> Self {
        Self::from(&c)
    }
}

impl From<UserConfigDto> for UserConfig {
    fn from(d: UserConfigDto) -> Self {
        Self {
            own_link: d.own_link,
            udp_link: d.udp_link,
            proxy_link: d.proxy_link,
            presets: d.presets,
            proxy_all_google: d.proxy_all_google,
            smart_dns: d.smart_dns,
            custom_domains: d.custom_domains,
            ads_allow: d.ads_allow,
            check_targets: d.check_targets,
            main_port: d.main_port,
            antigravity_port: d.antigravity_port,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitKindDto {
    Own,
    OwnUdp,
    Fallback,
    Proxy,
}

impl From<ExitKind> for ExitKindDto {
    fn from(k: ExitKind) -> Self {
        match k {
            ExitKind::Own => Self::Own,
            ExitKind::OwnUdp => Self::OwnUdp,
            ExitKind::Fallback => Self::Fallback,
            ExitKind::Proxy => Self::Proxy,
        }
    }
}

impl From<ExitKindDto> for ExitKind {
    fn from(k: ExitKindDto) -> Self {
        match k {
            ExitKindDto::Own => Self::Own,
            ExitKindDto::OwnUdp => Self::OwnUdp,
            ExitKindDto::Fallback => Self::Fallback,
            ExitKindDto::Proxy => Self::Proxy,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "code", rename_all = "snake_case")]
pub enum VerdictDto {
    Allows,
    Blocked,
    Error(u16),
    NoConnection,
}

impl From<Verdict> for VerdictDto {
    fn from(v: Verdict) -> Self {
        match v {
            Verdict::Allows => Self::Allows,
            Verdict::Blocked => Self::Blocked,
            Verdict::Error(code) => Self::Error(code),
            Verdict::NoConnection => Self::NoConnection,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResultDto {
    pub verdict: VerdictDto,
    pub latency_ms: Option<u32>,
}

impl From<ProbeResult> for ProbeResultDto {
    fn from(p: ProbeResult) -> Self {
        Self {
            verdict: p.verdict.into(),
            latency_ms: p.latency_ms,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitCheckDto {
    pub anthropic: Option<ProbeResultDto>,
    pub openai: Option<ProbeResultDto>,
    pub antigravity: Option<ProbeResultDto>,
}

impl From<ExitCheck> for ExitCheckDto {
    fn from(c: ExitCheck) -> Self {
        Self {
            anthropic: c.anthropic.map(Into::into),
            openai: c.openai.map(Into::into),
            antigravity: c.antigravity.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcStatusDto {
    pub ready: bool,
    pub error: Option<String>,
}

impl From<&ProcStatus> for ProcStatusDto {
    fn from(p: &ProcStatus) -> Self {
        Self {
            ready: p.ready,
            error: p.error.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfoDto {
    pub version: String,
    pub tag: String,
    pub url: String,
}

impl From<&UpdateInfo> for UpdateInfoDto {
    fn from(u: &UpdateInfo) -> Self {
        Self {
            version: u.version.clone(),
            tag: u.tag.clone(),
            url: u.url.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDto {
    pub singbox: ProcStatusDto,
    pub setting: ExitSetting,
    pub targets: CheckTargets,
    pub own_name: Option<String>,
    pub own_udp_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_name: Option<String>,
    pub proxy_name: Option<String>,
    pub current: Option<ExitKindDto>,
    pub own_check: Option<ExitCheckDto>,
    pub own_udp_check: Option<ExitCheckDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_check: Option<ExitCheckDto>,
    pub proxy_check: Option<ExitCheckDto>,
    pub checked_at_hm: Option<String>,
    pub config_error: Option<String>,
    pub available_update: Option<UpdateInfoDto>,
    #[serde(default)]
    pub subscription_active: bool,
    #[serde(default)]
    pub subscription_healthy: Option<bool>,
}

impl From<&Snapshot> for SnapshotDto {
    fn from(s: &Snapshot) -> Self {
        Self {
            singbox: ProcStatusDto::from(&s.singbox),
            setting: s.setting,
            targets: s.targets,
            own_name: s.own_name.clone(),
            own_udp_name: s.own_udp_name.clone(),
            fallback_name: s.fallback_name.clone(),
            proxy_name: s.proxy_name.clone(),
            current: s.current.map(Into::into),
            own_check: s.own_check.map(Into::into),
            own_udp_check: s.own_udp_check.map(Into::into),
            fallback_check: s.fallback_check.map(Into::into),
            proxy_check: s.proxy_check.map(Into::into),
            checked_at_hm: s.checked_at.map(|dt| dt.format("%H:%M").to_string()),
            config_error: s.config_error.clone(),
            available_update: s.available_update.as_ref().map(Into::into),
            subscription_active: s.subscription_active,
            subscription_healthy: s.subscription_healthy,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum NoticeDto {
    ExitSwitched(ExitKindDto),
    AllBad,
    Recovered,
    ConfigRejected(String),
    UpdateAvailable(UpdateInfoDto),
}

impl From<&Notice> for NoticeDto {
    fn from(n: &Notice) -> Self {
        match n {
            Notice::ExitSwitched(k) => Self::ExitSwitched((*k).into()),
            Notice::AllBad => Self::AllBad,
            Notice::Recovered => Self::Recovered,
            Notice::ConfigRejected(e) => Self::ConfigRejected(e.clone()),
            Notice::UpdateAvailable(u) => Self::UpdateAvailable(u.into()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedProxyDto {
    pub host: String,
    pub port: u16,
    pub proto: String,
    pub needs_auth: bool,
    pub link: String,
}

impl From<&DetectedProxy> for DetectedProxyDto {
    fn from(p: &DetectedProxy) -> Self {
        let proto = p.proto.scheme().unwrap_or("auto").to_string();
        Self {
            host: p.host.clone(),
            port: p.port,
            proto,
            needs_auth: p.needs_auth,
            link: p.to_link(),
        }
    }
}

/// Полное состояние демона, передаваемое клиентам (CLI / TUI).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonState {
    #[serde(flatten)]
    pub snapshot: SnapshotDto,
    pub config: UserConfigDto,
    pub system_proxy_setting: bool,
    pub sysproxy_applied: bool,
    pub service_mode: String,
    pub service_enabled: bool,
}

/// Запросы от клиента к демону.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum Request {
    GetState,
    Subscribe,
    SetExit(ExitSetting),
    SaveConfig(UserConfigDto),
    SetSmartDns {
        // None выключает Smart DNS, сохраняя провайдера и сервисы.
        config: Option<SmartDns>,
    },
    CheckNow,
    DetectProxies,
    SetSystemProxy(bool),
    GetDiagnostics,
    Subscription(crate::subscription::Action),
    ExportProfile { include_servers: bool },
    ImportProfile {
        json: String,
        #[serde(default)]
        allow_custom_dns: bool,
    },
    ReloadService,
    Shutdown,
}

/// Профиль может перенаправить DNS-запросы выбранных сервисов стороннему провайдеру.
pub fn require_custom_dns_consent(dns: &SmartDns, allowed: bool) -> anyhow::Result<()> {
    if dns.enabled && dns.custom_url.is_some() && !allowed {
        anyhow::bail!("Профиль включает сторонний Smart DNS. Разрешите его при импорте.");
    }
    Ok(())
}

/// Событие в потоке подписки (`Subscribe`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", content = "payload", rename_all = "snake_case")]
pub enum DaemonEvent {
    State(DaemonState),
    Notice(NoticeDto),
}

/// Ответы демона клиенту.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "payload", rename_all = "snake_case")]
pub enum Response {
    Ok,
    State(DaemonState),
    Event(DaemonEvent),
    Proxies(Vec<DetectedProxyDto>),
    Diagnostics(String),
    Subscription(crate::subscription::Reply),
    ProfileJson(String),
    ProfileImported {
        servers_imported: bool,
        has_any_server: bool,
    },
    Error(String),
}

/// Сериализует сообщение в одну строку JSON с завершающим `\n`.
pub fn encode_line<T: Serialize>(value: &T) -> anyhow::Result<String> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    Ok(line)
}

/// Десериализует одну строку JSON-lines.
pub fn decode_line<T: for<'de> Deserialize<'de>>(line: &str) -> anyhow::Result<T> {
    Ok(serde_json::from_str(line.trim_end_matches(['\r', '\n']))?)
}

#[cfg(target_os = "linux")]
pub mod unix {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use anyhow::{Context, Result};
    use serde::{Deserialize, Serialize};

    use super::{Request, Response, decode_line, encode_line};
    use crate::subscription::Action;

    pub fn write_json_line<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
        let line = encode_line(value)?;
        stream.write_all(line.as_bytes())?;
        stream.flush()?;
        Ok(())
    }

    pub fn read_json_line<T: for<'de> Deserialize<'de>>(
        reader: &mut BufReader<UnixStream>,
    ) -> Result<Option<T>> {
        let mut buf = String::new();
        let n = reader.read_line(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(decode_line(&buf)?))
    }

    pub fn send_request(socket_path: &Path, req: &Request) -> Result<Response> {
        let mut stream = UnixStream::connect(socket_path)
            .with_context(|| format!("не удалось подключиться к сокету {}", socket_path.display()))?;
        let timeout = match req {
            Request::Subscription(Action::Import(_) | Action::Refresh) => 45,
            _ => 15,
        };
        stream.set_read_timeout(Some(Duration::from_secs(timeout)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        write_json_line(&mut stream, req)?;
        let mut reader = BufReader::new(stream);
        read_json_line(&mut reader)?
            .context("демон закрыл соединение без ответа")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> DaemonState {
        DaemonState {
            snapshot: SnapshotDto {
                singbox: ProcStatusDto {
                    ready: true,
                    error: None,
                },
                setting: ExitSetting::Auto,
                targets: CheckTargets::default(),
                own_name: Some("tcp.example:443".into()),
                own_udp_name: Some("udp.example:443".into()),
                fallback_name: None,
                proxy_name: None,
                current: Some(ExitKindDto::OwnUdp),
                own_check: None,
                own_udp_check: Some(ExitCheckDto {
                    anthropic: Some(ProbeResultDto {
                        verdict: VerdictDto::Allows,
                        latency_ms: Some(120),
                    }),
                    openai: Some(ProbeResultDto {
                        verdict: VerdictDto::Allows,
                        latency_ms: Some(95),
                    }),
                    antigravity: Some(ProbeResultDto {
                        verdict: VerdictDto::Blocked,
                        latency_ms: Some(210),
                    }),
                }),
                fallback_check: None,
                proxy_check: None,
                checked_at_hm: Some("23:45".into()),
                config_error: None,
                subscription_active: false,
                subscription_healthy: None,
                available_update: Some(UpdateInfoDto {
                    version: "1.1.0".into(),
                    tag: "v1.1.0".into(),
                    url: "https://github.com/dimafaller-en/hop/releases/tag/v1.1.0".into(),
                }),
            },
            config: UserConfigDto {
                own_link: "vless://uuid@tcp.example:443".into(),
                udp_link: "hysteria2://pass@udp.example:443?sni=udp.example".into(),
                proxy_link: String::new(),
                presets: DomainPresets {
                    gemini: true,
                    dev_ai: false,
                    design: true,
                },
                proxy_all_google: true,
                smart_dns: SmartDns {
                    enabled: true,
                    custom_url: Some("https://dns.example/dns-query".into()),
                    google: true,
                    openai: false,
                    claude: true,
                },
                custom_domains: vec!["example.com".into()],
                ads_allow: vec!["allowed.example".into()],
                check_targets: CheckTargets::default(),
                main_port: 1400,
                antigravity_port: 1414,
            },
            system_proxy_setting: true,
            sysproxy_applied: true,
            service_mode: "systemd".into(),
            service_enabled: true,
        }
    }

    #[test]
    fn carries_fallback_exit_and_its_check_over_ipc() {
        let mut state = sample_state();
        state.snapshot.current = Some(ExitKind::Fallback.into());
        state.snapshot.fallback_name = Some("backup.example:443".into());
        state.snapshot.fallback_check = state.snapshot.own_udp_check;

        let json = serde_json::to_value(&state).unwrap();
        assert_eq!(json["current"], "fallback");
        assert_eq!(json["fallback_name"], "backup.example:443");
        assert_eq!(json["fallback_check"]["anthropic"]["latency_ms"], 120);
        let decoded: DaemonState = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, state);
        assert_eq!(
            decoded.snapshot.current.map(ExitKind::from),
            Some(ExitKind::Fallback)
        );
    }

    #[test]
    fn reads_config_without_google_routing_setting() {
        let mut json = serde_json::to_value(sample_state().config).unwrap();
        json.as_object_mut().unwrap().remove("proxy_all_google");
        json.as_object_mut().unwrap().remove("smart_dns");
        let config: UserConfigDto = serde_json::from_value(json).unwrap();
        assert!(!config.proxy_all_google);
        assert_eq!(config.smart_dns, SmartDns::default());
    }

    #[test]
    fn roundtrip_requests() {
        let state = sample_state();
        let reqs = vec![
            Request::GetState,
            Request::Subscribe,
            Request::SetExit(ExitSetting::OwnUdp),
            Request::SaveConfig(state.config.clone()),
            Request::SetSmartDns { config: Some(state.config.smart_dns.clone()) },
            Request::SetSmartDns { config: None },
            Request::CheckNow,
            Request::DetectProxies,
            Request::SetSystemProxy(false),
            Request::GetDiagnostics,
            Request::Subscription(crate::subscription::Action::Set {
                target: crate::subscription::Target::All,
                route: "auto".into(),
            }),
            Request::Subscription(crate::subscription::Action::Import(crate::subscription::Source(
                "https://example.org/secret".into(),
            ))),
            Request::ExportProfile {
                include_servers: true,
            },
            Request::ExportProfile {
                include_servers: false,
            },
            Request::ImportProfile {
                allow_custom_dns: true,
                json: "{\"format\":\"hop-config\",\"version\":1}".into(),
            },
            Request::ReloadService,
            Request::Shutdown,
        ];
        for req in reqs {
            let line = encode_line(&req).unwrap();
            assert!(line.ends_with('\n'));
            assert_eq!(line.matches('\n').count(), 1);
            let decoded: Request = decode_line(&line).unwrap();
            assert_eq!(decoded, req);
        }
    }

    #[test]
    fn custom_dns_import_requires_explicit_consent() {
        let raw = r#"{"op":"import_profile","payload":{"json":"{}"}}"#;
        assert_eq!(
            decode_line::<Request>(raw).unwrap(),
            Request::ImportProfile { json: "{}".into(), allow_custom_dns: false },
        );
        let mut dns = sample_state().config.smart_dns;
        let err = require_custom_dns_consent(&dns, false).unwrap_err();
        assert!(!err.to_string().contains("dns.example"));
        assert!(require_custom_dns_consent(&dns, true).is_ok());
        dns.enabled = false;
        assert!(require_custom_dns_consent(&dns, false).is_ok());
        dns.enabled = true;
        dns.custom_url = None;
        assert!(require_custom_dns_consent(&dns, false).is_ok());
    }

    #[test]
    fn roundtrip_responses_and_daemon_state() {
        let state = sample_state();
        let resps = vec![
            Response::Ok,
            Response::State(state.clone()),
            Response::Event(DaemonEvent::State(state.clone())),
            Response::Event(DaemonEvent::Notice(NoticeDto::ExitSwitched(
                ExitKindDto::Own,
            ))),
            Response::Event(DaemonEvent::Notice(NoticeDto::ConfigRejected(
                "bad config".into(),
            ))),
            Response::Proxies(vec![DetectedProxyDto {
                host: "127.0.0.1".into(),
                port: 1080,
                proto: "socks5".into(),
                needs_auth: false,
                link: "socks5://127.0.0.1:1080".into(),
            }]),
            Response::Diagnostics("report".into()),
            Response::ProfileJson("{\"format\":\"hop-config\"}".into()),
            Response::ProfileImported {
                servers_imported: true,
                has_any_server: true,
            },
            Response::Error("boom".into()),
        ];
        for resp in resps {
            let line = encode_line(&resp).unwrap();
            assert_eq!(line.matches('\n').count(), 1);
            let decoded: Response = decode_line(&line).unwrap();
            assert_eq!(decoded, resp);
        }

        // Проверяем, что поля Snapshot лежат на верхнем уровне DaemonState.
        let json = serde_json::to_value(&state).unwrap();
        assert_eq!(json["own_name"], "tcp.example:443");
        assert_eq!(json["checked_at_hm"], "23:45");
        assert_eq!(json["service_mode"], "systemd");
        assert_eq!(json["sysproxy_applied"], true);
    }
}
