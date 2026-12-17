//! Терминальный интерфейс Hop (`ratatui` + `crossterm`):
//! главный экран, настройки (в т.ч. автопоиск прокси) и просмотр журналов.

use std::time::{Duration, Instant};

use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use hop_core::diag::strip_ansi;
use hop_core::settings::{
    CheckTargets, DomainPresets, ExitSetting, SmartDns, parse_custom_domains, validate_ports,
};
use hop_core::state::{Level, Snapshot};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

use crate::clipboard::ClipboardOutcome;
use crate::ipc::{
    DaemonEvent, DaemonState, DetectedProxyDto, ExitCheckDto, ExitKindDto, NoticeDto,
    ProbeResultDto, SnapshotDto, UserConfigDto, VerdictDto,
};
use crate::paths::default_hop_profile_path;
use crate::sysproxy::SysproxyStatus;

mod subscription;

const COPY_FEEDBACK_TTL: Duration = Duration::from_millis(2500);
const BANNER_TTL: Duration = Duration::from_secs(4);
const LOG_MAX_LINES: usize = 500;

/// Текущий экран TUI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Main,
    Settings,
    Logs,
    Subscription,
}

/// Куда было выполнено копирование (для отображения бейджа 2.5 с).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopySlot {
    MainProxy,
    AgProxy,
    Diagnostics,
}

/// Текст индикатора копирования.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyBadge {
    Copied,
    Osc52,
}

impl CopyBadge {
    pub fn label(self) -> &'static str {
        match self {
            Self::Copied => "Скопировано ✓",
            Self::Osc52 => "OSC 52 ✓",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyFeedback {
    pub slot: CopySlot,
    pub badge: CopyBadge,
    pub expires_at: Instant,
}

/// Отображение состояния системного прокси в UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysproxyDisplay {
    Applied,
    NotApplied,
    Unknown,
}

impl SysproxyDisplay {
    pub fn from_status(status: &SysproxyStatus) -> Self {
        match status {
            SysproxyStatus::Applied => Self::Applied,
            SysproxyStatus::NotApplied => Self::NotApplied,
            SysproxyStatus::Unknown(_) => Self::Unknown,
        }
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Self::Applied => "✓",
            Self::NotApplied => "—",
            Self::Unknown => "? неизвестно",
        }
    }
}

/// Команда, которую TUI должен выполнить во внешнем бэкенде (IPC / Core / буфер / сервис).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiCommand {
    SetExit(ExitSetting),
    CheckNow,
    ToggleSystemProxy(bool),
    ToggleAutostart(bool),
    SaveConfig(UserConfigDto),
    DetectProxies,
    ExportProfile {
        path: String,
        include_servers: bool,
    },
    ImportProfile {
        path: String,
        allow_custom_dns: bool,
    },
    CopyProxy { slot: CopySlot, text: String },
    CopyDiagnostics,
    Subscription(crate::subscription::Action),
    ImportSubscription(String),
    RefreshLogs,
    StopServiceAndQuit,
    Quit,
}

/// Поля фокуса на экране настроек.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsField {
    UdpLink,
    TcpLink,
    ProxyLink,
    DetectProxyBtn,
    PresetGemini,
    PresetDevAi,
    PresetDesign,
    ProxyAllGoogle,
    SmartDnsEnabled,
    SmartDnsUrl,
    SmartDnsGoogle,
    SmartDnsOpenAi,
    SmartDnsClaude,
    CustomDomains,
    TargetAnthropic,
    TargetOpenAi,
    TargetAntigravity,
    MainPort,
    AgPort,
    SaveBtn,
    CancelBtn,
    ExportBtn,
    ImportBtn,
}

impl SettingsField {
    pub const ALL: [SettingsField; 23] = [
        Self::UdpLink,
        Self::TcpLink,
        Self::ProxyLink,
        Self::DetectProxyBtn,
        Self::PresetGemini,
        Self::PresetDevAi,
        Self::PresetDesign,
        Self::ProxyAllGoogle,
        Self::SmartDnsEnabled,
        Self::SmartDnsUrl,
        Self::SmartDnsGoogle,
        Self::SmartDnsOpenAi,
        Self::SmartDnsClaude,
        Self::CustomDomains,
        Self::TargetAnthropic,
        Self::TargetOpenAi,
        Self::TargetAntigravity,
        Self::MainPort,
        Self::AgPort,
        Self::SaveBtn,
        Self::CancelBtn,
        Self::ExportBtn,
        Self::ImportBtn,
    ];

    fn is_text_input(self) -> bool {
        matches!(
            self,
            Self::UdpLink
                | Self::TcpLink
                | Self::ProxyLink
                | Self::SmartDnsUrl
                | Self::CustomDomains
                | Self::MainPort
                | Self::AgPort
        )
    }

    fn is_checkbox(self) -> bool {
        matches!(
            self,
            Self::PresetGemini
                | Self::PresetDevAi
                | Self::PresetDesign
                | Self::ProxyAllGoogle
                | Self::SmartDnsEnabled
                | Self::SmartDnsGoogle
                | Self::SmartDnsOpenAi
                | Self::SmartDnsClaude
                | Self::TargetAnthropic
                | Self::TargetOpenAi
                | Self::TargetAntigravity
        )
    }

    fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|&f| f == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|&f| f == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    fn row_index(self) -> usize {
        match self {
            Self::UdpLink => 0,
            Self::TcpLink => 1,
            Self::ProxyLink | Self::DetectProxyBtn => 2,
            Self::PresetGemini | Self::PresetDevAi | Self::PresetDesign => 3,
            Self::ProxyAllGoogle => 4,
            Self::SmartDnsEnabled => 5,
            Self::SmartDnsUrl => 6,
            Self::SmartDnsGoogle => 7,
            Self::SmartDnsOpenAi => 8,
            Self::SmartDnsClaude => 9,
            Self::CustomDomains => 10,
            Self::TargetAnthropic | Self::TargetOpenAi | Self::TargetAntigravity => 11,
            Self::MainPort => 12,
            Self::AgPort => 13,
            Self::SaveBtn | Self::CancelBtn => 14,
            Self::ExportBtn | Self::ImportBtn => 15,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextInput {
    pub value: String,
    pub cursor: usize,
}

impl TextInput {
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        let cursor = value.chars().count();
        Self { value, cursor }
    }

    fn byte_index(&self, char_idx: usize) -> usize {
        self.value
            .char_indices()
            .nth(char_idx)
            .map(|(i, _)| i)
            .unwrap_or(self.value.len())
    }

    pub fn insert_char(&mut self, c: char) {
        let byte_idx = self.byte_index(self.cursor);
        self.value.insert(byte_idx, c);
        self.cursor += 1;
    }

    pub fn insert_str(&mut self, s: &str) {
        let clean: String = s.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
        if clean.is_empty() {
            return;
        }
        let byte_idx = self.byte_index(self.cursor);
        self.value.insert_str(byte_idx, &clean);
        self.cursor += clean.chars().count();
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let end = self.byte_index(self.cursor);
        let start = self.byte_index(self.cursor - 1);
        self.value.replace_range(start..end, "");
        self.cursor -= 1;
    }

    pub fn delete(&mut self) {
        let len = self.value.chars().count();
        if self.cursor >= len {
            return;
        }
        let start = self.byte_index(self.cursor);
        let end = self.byte_index(self.cursor + 1);
        self.value.replace_range(start..end, "");
    }

    pub fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
    }

    pub fn move_left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        let len = self.value.chars().count();
        if self.cursor < len {
            self.cursor += 1;
        }
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.value.chars().count();
    }

    pub fn set(&mut self, value: impl Into<String>) {
        self.value = value.into();
        self.cursor = self.value.chars().count();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyPicker {
    pub items: Vec<DetectedProxyDto>,
    pub selected: usize,
}

/// Режим компактной строки ввода пути для `.hop` профиля.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfilePromptMode {
    Export,
    Import,
}

/// Состояние компактной строки ввода пути для экспорта/импорта `.hop`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfilePrompt {
    pub mode: ProfilePromptMode,
    pub path: TextInput,
    pub include_servers: bool,
    pub allow_custom_dns: bool,
}

/// Состояние формы настроек.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsForm {
    pub udp_link: TextInput,
    pub tcp_link: TextInput,
    pub proxy_link: TextInput,
    pub presets: DomainPresets,
    pub proxy_all_google: bool,
    pub smart_dns: SmartDns,
    pub smart_dns_url: TextInput,
    pub custom_domains: TextInput,
    pub check_targets: CheckTargets,
    pub main_port: TextInput,
    pub ag_port: TextInput,
    pub ads_allow: Vec<String>,
    pub focus: SettingsField,
    pub scroll: usize,
    pub error: Option<String>,
    pub info: Option<String>,
    pub saving: bool,
    pub detecting: bool,
    pub profile_busy: bool,
    pub picker: Option<ProxyPicker>,
    pub profile_prompt: Option<ProfilePrompt>,
}

impl SettingsForm {
    pub fn from_config(cfg: &UserConfigDto) -> Self {
        Self {
            udp_link: TextInput::new(&cfg.udp_link),
            tcp_link: TextInput::new(&cfg.own_link),
            proxy_link: TextInput::new(&cfg.proxy_link),
            presets: cfg.presets,
            proxy_all_google: cfg.proxy_all_google,
            smart_dns: cfg.smart_dns.clone(),
            smart_dns_url: TextInput::new(cfg.smart_dns.custom_url.as_deref().unwrap_or("")),
            custom_domains: TextInput::new(cfg.custom_domains.join(", ")),
            check_targets: cfg.check_targets,
            main_port: TextInput::new(cfg.main_port.to_string()),
            ag_port: TextInput::new(cfg.antigravity_port.to_string()),
            ads_allow: cfg.ads_allow.clone(),
            focus: SettingsField::UdpLink,
            scroll: 0,
            error: None,
            info: None,
            saving: false,
            detecting: false,
            profile_busy: false,
            picker: None,
            profile_prompt: None,
        }
    }

    pub fn reload_from_config(&mut self, cfg: &UserConfigDto) {
        self.udp_link.set(&cfg.udp_link);
        self.tcp_link.set(&cfg.own_link);
        self.proxy_link.set(&cfg.proxy_link);
        self.presets = cfg.presets;
        self.proxy_all_google = cfg.proxy_all_google;
        self.smart_dns = cfg.smart_dns.clone();
        self.smart_dns_url.set(cfg.smart_dns.custom_url.as_deref().unwrap_or(""));
        self.custom_domains.set(cfg.custom_domains.join(", "));
        self.check_targets = cfg.check_targets;
        self.main_port.set(cfg.main_port.to_string());
        self.ag_port.set(cfg.antigravity_port.to_string());
        self.ads_allow = cfg.ads_allow.clone();
    }

    fn active_input_mut(&mut self) -> Option<&mut TextInput> {
        match self.focus {
            SettingsField::UdpLink => Some(&mut self.udp_link),
            SettingsField::TcpLink => Some(&mut self.tcp_link),
            SettingsField::ProxyLink => Some(&mut self.proxy_link),
            SettingsField::SmartDnsUrl => Some(&mut self.smart_dns_url),
            SettingsField::CustomDomains => Some(&mut self.custom_domains),
            SettingsField::MainPort => Some(&mut self.main_port),
            SettingsField::AgPort => Some(&mut self.ag_port),
            _ => None,
        }
    }

    fn toggle_focused_checkbox(&mut self) {
        match self.focus {
            SettingsField::PresetGemini => self.presets.gemini = !self.presets.gemini,
            SettingsField::PresetDevAi => self.presets.dev_ai = !self.presets.dev_ai,
            SettingsField::PresetDesign => self.presets.design = !self.presets.design,
            SettingsField::ProxyAllGoogle => self.proxy_all_google = !self.proxy_all_google,
            SettingsField::SmartDnsEnabled => self.smart_dns.enabled = !self.smart_dns.enabled,
            SettingsField::SmartDnsGoogle => self.smart_dns.google = !self.smart_dns.google,
            SettingsField::SmartDnsOpenAi => self.smart_dns.openai = !self.smart_dns.openai,
            SettingsField::SmartDnsClaude => self.smart_dns.claude = !self.smart_dns.claude,
            SettingsField::TargetAnthropic => {
                self.check_targets.anthropic = !self.check_targets.anthropic;
            }
            SettingsField::TargetOpenAi => {
                self.check_targets.openai = !self.check_targets.openai;
            }
            SettingsField::TargetAntigravity => {
                self.check_targets.antigravity = !self.check_targets.antigravity;
            }
            _ => {}
        }
    }

    pub fn validate_and_build(&self) -> Result<UserConfigDto, String> {
        let main_port: u16 = self
            .main_port
            .value
            .trim()
            .parse()
            .map_err(|_| "Основной порт должен быть числом от 1024 до 65535".to_string())?;
        let ag_port: u16 = self
            .ag_port
            .value
            .trim()
            .parse()
            .map_err(|_| "Порт Antigravity должен быть числом от 1024 до 65535".to_string())?;
        validate_ports(main_port, ag_port).map_err(|e| e.to_string())?;

        if !self.check_targets.any() {
            return Err("Выберите хотя бы один сервис для проверки".into());
        }

        let custom_domains =
            parse_custom_domains(&self.custom_domains.value).map_err(|e| e.to_string())?;

        let custom_url = self.smart_dns_url.value.trim();
        let smart_dns = SmartDns {
            custom_url: (!custom_url.is_empty()).then(|| custom_url.to_owned()),
            ..self.smart_dns.clone()
        };
        smart_dns.validate().map_err(|e| e.to_string())?;

        Ok(UserConfigDto {
            own_link: self.tcp_link.value.trim().to_string(),
            udp_link: self.udp_link.value.trim().to_string(),
            proxy_link: self.proxy_link.value.trim().to_string(),
            presets: self.presets,
            proxy_all_google: self.proxy_all_google,
            smart_dns,
            custom_domains,
            ads_allow: self.ads_allow.clone(),
            check_targets: self.check_targets,
            main_port,
            antigravity_port: ag_port,
        })
    }
}

/// Вкладка экрана журнала.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogTab {
    Hop,
    SingBox,
}

impl LogTab {
    pub fn toggle(self) -> Self {
        match self {
            Self::Hop => Self::SingBox,
            Self::SingBox => Self::Hop,
        }
    }
}

/// Состояние экрана просмотра журналов.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogsState {
    pub tab: LogTab,
    pub hop_lines: Vec<String>,
    pub singbox_lines: Vec<String>,
    pub scroll: usize,
    pub follow_tail: bool,
    pub viewport_height: usize,
}

impl Default for LogTab {
    fn default() -> Self {
        Self::Hop
    }
}

impl LogsState {
    pub fn active_lines(&self) -> &[String] {
        match self.tab {
            LogTab::Hop => &self.hop_lines,
            LogTab::SingBox => &self.singbox_lines,
        }
    }

    pub fn set_lines(&mut self, hop_raw: Option<String>, singbox_raw: Option<String>) {
        self.hop_lines = split_log_lines(hop_raw);
        self.singbox_lines = split_log_lines(singbox_raw);
        if self.follow_tail {
            self.jump_to_bottom();
        } else {
            self.clamp_scroll();
        }
    }

    pub fn max_scroll(&self) -> usize {
        let len = self.active_lines().len();
        len.saturating_sub(self.viewport_height.max(1))
    }

    pub fn clamp_scroll(&mut self) {
        self.scroll = self.scroll.min(self.max_scroll());
    }

    pub fn scroll_up(&mut self, lines: usize) {
        self.follow_tail = false;
        self.scroll = self.scroll.saturating_sub(lines);
    }

    pub fn scroll_down(&mut self, lines: usize) {
        let max = self.max_scroll();
        self.scroll = (self.scroll + lines).min(max);
        if self.scroll >= max {
            self.follow_tail = true;
        }
    }

    pub fn jump_to_top(&mut self) {
        self.follow_tail = false;
        self.scroll = 0;
    }

    pub fn jump_to_bottom(&mut self) {
        self.follow_tail = true;
        self.scroll = self.max_scroll();
    }
}

fn split_log_lines(raw: Option<String>) -> Vec<String> {
    let Some(text) = raw else {
        return Vec::new();
    };
    let clean = strip_ansi(&text);
    let mut lines: Vec<String> = clean.lines().map(str::to_string).collect();
    if lines.len() > LOG_MAX_LINES {
        lines.drain(..lines.len() - LOG_MAX_LINES);
    }
    lines
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClickAction {
    SelectExit(ExitSetting),
    CopyMainProxy,
    CopyAgProxy,
    ToggleSysproxy,
    ToggleAutostart,
    CheckNow,
    OpenSettings,
    OpenLogs,
    OpenSubscription,
    CopyDiagnostics,
    Quit,
    StopService,
    FocusSettingsField(SettingsField),
    SelectLogTab(LogTab),
    RefreshLogs,
    BackToMain,
}

#[derive(Clone, Debug)]
struct HitBox {
    rect: Rect,
    action: ClickAction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Banner {
    text: String,
    is_error: bool,
    expires_at: Instant,
}

/// Основная модель состояния TUI (независима от ОС и терминала для юнит-тестов).
pub struct App {
    pub screen: Screen,
    pub state: DaemonState,
    pub standalone: bool,
    pub sysproxy: SysproxyDisplay,
    pub systemd_available: bool,
    pub service_enabled: bool,
    pub copy_feedback: Option<CopyFeedback>,
    pub settings_form: Option<SettingsForm>,
    pub logs: LogsState,
    subscription: subscription::SubscriptionUi,
    pub should_quit: bool,
    pub stop_service: bool,
    banner: Option<Banner>,
    hits: Vec<HitBox>,
}

impl App {
    pub fn new(
        state: DaemonState,
        standalone: bool,
        sysproxy: SysproxyDisplay,
        systemd_available: bool,
        service_enabled: bool,
    ) -> Self {
        Self {
            screen: Screen::Main,
            state,
            standalone,
            sysproxy,
            systemd_available,
            service_enabled,
            copy_feedback: None,
            settings_form: None,
            logs: LogsState {
                follow_tail: true,
                viewport_height: 12,
                ..LogsState::default()
            },
            subscription: subscription::SubscriptionUi::default(),
            should_quit: false,
            stop_service: false,
            banner: None,
            hits: Vec::new(),
        }
    }

    pub fn apply_daemon_state(&mut self, next: DaemonState) {
        self.state = next;
    }

    pub fn apply_event(&mut self, ev: DaemonEvent, now: Instant) {
        match ev {
            DaemonEvent::State(s) => self.apply_daemon_state(s),
            DaemonEvent::Notice(n) => {
                let (msg, is_err) = format_notice(&n, &self.state.snapshot);
                self.set_banner(msg, is_err, now);
            }
        }
    }

    pub fn set_banner(&mut self, text: impl Into<String>, is_error: bool, now: Instant) {
        self.banner = Some(Banner {
            text: text.into(),
            is_error,
            expires_at: now + BANNER_TTL,
        });
    }

    pub fn set_copy_outcome(&mut self, slot: CopySlot, outcome: ClipboardOutcome, now: Instant) {
        match outcome {
            ClipboardOutcome::Copied(_) => {
                self.copy_feedback = Some(CopyFeedback {
                    slot,
                    badge: CopyBadge::Copied,
                    expires_at: now + COPY_FEEDBACK_TTL,
                });
            }
            ClipboardOutcome::Osc52Sent => {
                self.copy_feedback = Some(CopyFeedback {
                    slot,
                    badge: CopyBadge::Osc52,
                    expires_at: now + COPY_FEEDBACK_TTL,
                });
            }
            ClipboardOutcome::Failed(err) => {
                self.set_banner(format!("Буфер обмена: {err}"), true, now);
            }
        }
    }

    pub fn on_save_result(&mut self, result: Result<(), String>, now: Instant) {
        if let Some(form) = self.settings_form.as_mut() {
            form.saving = false;
            match result {
                Ok(()) => {
                    self.settings_form = None;
                    self.screen = Screen::Main;
                    self.set_banner("Настройки сохранены", false, now);
                }
                Err(err) => {
                    form.error = Some(err);
                }
            }
        }
    }

    pub fn on_detected_proxies(&mut self, proxies: Vec<DetectedProxyDto>) {
        let Some(form) = self.settings_form.as_mut() else {
            return;
        };
        form.detecting = false;
        form.error = None;
        if proxies.is_empty() {
            form.info = Some("Локальные прокси на 127.0.0.1 не найдены".into());
        } else if proxies.len() == 1 {
            let link = proxies[0].link.clone();
            form.proxy_link.set(&link);
            form.info = Some(format!("Найден прокси: {link}"));
        } else {
            form.info = Some(format!(
                "Найдено прокси: {} (выберите ↑/↓ и Enter)",
                proxies.len()
            ));
            form.picker = Some(ProxyPicker {
                items: proxies,
                selected: 0,
            });
        }
    }

    pub fn open_profile_prompt(&mut self, mode: ProfilePromptMode) {
        let Some(form) = self.settings_form.as_mut() else {
            return;
        };
        if form.profile_busy {
            return;
        }
        form.error = None;
        form.info = None;
        form.profile_prompt = Some(ProfilePrompt {
            mode,
            path: TextInput::new(default_hop_profile_path()),
            include_servers: true,
            allow_custom_dns: false,
        });
    }

    pub fn on_export_profile_result(&mut self, result: Result<String, String>, now: Instant) {
        if let Some(form) = self.settings_form.as_mut() {
            form.profile_busy = false;
            match result {
                Ok(path) => {
                    form.error = None;
                    form.info = Some(format!("Профиль сохранён: {path}"));
                }
                Err(err) => {
                    form.info = None;
                    form.error = Some(err);
                }
            }
        } else {
            match result {
                Ok(path) => self.set_banner(format!("Профиль сохранён: {path}"), false, now),
                Err(err) => self.set_banner(err, true, now),
            }
        }
    }

    pub fn on_import_profile_result(
        &mut self,
        result: Result<(bool, UserConfigDto), String>,
        now: Instant,
    ) {
        match result {
            Ok((servers_imported, cfg)) => {
                let msg = if servers_imported {
                    "Профиль .hop импортирован и применён"
                } else {
                    "Настройки из .hop импортированы (текущие серверы сохранены)"
                };
                if let Some(form) = self.settings_form.as_mut() {
                    form.profile_busy = false;
                    form.reload_from_config(&cfg);
                    form.error = None;
                    form.info = Some(msg.into());
                } else {
                    self.set_banner(msg, false, now);
                }
            }
            Err(err) => {
                if let Some(form) = self.settings_form.as_mut() {
                    form.profile_busy = false;
                    form.info = None;
                    form.error = Some(err);
                } else {
                    self.set_banner(err, true, now);
                }
            }
        }
    }

    pub fn tick(&mut self, now: Instant) {
        if let Some(fb) = &self.copy_feedback
            && now >= fb.expires_at
        {
            self.copy_feedback = None;
        }
        if let Some(b) = &self.banner
            && now >= b.expires_at
        {
            self.banner = None;
        }
    }

    pub fn main_proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.state.config.main_port)
    }

    pub fn ag_proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.state.config.antigravity_port)
    }

    pub fn open_settings(&mut self) {
        self.settings_form = Some(SettingsForm::from_config(&self.state.config));
        self.screen = Screen::Settings;
    }

    pub fn open_logs(&mut self) -> UiCommand {
        self.screen = Screen::Logs;
        self.logs.follow_tail = true;
        UiCommand::RefreshLogs
    }

    fn open_subscription(&mut self, now: Instant) -> Option<UiCommand> {
        if self.standalone {
            self.set_banner("Управление подпиской доступно при запущенной службе Hop.", true, now);
            return None;
        }
        self.screen = Screen::Subscription;
        if self.subscription.busy {
            return None;
        }
        Some(self.subscription.request(crate::subscription::Action::Status))
    }

    pub fn handle_key(&mut self, key: KeyEvent, now: Instant) -> Option<UiCommand> {
        if key.kind == KeyEventKind::Release {
            return None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return Some(UiCommand::Quit);
        }

        match self.screen {
            Screen::Main => self.handle_main_key(key, now),
            Screen::Settings => self.handle_settings_key(key),
            Screen::Logs => self.handle_logs_key(key),
            Screen::Subscription => {
                if key.code == KeyCode::Esc && self.subscription.path.is_none() {
                    self.screen = Screen::Main;
                    None
                } else {
                    self.subscription.key(key)
                }
            }
        }
    }

    pub fn handle_paste(&mut self, text: &str) {
        if self.screen == Screen::Subscription && let Some(path) = self.subscription.path.as_mut() {
            path.insert_str(text);
            return;
        }
        if self.screen == Screen::Settings
            && let Some(form) = self.settings_form.as_mut()
            && form.picker.is_none()
        {
            if let Some(prompt) = form.profile_prompt.as_mut() {
                prompt.path.insert_str(text);
                form.error = None;
            } else if let Some(inp) = form.active_input_mut() {
                inp.insert_str(text);
                form.error = None;
            }
        }
    }

    fn handle_main_key(&mut self, key: KeyEvent, now: Instant) -> Option<UiCommand> {
        match key.code {
            KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => {
                self.should_quit = true;
                Some(UiCommand::Quit)
            }
            KeyCode::Char('X') => {
                self.stop_service = true;
                self.should_quit = true;
                Some(UiCommand::StopServiceAndQuit)
            }
            KeyCode::Char('1') => Some(UiCommand::SetExit(ExitSetting::Auto)),
            KeyCode::Char('2') => {
                if self.state.snapshot.own_udp_name.is_some() {
                    Some(UiCommand::SetExit(ExitSetting::OwnUdp))
                } else {
                    self.set_banner("UDP-сервер не настроен", true, now);
                    None
                }
            }
            KeyCode::Char('3') => {
                if self.state.snapshot.own_name.is_some() {
                    Some(UiCommand::SetExit(ExitSetting::Own))
                } else {
                    self.set_banner("TCP-сервер не настроен", true, now);
                    None
                }
            }
            KeyCode::Char('4') => {
                if self.state.snapshot.proxy_name.is_some() {
                    Some(UiCommand::SetExit(ExitSetting::Proxy))
                } else {
                    self.set_banner("Сторонний прокси не настроен", true, now);
                    None
                }
            }
            KeyCode::Char('c') => Some(UiCommand::CopyProxy {
                slot: CopySlot::MainProxy,
                text: self.main_proxy_url(),
            }),
            KeyCode::Char('a') => Some(UiCommand::CopyProxy {
                slot: CopySlot::AgProxy,
                text: self.ag_proxy_url(),
            }),
            KeyCode::Char('p') => Some(UiCommand::ToggleSystemProxy(!self.state.system_proxy_setting)),
            KeyCode::Char('u') => {
                if self.standalone || !self.systemd_available {
                    self.set_banner("systemd --user недоступен в этом режиме", true, now);
                    None
                } else {
                    Some(UiCommand::ToggleAutostart(!self.service_enabled))
                }
            }
            KeyCode::Char('r') => {
                self.set_banner("Запущена проверка серверов…", false, now);
                Some(UiCommand::CheckNow)
            }
            KeyCode::Char('s') => {
                self.open_settings();
                None
            }
            KeyCode::Char('l') => Some(self.open_logs()),
            KeyCode::Char('b') => self.open_subscription(now),
            KeyCode::Char('d') => Some(UiCommand::CopyDiagnostics),
            _ => None,
        }
    }

    fn handle_settings_key(&mut self, key: KeyEvent) -> Option<UiCommand> {
        let Some(form) = self.settings_form.as_mut() else {
            self.screen = Screen::Main;
            return None;
        };

        if let Some(picker) = form.picker.as_mut() {
            match key.code {
                KeyCode::Esc => {
                    form.picker = None;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    picker.selected = picker.selected.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if picker.selected + 1 < picker.items.len() {
                        picker.selected += 1;
                    }
                }
                KeyCode::Enter => {
                    if let Some(item) = picker.items.get(picker.selected) {
                        let link = item.link.clone();
                        form.proxy_link.set(&link);
                        form.info = Some(format!("Выбран прокси: {link}"));
                    }
                    form.picker = None;
                }
                _ => {}
            }
            return None;
        }

        if let Some(prompt) = form.profile_prompt.as_mut() {
            if key.code == KeyCode::Esc {
                form.profile_prompt = None;
                form.error = None;
                return None;
            }
            if key.code == KeyCode::Tab {
                match prompt.mode {
                    ProfilePromptMode::Export => prompt.include_servers = !prompt.include_servers,
                    ProfilePromptMode::Import => prompt.allow_custom_dns = !prompt.allow_custom_dns,
                }
                return None;
            }
            if key.code == KeyCode::Enter {
                let path = prompt.path.value.trim().to_string();
                if path.is_empty() {
                    form.error = Some("Укажите путь к файлу .hop".into());
                    return None;
                }
                let mode = prompt.mode;
                let include_servers = prompt.include_servers;
                let allow_custom_dns = prompt.allow_custom_dns;
                form.profile_prompt = None;
                form.profile_busy = true;
                form.error = None;
                form.info = Some(
                    match mode {
                        ProfilePromptMode::Export => "Экспорт профиля .hop…",
                        ProfilePromptMode::Import => "Импорт профиля .hop…",
                    }
                    .into(),
                );
                return Some(match mode {
                    ProfilePromptMode::Export => UiCommand::ExportProfile {
                        path,
                        include_servers,
                    },
                    ProfilePromptMode::Import => UiCommand::ImportProfile {
                        path,
                        allow_custom_dns,
                    },
                });
            }
            if apply_text_input_key(&mut prompt.path, key) == TextInputKeyOutcome::Edited {
                form.error = None;
            }
            return None;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('s') => return self.submit_settings_form(),
                KeyCode::Char('f') => return self.trigger_detect_proxies(),
                KeyCode::Char('e') => {
                    self.open_profile_prompt(ProfilePromptMode::Export);
                    return None;
                }
                KeyCode::Char('u') => {
                    if let Some(inp) = form.active_input_mut() {
                        inp.clear();
                        form.error = None;
                    }
                    return None;
                }
                _ => {}
            }
        }

        match key.code {
            KeyCode::Esc => {
                self.settings_form = None;
                self.screen = Screen::Main;
                None
            }
            KeyCode::Tab | KeyCode::Down => {
                form.focus = form.focus.next();
                None
            }
            KeyCode::BackTab | KeyCode::Up => {
                form.focus = form.focus.prev();
                None
            }
            KeyCode::Enter => match form.focus {
                SettingsField::SaveBtn => self.submit_settings_form(),
                SettingsField::CancelBtn => {
                    self.settings_form = None;
                    self.screen = Screen::Main;
                    None
                }
                SettingsField::DetectProxyBtn => self.trigger_detect_proxies(),
                SettingsField::ExportBtn => {
                    self.open_profile_prompt(ProfilePromptMode::Export);
                    None
                }
                SettingsField::ImportBtn => {
                    self.open_profile_prompt(ProfilePromptMode::Import);
                    None
                }
                f if f.is_checkbox() => {
                    form.toggle_focused_checkbox();
                    None
                }
                _ => {
                    form.focus = form.focus.next();
                    None
                }
            },
            KeyCode::Char(' ') if form.focus.is_checkbox() => {
                form.toggle_focused_checkbox();
                None
            }
            KeyCode::Char(' ') if form.focus == SettingsField::DetectProxyBtn => {
                self.trigger_detect_proxies()
            }
            KeyCode::Char(' ') if form.focus == SettingsField::SaveBtn => {
                self.submit_settings_form()
            }
            KeyCode::Char(' ') if form.focus == SettingsField::CancelBtn => {
                self.settings_form = None;
                self.screen = Screen::Main;
                None
            }
            KeyCode::Char(' ') if form.focus == SettingsField::ExportBtn => {
                self.open_profile_prompt(ProfilePromptMode::Export);
                None
            }
            KeyCode::Char(' ') if form.focus == SettingsField::ImportBtn => {
                self.open_profile_prompt(ProfilePromptMode::Import);
                None
            }
            KeyCode::Char('f') if !form.focus.is_text_input() => self.trigger_detect_proxies(),
            KeyCode::Char('e') if !form.focus.is_text_input() => {
                self.open_profile_prompt(ProfilePromptMode::Export);
                None
            }
            KeyCode::Char('i') if !form.focus.is_text_input() => {
                self.open_profile_prompt(ProfilePromptMode::Import);
                None
            }
            _ if form.focus.is_text_input() => {
                if let Some(inp) = form.active_input_mut()
                    && apply_text_input_key(inp, key) == TextInputKeyOutcome::Edited
                {
                    form.error = None;
                }
                None
            }
            _ => None,
        }
    }

    fn trigger_detect_proxies(&mut self) -> Option<UiCommand> {
        let form = self.settings_form.as_mut()?;
        if form.detecting {
            return None;
        }
        form.detecting = true;
        form.error = None;
        form.info = Some("Поиск локальных прокси…".into());
        Some(UiCommand::DetectProxies)
    }

    fn submit_settings_form(&mut self) -> Option<UiCommand> {
        let form = self.settings_form.as_mut()?;
        if form.saving {
            return None;
        }
        match form.validate_and_build() {
            Ok(cfg) => {
                form.error = None;
                form.saving = true;
                Some(UiCommand::SaveConfig(cfg))
            }
            Err(err) => {
                form.error = Some(err);
                None
            }
        }
    }

    fn handle_logs_key(&mut self, key: KeyEvent) -> Option<UiCommand> {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('l') => {
                self.screen = Screen::Main;
                None
            }
            KeyCode::Tab | KeyCode::Left | KeyCode::Right => {
                self.logs.tab = self.logs.tab.toggle();
                self.logs.jump_to_bottom();
                None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.logs.scroll_up(1);
                None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.logs.scroll_down(1);
                None
            }
            KeyCode::PageUp => {
                let step = self.logs.viewport_height.saturating_sub(2).max(5);
                self.logs.scroll_up(step);
                None
            }
            KeyCode::PageDown => {
                let step = self.logs.viewport_height.saturating_sub(2).max(5);
                self.logs.scroll_down(step);
                None
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.logs.jump_to_top();
                None
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.logs.jump_to_bottom();
                None
            }
            KeyCode::Char('r') => Some(UiCommand::RefreshLogs),
            KeyCode::Char('d') => Some(UiCommand::CopyDiagnostics),
            _ => None,
        }
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent, now: Instant) -> Option<UiCommand> {
        match mouse.kind {
            MouseEventKind::ScrollUp if self.screen == Screen::Logs => {
                self.logs.scroll_up(3);
                return None;
            }
            MouseEventKind::ScrollDown if self.screen == Screen::Logs => {
                self.logs.scroll_down(3);
                return None;
            }
            MouseEventKind::Down(MouseButton::Left) => {}
            _ => return None,
        }

        let x = mouse.column;
        let y = mouse.row;
        let action = self
            .hits
            .iter()
            .rev()
            .find(|h| rect_contains(h.rect, x, y))
            .map(|h| h.action.clone())?;

        match action {
            ClickAction::SelectExit(setting) => match setting {
                ExitSetting::Auto => Some(UiCommand::SetExit(ExitSetting::Auto)),
                ExitSetting::OwnUdp if self.state.snapshot.own_udp_name.is_some() => {
                    Some(UiCommand::SetExit(ExitSetting::OwnUdp))
                }
                ExitSetting::Own if self.state.snapshot.own_name.is_some() => {
                    Some(UiCommand::SetExit(ExitSetting::Own))
                }
                ExitSetting::Proxy if self.state.snapshot.proxy_name.is_some() => {
                    Some(UiCommand::SetExit(ExitSetting::Proxy))
                }
                _ => {
                    self.set_banner("Этот выход не настроен", true, now);
                    None
                }
            },
            ClickAction::CopyMainProxy => Some(UiCommand::CopyProxy {
                slot: CopySlot::MainProxy,
                text: self.main_proxy_url(),
            }),
            ClickAction::CopyAgProxy => Some(UiCommand::CopyProxy {
                slot: CopySlot::AgProxy,
                text: self.ag_proxy_url(),
            }),
            ClickAction::ToggleSysproxy => {
                Some(UiCommand::ToggleSystemProxy(!self.state.system_proxy_setting))
            }
            ClickAction::ToggleAutostart => {
                if self.standalone || !self.systemd_available {
                    self.set_banner("systemd --user недоступен в этом режиме", true, now);
                    None
                } else {
                    Some(UiCommand::ToggleAutostart(!self.service_enabled))
                }
            }
            ClickAction::CheckNow => {
                self.set_banner("Запущена проверка серверов…", false, now);
                Some(UiCommand::CheckNow)
            }
            ClickAction::OpenSettings => {
                self.open_settings();
                None
            }
            ClickAction::OpenLogs => Some(self.open_logs()),
            ClickAction::OpenSubscription => self.open_subscription(now),
            ClickAction::CopyDiagnostics => Some(UiCommand::CopyDiagnostics),
            ClickAction::Quit => {
                self.should_quit = true;
                Some(UiCommand::Quit)
            }
            ClickAction::StopService => {
                self.stop_service = true;
                self.should_quit = true;
                Some(UiCommand::StopServiceAndQuit)
            }
            ClickAction::FocusSettingsField(field) => {
                if let Some(form) = self.settings_form.as_mut() {
                    form.focus = field;
                    if field.is_checkbox() {
                        form.toggle_focused_checkbox();
                    } else if field == SettingsField::DetectProxyBtn {
                        return self.trigger_detect_proxies();
                    } else if field == SettingsField::SaveBtn {
                        return self.submit_settings_form();
                    } else if field == SettingsField::CancelBtn {
                        self.settings_form = None;
                        self.screen = Screen::Main;
                    } else if field == SettingsField::ExportBtn {
                        self.open_profile_prompt(ProfilePromptMode::Export);
                    } else if field == SettingsField::ImportBtn {
                        self.open_profile_prompt(ProfilePromptMode::Import);
                    }
                }
                None
            }
            ClickAction::SelectLogTab(tab) => {
                self.logs.tab = tab;
                self.logs.jump_to_bottom();
                None
            }
            ClickAction::RefreshLogs => Some(UiCommand::RefreshLogs),
            ClickAction::BackToMain => {
                self.settings_form = None;
                self.screen = Screen::Main;
                None
            }
        }
    }

    /// Отрисовывает текущий экран.
    pub fn render(&mut self, frame: &mut Frame) {
        self.hits.clear();
        let area = frame.area();
        if area.width < 48 || area.height < 14 {
            let msg = Paragraph::new("Терминал слишком мал\n(минимум 64×18)")
                .style(Style::default().fg(Color::Yellow))
                .block(Block::default().borders(Borders::ALL).title(" Hop "));
            frame.render_widget(msg, area);
            return;
        }

        match self.screen {
            Screen::Main => self.render_main(frame, area),
            Screen::Settings => self.render_settings(frame, area),
            Screen::Logs => self.render_logs(frame, area),
            Screen::Subscription => self.subscription.render(frame, area),
        }
    }

    fn render_main(&mut self, frame: &mut Frame, area: Rect) {
        let outer = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Line::from(vec![
                Span::styled(
                    format!(" Hop v{} ", env!("CARGO_PKG_VERSION")),
                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                ),
            ]));
        let inner = outer.inner(area);
        frame.render_widget(outer, area);

        let snap = &self.state.snapshot;
        let enabled_services = enabled_services_list(snap);
        let service_rows = enabled_services.len().max(1) as u16;
        let compact = inner.height < 20;

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints(if compact {
                vec![
                    Constraint::Length(2),            // шапка
                    Constraint::Length(1),            // разделитель
                    Constraint::Length(service_rows), // сервисы (1..3)
                    Constraint::Length(1),            // разделитель
                    Constraint::Length(1),            // выбор выхода
                    Constraint::Length(2),            // копирование прокси
                    Constraint::Length(1),            // разделитель
                    Constraint::Length(2),            // переключатели
                    Constraint::Min(0),               // пустой остаток
                    Constraint::Length(2),            // кнопки
                ]
            } else {
                vec![
                    Constraint::Length(2),
                    Constraint::Length(1),
                    Constraint::Length(service_rows),
                    Constraint::Length(1),
                    Constraint::Length(1),
                    Constraint::Length(1),
                    Constraint::Length(2),
                    Constraint::Length(1),
                    Constraint::Length(2),
                    Constraint::Min(0),
                    Constraint::Length(2),
                ]
            })
            .split(inner);

        let (
            hdr_rect,
            div1_rect,
            svc_rect,
            div2_rect,
            exit_rect,
            copy_rect,
            div3_rect,
            toggles_rect,
            footer_rect,
        ) = if compact {
            (
                chunks[0], chunks[1], chunks[2], chunks[3], chunks[4], chunks[5], chunks[6],
                chunks[7], chunks[9],
            )
        } else {
            (
                chunks[0], chunks[1], chunks[2], chunks[3], chunks[4], chunks[6], chunks[7],
                chunks[8], chunks[10],
            )
        };

        self.render_main_header(frame, hdr_rect);
        render_divider(frame, div1_rect);
        self.render_services(frame, svc_rect, &enabled_services);
        render_divider(frame, div2_rect);
        self.render_exit_bar(frame, exit_rect);
        self.render_proxy_copy(frame, copy_rect);
        render_divider(frame, div3_rect);
        self.render_toggles(frame, toggles_rect);
        self.render_main_footer(frame, footer_rect);
    }

    fn render_main_header(&self, frame: &mut Frame, area: Rect) {
        let snap = &self.state.snapshot;
        let lvl = snapshot_level(snap);
        let dot_color = match lvl {
            Level::Green => Color::Green,
            Level::Yellow => Color::Yellow,
            Level::Red => Color::Red,
            Level::Gray => Color::DarkGray,
        };

        let active_label = active_exit_label(snap);
        let svc_label = service_mode_label(&self.state.service_mode, self.standalone);
        let checked = snap
            .checked_at_hm
            .as_deref()
            .map(|hm| format!("Проверено: {hm}"))
            .unwrap_or_else(|| "Проверено: —".to_string());

        let line1 = Line::from(vec![
            Span::styled("● ", Style::default().fg(dot_color).add_modifier(Modifier::BOLD)),
            Span::styled(
                active_label,
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  [{svc_label}]"), Style::default().fg(Color::DarkGray)),
        ]);

        let mut line2_spans = vec![Span::styled(checked, Style::default().fg(Color::Gray))];
        if let Some(err) = snap
            .config_error
            .as_deref()
            .or(snap.singbox.error.as_deref())
        {
            line2_spans.push(Span::styled("  •  ", Style::default().fg(Color::DarkGray)));
            line2_spans.push(Span::styled(
                truncate_chars(err, area.width.saturating_sub(22) as usize),
                Style::default().fg(Color::Red),
            ));
        } else if let Some(b) = &self.banner {
            line2_spans.push(Span::styled("  •  ", Style::default().fg(Color::DarkGray)));
            line2_spans.push(Span::styled(
                truncate_chars(&b.text, area.width.saturating_sub(22) as usize),
                Style::default().fg(if b.is_error { Color::Red } else { Color::Green }),
            ));
        } else if let Some(upd) = &snap.available_update {
            line2_spans.push(Span::styled("  •  ", Style::default().fg(Color::DarkGray)));
            line2_spans.push(Span::styled(
                format!("Обновление v{}", upd.version),
                Style::default().fg(Color::Yellow),
            ));
        }

        frame.render_widget(Paragraph::new(vec![line1, Line::from(line2_spans)]), area);
    }

    fn render_services(
        &self,
        frame: &mut Frame,
        area: Rect,
        services: &[(&'static str, Option<ProbeResultDto>)],
    ) {
        let snap = &self.state.snapshot;
        if !has_any_server(snap) {
            let line = Line::from(vec![
                Span::styled("  Серверы не настроены — нажмите ", Style::default().fg(Color::Gray)),
                Span::styled("[s]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                Span::styled(" для настройки", Style::default().fg(Color::Gray)),
            ]);
            frame.render_widget(Paragraph::new(line), area);
            return;
        }

        let lines: Vec<Line<'static>> = services
            .iter()
            .map(|(name, probe)| {
                let (status_txt, color) = format_probe(*probe);
                Line::from(vec![
                    Span::styled(format!("  {name:<13} "), Style::default().fg(Color::White)),
                    Span::styled(status_txt, Style::default().fg(color)),
                ])
            })
            .collect();
        frame.render_widget(Paragraph::new(lines), area);
    }

    fn render_exit_bar(&mut self, frame: &mut Frame, area: Rect) {
        let snap = &self.state.snapshot;
        let items = [
            ("1", "Авто", ExitSetting::Auto, true),
            ("2", "UDP", ExitSetting::OwnUdp, snap.own_udp_name.is_some()),
            ("3", "TCP", ExitSetting::Own, snap.own_name.is_some()),
            ("4", "Прокси", ExitSetting::Proxy, snap.proxy_name.is_some()),
        ];

        let mut spans = vec![Span::styled("Выход: ", Style::default().fg(Color::Gray))];
        let mut x = area.x + 7;
        for (key, label, setting, enabled) in items {
            let active = snap.setting == setting;
            let text = if active {
                format!("[{key}] ● {label}")
            } else {
                format!("[{key}] {label}")
            };
            let w = text.chars().count() as u16;
            self.hits.push(HitBox {
                rect: Rect::new(x, area.y, w, 1),
                action: ClickAction::SelectExit(setting),
            });
            x = x.saturating_add(w + 2);

            let style = if !enabled {
                Style::default().fg(Color::DarkGray)
            } else if active {
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            spans.push(Span::styled(text, style));
            spans.push(Span::raw("  "));
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    fn render_proxy_copy(&mut self, frame: &mut Frame, area: Rect) {
        let main_url = self.main_proxy_url();
        let ag_url = self.ag_proxy_url();
        let rows = [
            ("c", "Основной:   ", main_url, CopySlot::MainProxy, ClickAction::CopyMainProxy),
            ("a", "Antigravity:", ag_url, CopySlot::AgProxy, ClickAction::CopyAgProxy),
        ];

        let mut lines = Vec::with_capacity(2);
        for (idx, (key, title, url, slot, action)) in rows.into_iter().enumerate() {
            let y = area.y + idx as u16;
            if y < area.y + area.height {
                self.hits.push(HitBox {
                    rect: Rect::new(area.x, y, area.width, 1),
                    action,
                });
            }
            let badge = self
                .copy_feedback
                .as_ref()
                .filter(|fb| fb.slot == slot)
                .map(|fb| fb.badge.label());

            let mut spans = vec![
                Span::styled(format!("  [{key}] "), Style::default().fg(Color::Cyan)),
                Span::styled(format!("{title} "), Style::default().fg(Color::Gray)),
                Span::styled(url, Style::default().fg(Color::White)),
            ];
            if let Some(b) = badge {
                spans.push(Span::raw("  "));
                spans.push(Span::styled(
                    b,
                    Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                ));
            }
            lines.push(Line::from(spans));
        }
        frame.render_widget(Paragraph::new(lines), area);
    }

    fn render_toggles(&mut self, frame: &mut Frame, area: Rect) {
        let sys_symbol = self.sysproxy.symbol();
        let sys_color = match self.sysproxy {
            SysproxyDisplay::Applied => Color::Green,
            SysproxyDisplay::NotApplied => Color::DarkGray,
            SysproxyDisplay::Unknown => Color::Yellow,
        };
        let (auto_symbol, auto_color) = if self.standalone || !self.systemd_available {
            ("недоступно", Color::DarkGray)
        } else if self.service_enabled {
            ("✓", Color::Green)
        } else {
            ("—", Color::DarkGray)
        };

        if area.height >= 1 {
            self.hits.push(HitBox {
                rect: Rect::new(area.x, area.y, area.width, 1),
                action: ClickAction::ToggleSysproxy,
            });
        }
        if area.height >= 2 {
            self.hits.push(HitBox {
                rect: Rect::new(area.x, area.y + 1, area.width, 1),
                action: ClickAction::ToggleAutostart,
            });
        }

        let lines = vec![
            Line::from(vec![
                Span::styled("  [p] ", Style::default().fg(Color::Cyan)),
                Span::styled("Системный прокси            ", Style::default().fg(Color::White)),
                Span::styled(sys_symbol, Style::default().fg(sys_color).add_modifier(Modifier::BOLD)),
            ]),
            Line::from(vec![
                Span::styled("  [u] ", Style::default().fg(Color::Cyan)),
                Span::styled("Автозапуск systemd --user   ", Style::default().fg(Color::White)),
                Span::styled(auto_symbol, Style::default().fg(auto_color).add_modifier(Modifier::BOLD)),
            ]),
        ];
        frame.render_widget(Paragraph::new(lines), area);
    }

    fn render_main_footer(&mut self, frame: &mut Frame, area: Rect) {
        let diag_label = match &self.copy_feedback {
            Some(fb) if fb.slot == CopySlot::Diagnostics => fb.badge.label(),
            _ => "Отчёт",
        };
        let diag_color = match &self.copy_feedback {
            Some(fb) if fb.slot == CopySlot::Diagnostics => Color::Green,
            _ => Color::White,
        };

        let row1 = [
            ("[r]", " Проверить", ClickAction::CheckNow, Color::White),
            ("[s]", " Настройки", ClickAction::OpenSettings, Color::White),
            ("[b]", " Подписка", ClickAction::OpenSubscription, Color::White),
        ];
        let row2 = [
            ("[d]", diag_label, ClickAction::CopyDiagnostics, diag_color),
            ("[q]", " Выход", ClickAction::Quit, Color::White),
            ("[l]", " Журнал", ClickAction::OpenLogs, Color::White),
            ("[X]", " Стоп", ClickAction::StopService, Color::Red),
        ];

        let mut lines = Vec::with_capacity(2);
        for (row_idx, items) in [row1.as_slice(), row2.as_slice()].into_iter().enumerate() {
            let y = area.y + row_idx as u16;
            let mut spans = vec![Span::raw(" ")];
            let mut x = area.x + 1;
            for (k, lbl, action, lbl_color) in items {
                let text_lbl = if lbl.starts_with(' ') {
                    (*lbl).to_string()
                } else {
                    format!(" {lbl}")
                };
                let w = (k.chars().count() + text_lbl.chars().count()) as u16;
                if y < area.y + area.height {
                    self.hits.push(HitBox {
                        rect: Rect::new(x, y, w, 1),
                        action: action.clone(),
                    });
                }
                x = x.saturating_add(w + 2);
                spans.push(Span::styled(*k, Style::default().fg(Color::Cyan)));
                spans.push(Span::styled(text_lbl, Style::default().fg(*lbl_color)));
                spans.push(Span::raw("  "));
            }
            lines.push(Line::from(spans));
        }

        frame.render_widget(Paragraph::new(lines), area);
    }

    fn render_settings(&mut self, frame: &mut Frame, area: Rect) {
        let outer = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                " Настройки Hop ",
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ));
        let inner = outer.inner(area);
        frame.render_widget(outer, area);

        let Some(form) = self.settings_form.as_mut() else {
            return;
        };

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(5),    // прокручиваемая форма
                Constraint::Length(1), // статус / ошибка
                Constraint::Length(1), // подсказка
            ])
            .split(inner);

        let body_area = chunks[0];
        let status_area = chunks[1];
        let hint_area = chunks[2];

        let focus_row = form.focus.row_index();
        let visible_rows = body_area.height as usize;
        if focus_row < form.scroll {
            form.scroll = focus_row;
        } else if visible_rows > 0 && focus_row >= form.scroll + visible_rows {
            form.scroll = focus_row + 1 - visible_rows;
        }

        let input_w = body_area.width.saturating_sub(24).max(16) as usize;
        let proxy_input_w = body_area.width.saturating_sub(35).max(12) as usize;

        let mut lines: Vec<(usize, Line<'static>)> = Vec::with_capacity(16);

        lines.push((
            0,
            render_input_row("UDP-сервер:   ", &form.udp_link, form.focus == SettingsField::UdpLink, input_w),
        ));
        lines.push((
            1,
            render_input_row("TCP-сервер:   ", &form.tcp_link, form.focus == SettingsField::TcpLink, input_w),
        ));

        let mut proxy_line = render_input_row(
            "Прокси:       ",
            &form.proxy_link,
            form.focus == SettingsField::ProxyLink,
            proxy_input_w,
        );
        let proxy_btn_x = proxy_line
            .spans
            .iter()
            .map(|s| s.content.chars().count() as u16)
            .sum::<u16>()
            + 1;
        let proxy_btn_text = if form.detecting { "[Поиск…]" } else { "[f Найти]" };
        let proxy_btn_w = proxy_btn_text.chars().count() as u16;
        proxy_line.spans.push(Span::raw(" "));
        proxy_line.spans.push(Span::styled(
            proxy_btn_text,
            if form.focus == SettingsField::DetectProxyBtn {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Cyan)
            },
        ));
        lines.push((2, proxy_line));

        lines.push((
            3,
            Line::from(vec![
                Span::styled("Пресеты:      ", Style::default().fg(Color::Gray)),
                render_checkbox("Gemini", form.presets.gemini, form.focus == SettingsField::PresetGemini),
                Span::raw("  "),
                render_checkbox("Dev ИИ", form.presets.dev_ai, form.focus == SettingsField::PresetDevAi),
                Span::raw("  "),
                render_checkbox("Дизайн", form.presets.design, form.focus == SettingsField::PresetDesign),
            ]),
        ));

        lines.push((
            4,
            Line::from(render_checkbox(
                "Все сервисы Google через Hop",
                form.proxy_all_google,
                form.focus == SettingsField::ProxyAllGoogle,
            )),
        ));

        let dns = &form.smart_dns;
        lines.push((
            SettingsField::SmartDnsEnabled.row_index(),
            Line::from(render_checkbox(
                "Включить Smart DNS",
                dns.enabled,
                form.focus == SettingsField::SmartDnsEnabled,
            )),
        ));
        let dns_url_label = if form.smart_dns_url.value.trim().is_empty() {
            "HTTPS-адрес (MagicDNS): "
        } else {
            "HTTPS-адрес:  "
        };
        lines.push((
            SettingsField::SmartDnsUrl.row_index(),
            render_input_row(
                dns_url_label,
                &form.smart_dns_url,
                form.focus == SettingsField::SmartDnsUrl,
                input_w,
            ),
        ));
        for (field, label, selected) in [
            (SettingsField::SmartDnsGoogle, "Google и вход в аккаунт", dns.google),
            (SettingsField::SmartDnsOpenAi, "OpenAI и ChatGPT", dns.openai),
            (SettingsField::SmartDnsClaude, "Claude", dns.claude),
        ] {
            lines.push((
                field.row_index(),
                Line::from(vec![
                    Span::raw("  "),
                    render_checkbox(label, selected, form.focus == field),
                ]),
            ));
        }

        lines.push((
            10,
            render_input_row(
                "Свои домены:  ",
                &form.custom_domains,
                form.focus == SettingsField::CustomDomains,
                input_w,
            ),
        ));

        lines.push((
            11,
            Line::from(vec![
                Span::styled("Проверять:    ", Style::default().fg(Color::Gray)),
                render_checkbox(
                    "Anthropic",
                    form.check_targets.anthropic,
                    form.focus == SettingsField::TargetAnthropic,
                ),
                Span::raw("  "),
                render_checkbox(
                    "OpenAI",
                    form.check_targets.openai,
                    form.focus == SettingsField::TargetOpenAi,
                ),
                Span::raw("  "),
                render_checkbox(
                    "AG",
                    form.check_targets.antigravity,
                    form.focus == SettingsField::TargetAntigravity,
                ),
            ]),
        ));

        lines.push((
            12,
            render_input_row("Основной порт:", &form.main_port, form.focus == SettingsField::MainPort, 10),
        ));
        lines.push((
            13,
            render_input_row("Порт AG:      ", &form.ag_port, form.focus == SettingsField::AgPort, 10),
        ));

        let save_label = if form.saving { " [Сохранение…] " } else { " [Сохранить] " };
        lines.push((
            14,
            Line::from(vec![
                Span::raw("              "),
                Span::styled(
                    save_label,
                    if form.focus == SettingsField::SaveBtn {
                        Style::default().fg(Color::Black).bg(Color::Green).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::Green)
                    },
                ),
                Span::raw("  "),
                Span::styled(
                    " [Отмена] ",
                    if form.focus == SettingsField::CancelBtn {
                        Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::Yellow)
                    },
                ),
            ]),
        ));

        lines.push((
            15,
            Line::from(vec![
                Span::styled("Профиль .hop: ", Style::default().fg(Color::Gray)),
                Span::styled(
                    "[e Экспорт .hop]",
                    if form.focus == SettingsField::ExportBtn {
                        Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::Cyan)
                    },
                ),
                Span::raw("  "),
                Span::styled(
                    "[i Импорт .hop]",
                    if form.focus == SettingsField::ImportBtn {
                        Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::Cyan)
                    },
                ),
            ]),
        ));

        let visible: Vec<Line<'static>> = lines
            .into_iter()
            .skip(form.scroll)
            .take(visible_rows)
            .enumerate()
            .map(|(vis_idx, (row_id, line))| {
                let y = body_area.y + vis_idx as u16;
                match row_id {
                    0 => self.hits.push(HitBox {
                        rect: Rect::new(body_area.x, y, body_area.width, 1),
                        action: ClickAction::FocusSettingsField(SettingsField::UdpLink),
                    }),
                    1 => self.hits.push(HitBox {
                        rect: Rect::new(body_area.x, y, body_area.width, 1),
                        action: ClickAction::FocusSettingsField(SettingsField::TcpLink),
                    }),
                    2 => {
                        let split = proxy_btn_x.min(body_area.width);
                        self.hits.push(HitBox {
                            rect: Rect::new(body_area.x, y, split, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::ProxyLink),
                        });
                        self.hits.push(HitBox {
                            rect: Rect::new(body_area.x + split, y, proxy_btn_w, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::DetectProxyBtn),
                        });
                    }
                    3 => {
                        let x0 = body_area.x + 14;
                        self.hits.push(HitBox {
                            rect: Rect::new(x0, y, 12, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::PresetGemini),
                        });
                        self.hits.push(HitBox {
                            rect: Rect::new(x0 + 12, y, 12, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::PresetDevAi),
                        });
                        self.hits.push(HitBox {
                            rect: Rect::new(x0 + 24, y, 12, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::PresetDesign),
                        });
                    }
                    4 => self.hits.push(HitBox {
                        rect: Rect::new(
                            body_area.x,
                            y,
                            line.width().min(usize::from(body_area.width)) as u16,
                            1,
                        ),
                        action: ClickAction::FocusSettingsField(SettingsField::ProxyAllGoogle),
                    }),
                    5..=9 => {
                        let field = match row_id {
                            5 => SettingsField::SmartDnsEnabled,
                            6 => SettingsField::SmartDnsUrl,
                            7 => SettingsField::SmartDnsGoogle,
                            8 => SettingsField::SmartDnsOpenAi,
                            _ => SettingsField::SmartDnsClaude,
                        };
                        self.hits.push(HitBox {
                            rect: Rect::new(
                                body_area.x,
                                y,
                                line.width().min(usize::from(body_area.width)) as u16,
                                1,
                            ),
                            action: ClickAction::FocusSettingsField(field),
                        });
                    }
                    10 => self.hits.push(HitBox {
                        rect: Rect::new(body_area.x, y, body_area.width, 1),
                        action: ClickAction::FocusSettingsField(SettingsField::CustomDomains),
                    }),
                    11 => {
                        let x0 = body_area.x + 14;
                        self.hits.push(HitBox {
                            rect: Rect::new(x0, y, 15, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::TargetAnthropic),
                        });
                        self.hits.push(HitBox {
                            rect: Rect::new(x0 + 15, y, 12, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::TargetOpenAi),
                        });
                        self.hits.push(HitBox {
                            rect: Rect::new(x0 + 27, y, 10, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::TargetAntigravity),
                        });
                    }
                    12 => self.hits.push(HitBox {
                        rect: Rect::new(body_area.x, y, body_area.width, 1),
                        action: ClickAction::FocusSettingsField(SettingsField::MainPort),
                    }),
                    13 => self.hits.push(HitBox {
                        rect: Rect::new(body_area.x, y, body_area.width, 1),
                        action: ClickAction::FocusSettingsField(SettingsField::AgPort),
                    }),
                    14 => {
                        let x0 = body_area.x + 14;
                        self.hits.push(HitBox {
                            rect: Rect::new(x0, y, 14, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::SaveBtn),
                        });
                        self.hits.push(HitBox {
                            rect: Rect::new(x0 + 15, y, 12, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::CancelBtn),
                        });
                    }
                    15 => {
                        let x0 = body_area.x + 14;
                        self.hits.push(HitBox {
                            rect: Rect::new(x0, y, 16, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::ExportBtn),
                        });
                        self.hits.push(HitBox {
                            rect: Rect::new(x0 + 18, y, 15, 1),
                            action: ClickAction::FocusSettingsField(SettingsField::ImportBtn),
                        });
                    }
                    _ => {}
                }
                line
            })
            .collect();

        frame.render_widget(Paragraph::new(visible), body_area);

        let form_ref = self.settings_form.as_ref().unwrap();
        if let Some(prompt) = &form_ref.profile_prompt {
            let label = match prompt.mode {
                ProfilePromptMode::Export => {
                    if prompt.include_servers {
                        "Экспорт (+серв): "
                    } else {
                        "Экспорт (настр): "
                    }
                }
                ProfilePromptMode::Import => "Импорт (.hop):  ",
            };
            let label_w = label.chars().count() as u16;
            let path_w = status_area.width.saturating_sub(label_w + 3).max(10) as usize;
            let prompt_line = render_input_row(label, &prompt.path, true, path_w);
            frame.render_widget(Paragraph::new(prompt_line), status_area);

            let hint = if let Some(err) = &form_ref.error {
                Line::from(Span::styled(
                    truncate_chars(err, hint_area.width as usize),
                    Style::default().fg(Color::Red),
                ))
            } else if prompt.mode == ProfilePromptMode::Export {
                Line::from(vec![
                    Span::styled("Enter", Style::default().fg(Color::Cyan)),
                    Span::styled(" сохранить  ", Style::default().fg(Color::DarkGray)),
                    Span::styled("Tab", Style::default().fg(Color::Cyan)),
                    Span::styled(" серверы: да/нет  ", Style::default().fg(Color::DarkGray)),
                    Span::styled("Esc", Style::default().fg(Color::Cyan)),
                    Span::styled(" отмена", Style::default().fg(Color::DarkGray)),
                ])
            } else {
                Line::from(vec![
                    Span::styled("Enter", Style::default().fg(Color::Cyan)),
                    Span::styled(" импорт  ", Style::default().fg(Color::DarkGray)),
                    Span::styled("Tab", Style::default().fg(Color::Cyan)),
                    Span::styled(
                        if prompt.allow_custom_dns { " сторонний DNS: да" } else { " сторонний DNS: нет" },
                        Style::default().fg(Color::Gray),
                    ),
                ])
            };
            frame.render_widget(Paragraph::new(hint), hint_area);
        } else {
            let status_line = if let Some(err) = &form_ref.error {
                Line::from(Span::styled(
                    truncate_chars(err, status_area.width as usize),
                    Style::default().fg(Color::Red),
                ))
            } else if let Some(info) = &form_ref.info {
                Line::from(Span::styled(
                    truncate_chars(info, status_area.width as usize),
                    Style::default().fg(Color::Green),
                ))
            } else if form_ref.focus == SettingsField::SmartDnsUrl {
                Line::from("Пустой адрес — MagicDNS")
            } else if form_ref.focus == SettingsField::SmartDnsGoogle {
                Line::from("YouTube — только вход в аккаунт")
            } else {
                Line::from("")
            };
            frame.render_widget(Paragraph::new(status_line), status_area);

            let (action_key, action) = if form_ref.focus.is_checkbox() {
                ("Пробел", " вкл/выкл  ")
            } else {
                ("Ctrl+F", " автопоиск  ")
            };
            let hint = Line::from(vec![
                Span::styled("Tab/↑↓", Style::default().fg(Color::Cyan)),
                Span::styled(" поле  ", Style::default().fg(Color::DarkGray)),
                Span::styled(action_key, Style::default().fg(Color::Cyan)),
                Span::styled(action, Style::default().fg(Color::DarkGray)),
                Span::styled("Ctrl+S", Style::default().fg(Color::Cyan)),
                Span::styled(" сохранить  ", Style::default().fg(Color::DarkGray)),
                Span::styled("Esc", Style::default().fg(Color::Cyan)),
                Span::styled(" назад", Style::default().fg(Color::DarkGray)),
            ]);
            frame.render_widget(Paragraph::new(hint), hint_area);
        }

        if let Some(picker) = &form_ref.picker {
            let popup_w = area.width.min(58).max(40);
            let popup_h = (picker.items.len() as u16 + 4).min(area.height.saturating_sub(2));
            let px = area.x + (area.width.saturating_sub(popup_w)) / 2;
            let py = area.y + (area.height.saturating_sub(popup_h)) / 2;
            let popup_rect = Rect::new(px, py, popup_w, popup_h);
            frame.render_widget(Clear, popup_rect);
            let block = Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(" Выберите локальный прокси ");
            let p_inner = block.inner(popup_rect);
            frame.render_widget(block, popup_rect);

            let items: Vec<Line<'static>> = picker
                .items
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let sel = i == picker.selected;
                    let prefix = if sel { "▸ " } else { "  " };
                    let auth = if p.needs_auth { " (auth)" } else { "" };
                    Line::from(Span::styled(
                        format!("{prefix}{}{auth}", p.link),
                        if sel {
                            Style::default().fg(Color::Black).bg(Color::Cyan)
                        } else {
                            Style::default().fg(Color::White)
                        },
                    ))
                })
                .collect();
            frame.render_widget(Paragraph::new(items), p_inner);
        }
    }

    fn render_logs(&mut self, frame: &mut Frame, area: Rect) {
        let outer = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                " Журнал Hop ",
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ));
        let inner = outer.inner(area);
        frame.render_widget(outer, area);

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1), // вкладки
                Constraint::Length(1), // разделитель
                Constraint::Min(4),    // строки лога
                Constraint::Length(1), // футер
            ])
            .split(inner);

        let tab_area = chunks[0];
        let div_area = chunks[1];
        let log_area = chunks[2];
        let footer_area = chunks[3];

        self.hits.push(HitBox {
            rect: Rect::new(tab_area.x + 1, tab_area.y, 11, 1),
            action: ClickAction::SelectLogTab(LogTab::Hop),
        });
        self.hits.push(HitBox {
            rect: Rect::new(tab_area.x + 13, tab_area.y, 16, 1),
            action: ClickAction::SelectLogTab(LogTab::SingBox),
        });

        let tabs = Line::from(vec![
            Span::raw(" "),
            Span::styled(
                " hop.log ",
                if self.logs.tab == LogTab::Hop {
                    Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::Gray)
                },
            ),
            Span::raw("   "),
            Span::styled(
                " sing-box.log ",
                if self.logs.tab == LogTab::SingBox {
                    Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::Gray)
                },
            ),
            Span::styled(
                "   (Tab переключить)",
                Style::default().fg(Color::DarkGray),
            ),
        ]);
        frame.render_widget(Paragraph::new(tabs), tab_area);
        render_divider(frame, div_area);

        self.logs.viewport_height = log_area.height.max(1) as usize;
        if self.logs.follow_tail {
            self.logs.jump_to_bottom();
        } else {
            self.logs.clamp_scroll();
        }

        let lines = self.logs.active_lines();
        if lines.is_empty() {
            frame.render_widget(
                Paragraph::new(Span::styled(
                    "  Журнал пуст или файл ещё не создан.",
                    Style::default().fg(Color::DarkGray),
                )),
                log_area,
            );
        } else {
            let visible: Vec<Line<'static>> = lines
                .iter()
                .skip(self.logs.scroll)
                .take(log_area.height as usize)
                .map(|l| Line::from(Span::raw(l.clone())))
                .collect();
            frame.render_widget(Paragraph::new(visible).wrap(Wrap { trim: false }), log_area);
        }

        let diag_label = match &self.copy_feedback {
            Some(fb) if fb.slot == CopySlot::Diagnostics => fb.badge.label(),
            _ => "Диагностика",
        };
        let diag_color = match &self.copy_feedback {
            Some(fb) if fb.slot == CopySlot::Diagnostics => Color::Green,
            _ => Color::White,
        };

        let diag_suffix = format!(" {diag_label}  ");
        let r_w = ("[r]".chars().count() + " Обновить".chars().count()) as u16;
        let d_w = ("[d]".chars().count() + 1 + diag_label.chars().count()) as u16;
        let esc_w = ("[Esc]".chars().count() + " Назад".chars().count()) as u16;

        let x_r = footer_area.x + 1;
        let x_d = x_r + r_w + 2;
        let x_esc = x_d + d_w + 2;

        self.hits.push(HitBox {
            rect: Rect::new(x_r, footer_area.y, r_w, 1),
            action: ClickAction::RefreshLogs,
        });
        self.hits.push(HitBox {
            rect: Rect::new(x_d, footer_area.y, d_w, 1),
            action: ClickAction::CopyDiagnostics,
        });
        self.hits.push(HitBox {
            rect: Rect::new(x_esc, footer_area.y, esc_w, 1),
            action: ClickAction::BackToMain,
        });

        let footer = Line::from(vec![
            Span::raw(" "),
            Span::styled("[r]", Style::default().fg(Color::Cyan)),
            Span::styled(" Обновить  ", Style::default().fg(Color::White)),
            Span::styled("[d]", Style::default().fg(Color::Cyan)),
            Span::styled(diag_suffix, Style::default().fg(diag_color)),
            Span::styled("[Esc]", Style::default().fg(Color::Cyan)),
            Span::styled(" Назад  ", Style::default().fg(Color::White)),
            Span::styled("↑↓/PgUp/PgDn", Style::default().fg(Color::DarkGray)),
        ]);
        frame.render_widget(Paragraph::new(footer), footer_area);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextInputKeyOutcome {
    Ignored,
    Moved,
    Edited,
}

fn apply_text_input_key(inp: &mut TextInput, key: KeyEvent) -> TextInputKeyOutcome {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('u') {
        inp.clear();
        return TextInputKeyOutcome::Edited;
    }
    match key.code {
        KeyCode::Left => {
            inp.move_left();
            TextInputKeyOutcome::Moved
        }
        KeyCode::Right => {
            inp.move_right();
            TextInputKeyOutcome::Moved
        }
        KeyCode::Home => {
            inp.move_home();
            TextInputKeyOutcome::Moved
        }
        KeyCode::End => {
            inp.move_end();
            TextInputKeyOutcome::Moved
        }
        KeyCode::Backspace => {
            inp.backspace();
            TextInputKeyOutcome::Edited
        }
        KeyCode::Delete => {
            inp.delete();
            TextInputKeyOutcome::Edited
        }
        KeyCode::Char(c)
            if !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
        {
            inp.insert_char(c);
            TextInputKeyOutcome::Edited
        }
        _ => TextInputKeyOutcome::Ignored,
    }
}

fn render_divider(frame: &mut Frame, area: Rect) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let line = "─".repeat(area.width as usize);
    frame.render_widget(
        Paragraph::new(Span::styled(line, Style::default().fg(Color::DarkGray))),
        area,
    );
}

fn render_checkbox(label: &str, checked: bool, focused: bool) -> Span<'static> {
    let mark = if checked { "x" } else { " " };
    let text = format!("[{mark}] {label}");
    if focused {
        Span::styled(
            text,
            Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD),
        )
    } else if checked {
        Span::styled(text, Style::default().fg(Color::Green))
    } else {
        Span::styled(text, Style::default().fg(Color::White))
    }
}

fn render_input_row(
    label: &str,
    input: &TextInput,
    focused: bool,
    max_width: usize,
) -> Line<'static> {
    let chars: Vec<char> = input.value.chars().collect();
    let total = chars.len();
    let w = max_width.max(6);

    let start = if total <= w {
        0
    } else if input.cursor >= w {
        (input.cursor + 1).saturating_sub(w)
    } else {
        0
    };
    let end = (start + w).min(total);
    let slice: String = chars[start..end].iter().collect();

    let mut spans = vec![Span::styled(label.to_string(), Style::default().fg(Color::Gray))];
    if focused {
        let rel_cursor = input.cursor.saturating_sub(start);
        let slice_chars: Vec<char> = slice.chars().collect();
        let before: String = slice_chars[..rel_cursor.min(slice_chars.len())].iter().collect();
        let at_cursor = slice_chars.get(rel_cursor).copied().unwrap_or(' ');
        let after: String = if rel_cursor < slice_chars.len() {
            slice_chars[rel_cursor + 1..].iter().collect()
        } else {
            String::new()
        };
        let pad_len = w.saturating_sub(slice_chars.len().max(rel_cursor + 1));
        spans.push(Span::styled("[", Style::default().fg(Color::Gray)));
        spans.push(Span::styled(before, Style::default().fg(Color::White)));
        spans.push(Span::styled(
            at_cursor.to_string(),
            Style::default().fg(Color::Black).bg(Color::Cyan),
        ));
        spans.push(Span::styled(after, Style::default().fg(Color::White)));
        if pad_len > 0 {
            spans.push(Span::styled(" ".repeat(pad_len), Style::default().fg(Color::DarkGray)));
        }
        spans.push(Span::styled("]", Style::default().fg(Color::Gray)));
    } else {
        let shown = if slice.is_empty() {
            "(пусто)".to_string()
        } else {
            slice
        };
        let color = if input.value.is_empty() {
            Color::DarkGray
        } else {
            Color::White
        };
        spans.push(Span::styled("[", Style::default().fg(Color::Gray)));
        spans.push(Span::styled(shown, Style::default().fg(color)));
        spans.push(Span::styled("]", Style::default().fg(Color::Gray)));
    }
    Line::from(spans)
}

fn rect_contains(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.x.saturating_add(r.width) && y >= r.y && y < r.y.saturating_add(r.height)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn has_any_server(snap: &SnapshotDto) -> bool {
    snap.own_name.is_some()
        || snap.own_udp_name.is_some()
        || snap.fallback_name.is_some()
        || snap.proxy_name.is_some()
        || snap.subscription_active
}

pub fn snapshot_level(dto: &SnapshotDto) -> Level {
    let mut snap = Snapshot::new(
        dto.setting,
        dto.targets,
        dto.own_name.clone(),
        dto.own_udp_name.clone(),
    )
    .with_proxy_name(dto.proxy_name.clone());
    snap.fallback_name = dto.fallback_name.clone();
    snap.singbox.ready = dto.singbox.ready;
    snap.singbox.error = dto.singbox.error.clone();
    snap.current = dto.current.map(Into::into);
    snap.own_check = dto.own_check.map(dto_to_check);
    snap.own_udp_check = dto.own_udp_check.map(dto_to_check);
    snap.fallback_check = dto.fallback_check.map(dto_to_check);
    snap.proxy_check = dto.proxy_check.map(dto_to_check);
    snap.config_error = dto.config_error.clone();
    snap.subscription_active = dto.subscription_active;
    snap.subscription_healthy = dto.subscription_healthy;
    snap.level()
}

fn dto_to_check(d: ExitCheckDto) -> hop_core::state::ExitCheck {
    hop_core::state::ExitCheck {
        anthropic: d.anthropic.map(dto_to_probe),
        openai: d.openai.map(dto_to_probe),
        antigravity: d.antigravity.map(dto_to_probe),
    }
}

fn dto_to_probe(p: ProbeResultDto) -> hop_core::state::ProbeResult {
    hop_core::state::ProbeResult {
        verdict: match p.verdict {
            VerdictDto::Allows => hop_core::state::Verdict::Allows,
            VerdictDto::Blocked => hop_core::state::Verdict::Blocked,
            VerdictDto::Error(c) => hop_core::state::Verdict::Error(c),
            VerdictDto::NoConnection => hop_core::state::Verdict::NoConnection,
        },
        latency_ms: p.latency_ms,
    }
}

fn active_exit_label(snap: &SnapshotDto) -> String {
    if !has_any_server(snap) {
        return "Сервер не настроен".to_string();
    }
    match snap.current {
        Some(ExitKindDto::OwnUdp) => match &snap.own_udp_name {
            Some(n) => format!("UDP · {n}"),
            None => "UDP".to_string(),
        },
        Some(ExitKindDto::Own) => match &snap.own_name {
            Some(n) => format!("TCP · {n}"),
            None => "TCP".to_string(),
        },
        Some(ExitKindDto::Fallback) => match &snap.fallback_name {
            Some(n) => format!("Резервный TCP · {n}"),
            None => "Резервный TCP".to_string(),
        },
        Some(ExitKindDto::Proxy) => match &snap.proxy_name {
            Some(n) => format!("Прокси · {n}"),
            None => "Прокси".to_string(),
        },
        None if snap.subscription_active => "Подписка для выбранных сервисов".to_string(),
        None => {
            if snap.singbox.ready {
                "Ожидание проверки…".to_string()
            } else {
                "Запуск sing-box…".to_string()
            }
        }
    }
}

fn service_mode_label(mode: &str, standalone: bool) -> &'static str {
    if standalone || mode == "standalone" {
        "standalone"
    } else if mode == "systemd" {
        "systemd --user"
    } else if mode == "pid" {
        "PID-демон"
    } else {
        "демон"
    }
}

fn enabled_services_list(snap: &SnapshotDto) -> Vec<(&'static str, Option<ProbeResultDto>)> {
    let check = match snap.current {
        Some(ExitKindDto::Own) => snap.own_check,
        Some(ExitKindDto::OwnUdp) => snap.own_udp_check,
        Some(ExitKindDto::Fallback) => snap.fallback_check,
        Some(ExitKindDto::Proxy) => snap.proxy_check,
        None => None,
    };
    let mut out = Vec::with_capacity(3);
    if snap.targets.anthropic {
        out.push(("Anthropic", check.and_then(|c| c.anthropic)));
    }
    if snap.targets.openai {
        out.push(("OpenAI", check.and_then(|c| c.openai)));
    }
    if snap.targets.antigravity {
        out.push(("Antigravity", check.and_then(|c| c.antigravity)));
    }
    out
}

fn format_probe(probe: Option<ProbeResultDto>) -> (String, Color) {
    match probe {
        None => ("…".to_string(), Color::DarkGray),
        Some(ProbeResultDto {
            verdict: VerdictDto::Allows,
            latency_ms: Some(ms),
        }) => (format!("✓ {ms} мс"), Color::Green),
        Some(ProbeResultDto {
            verdict: VerdictDto::Allows,
            latency_ms: None,
        }) => ("✓ ок".to_string(), Color::Green),
        Some(ProbeResultDto {
            verdict: VerdictDto::Blocked,
            ..
        }) => ("✗ блок 403".to_string(), Color::Red),
        Some(ProbeResultDto {
            verdict: VerdictDto::Error(c),
            ..
        }) => (format!("✗ ошибка {c}"), Color::Red),
        Some(ProbeResultDto {
            verdict: VerdictDto::NoConnection,
            ..
        }) => ("✗ нет связи".to_string(), Color::Red),
    }
}

fn format_notice(n: &NoticeDto, snap: &SnapshotDto) -> (String, bool) {
    match n {
        NoticeDto::ExitSwitched(k) => {
            let name = match k {
                ExitKindDto::OwnUdp => snap.own_udp_name.as_deref().unwrap_or("UDP"),
                ExitKindDto::Own => snap.own_name.as_deref().unwrap_or("TCP"),
                ExitKindDto::Fallback => snap.fallback_name.as_deref().unwrap_or("Резервный TCP"),
                ExitKindDto::Proxy => snap.proxy_name.as_deref().unwrap_or("Прокси"),
            };
            (format!("Выход переключён: {name}"), false)
        }
        NoticeDto::AllBad => ("Нет связи ни через один сервер".into(), true),
        NoticeDto::Recovered => ("Связь восстановлена".into(), false),
        NoticeDto::ConfigRejected(e) => (format!("Конфиг отклонён: {e}"), true),
        NoticeDto::UpdateAvailable(u) => (format!("Доступно обновление v{}", u.version), false),
    }
}

/// Запускает интерактивный TUI Hop (подключение к демону или `--standalone`).
#[cfg(target_os = "linux")]
pub fn run(standalone: bool) -> anyhow::Result<()> {
    linux_runner::run_tui(standalone)
}

#[cfg(not(target_os = "linux"))]
pub fn run(_standalone: bool) -> anyhow::Result<()> {
    anyhow::bail!("TUI Hop поддерживается только на Linux")
}

#[cfg(target_os = "linux")]
mod linux_runner {
    use std::io::{self, BufReader};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};
    use crossterm::cursor::Show;
    use crossterm::event::{
        self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste,
        EnableMouseCapture, Event as TermEvent,
    };
    use crossterm::execute;
    use crossterm::terminal::{
        EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
    };
    use hop_core::diag::read_tail_utf8;
    use hop_core::pac::PAC_URL;
    use hop_core::profile::HopProfile;
    use hop_core::state::Event as CoreEvent;
    use hop_core::{Core, Platform};
    use ratatui::Terminal;
    use ratatui::backend::CrosstermBackend;

    use super::{App, CopySlot, SysproxyDisplay, UiCommand};
    use crate::clipboard;
    use crate::ipc::unix::{read_json_line, send_request, write_json_line};
    use crate::ipc::{
        DaemonEvent, DaemonState, DetectedProxyDto, NoticeDto, Request, Response, SnapshotDto,
        UserConfigDto,
    };
    use crate::paths::{LinuxPaths, expand_user_path};
    use crate::platform::LinuxPlatform;
    use crate::service::{self, ServiceManager};
    use crate::subscription::{Action as SubscriptionAction, Reply as SubscriptionReply};
    use crate::sysproxy;

    static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);

    struct TerminalGuard;

    impl TerminalGuard {
        fn enter() -> Result<Self> {
            install_panic_hook();
            enable_raw_mode()?;
            TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
            if let Err(e) = execute!(
                io::stdout(),
                EnterAlternateScreen,
                EnableMouseCapture,
                EnableBracketedPaste
            ) {
                TERMINAL_ACTIVE.store(false, Ordering::SeqCst);
                let _ = disable_raw_mode();
                return Err(e.into());
            }
            Ok(Self)
        }
    }

    impl Drop for TerminalGuard {
        fn drop(&mut self) {
            TERMINAL_ACTIVE.store(false, Ordering::SeqCst);
            let _ = execute!(
                io::stdout(),
                DisableBracketedPaste,
                DisableMouseCapture,
                LeaveAlternateScreen,
                Show
            );
            let _ = disable_raw_mode();
        }
    }

    fn install_panic_hook() {
        use std::sync::Once;
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                if TERMINAL_ACTIVE.swap(false, Ordering::SeqCst) {
                    let _ = execute!(
                        io::stdout(),
                        DisableBracketedPaste,
                        DisableMouseCapture,
                        LeaveAlternateScreen,
                        Show
                    );
                    let _ = disable_raw_mode();
                }
                prev(info);
            }));
        });
    }

    enum BackendMsg {
        Event(DaemonEvent),
        SaveResult(Result<(), String>),
        ExportProfileResult(Result<String, String>),
        ImportProfileResult(Result<(bool, UserConfigDto), String>),
        DetectedProxies(Result<Vec<DetectedProxyDto>, String>),
        Diagnostics(Result<String, String>),
        SubscriptionResult(Result<SubscriptionReply, String>, bool),
        CommandError(String),
        LogsLoaded(Option<String>, Option<String>),
        Disconnected,
    }

    enum Backend {
        Daemon {
            paths: LinuxPaths,
        },
        Standalone {
            core: Arc<Core>,
            platform: Arc<LinuxPlatform>,
        },
    }

    pub fn run_tui(standalone: bool) -> Result<()> {
        let paths = LinuxPaths::resolve()?;

        let (tx, rx) = mpsc::channel::<BackendMsg>();
        let (initial_state, backend, systemd_available, service_enabled) = if standalone {
            let sing_box_exe = paths.find_sing_box().context(
                "не найден бинарник sing-box (проверьте PATH или ~/.local/share/hop/bin/sing-box)",
            )?;
            let core_paths = paths.to_core(sing_box_exe);
            let platform = Arc::new(LinuxPlatform::with_paths(paths.clone()));
            let core = Arc::new(Core::start(core_paths, platform.clone())?);

            let init_state = build_standalone_state(&core, &platform);
            let core_rx = core.subscribe();
            let core_sub = core.clone();
            let plat_sub = platform.clone();
            let tx_sub = tx.clone();
            thread::spawn(move || {
                while let Ok(ev) = core_rx.recv() {
                    let dev = match ev {
                        CoreEvent::Changed(snap) => DaemonEvent::State(DaemonState {
                            snapshot: SnapshotDto::from(&snap),
                            config: UserConfigDto::from(core_sub.current_config()),
                            system_proxy_setting: core_sub.system_proxy_enabled(),
                            sysproxy_applied: plat_sub.sysproxy_is_applied(),
                            service_mode: "standalone".into(),
                            service_enabled: false,
                        }),
                        CoreEvent::Notice(n) => DaemonEvent::Notice(NoticeDto::from(&n)),
                    };
                    if tx_sub.send(BackendMsg::Event(dev)).is_err() {
                        break;
                    }
                }
            });

            (
                init_state,
                Backend::Standalone { core, platform },
                false,
                false,
            )
        } else {
            service::start_or_spawn(&paths)?;
            let sock_path = paths.socket_path();
            let mut stream = UnixStream::connect(&sock_path).with_context(|| {
                format!("не удалось подключиться к сокету {}", sock_path.display())
            })?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            write_json_line(&mut stream, &Request::Subscribe)?;
            let mut reader = BufReader::new(stream);
            let init_state = match read_json_line::<Response>(&mut reader)? {
                Some(Response::State(s)) => s,
                Some(Response::Error(e)) => anyhow::bail!("ошибка демона: {e}"),
                other => anyhow::bail!("неожиданный ответ демона при подписке: {other:?}"),
            };

            let tx_sub = tx.clone();
            thread::spawn(move || {
                loop {
                    match read_json_line::<Response>(&mut reader) {
                        Ok(Some(Response::Event(ev))) => {
                            if tx_sub.send(BackendMsg::Event(ev)).is_err() {
                                break;
                            }
                        }
                        Ok(Some(Response::State(s))) => {
                            if tx_sub.send(BackendMsg::Event(DaemonEvent::State(s))).is_err() {
                                break;
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => {
                            let _ = tx_sub.send(BackendMsg::Disconnected);
                            break;
                        }
                    }
                }
            });

            let hop_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
            let svc = ServiceManager::new(paths.clone(), hop_exe);
            let sd_avail = svc.systemd_info().available;
            let sd_enabled = svc.is_enabled();

            (
                init_state,
                Backend::Daemon {
                    paths: paths.clone(),
                },
                sd_avail,
                sd_enabled,
            )
        };

        let sysproxy_disp = SysproxyDisplay::from_status(&sysproxy::status(&paths, PAC_URL));
        let mut app = App::new(
            initial_state,
            standalone,
            sysproxy_disp,
            systemd_available,
            service_enabled,
        );

        let _guard = TerminalGuard::enter()?;
        let backend_term = CrosstermBackend::new(io::stdout());
        let mut terminal = Terminal::new(backend_term)?;
        terminal.clear()?;

        let backend = Arc::new(backend);
        let res = run_event_loop(&mut terminal, &mut app, &paths, &backend, &tx, &rx);

        if let Backend::Standalone { core, .. } = backend.as_ref() {
            core.shutdown();
        }
        res
    }

    fn build_standalone_state(core: &Core, platform: &LinuxPlatform) -> DaemonState {
        DaemonState {
            snapshot: SnapshotDto::from(&core.snapshot()),
            config: UserConfigDto::from(core.current_config()),
            system_proxy_setting: core.system_proxy_enabled(),
            sysproxy_applied: platform.sysproxy_is_applied(),
            service_mode: "standalone".into(),
            service_enabled: false,
        }
    }

    fn run_event_loop(
        terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
        app: &mut App,
        paths: &LinuxPaths,
        backend: &Arc<Backend>,
        tx: &mpsc::Sender<BackendMsg>,
        rx: &mpsc::Receiver<BackendMsg>,
    ) -> Result<()> {
        let mut last_sysproxy_poll = Instant::now();

        while !app.should_quit {
            let now = Instant::now();
            app.tick(now);

            while let Ok(msg) = rx.try_recv() {
                match msg {
                    BackendMsg::Event(ev) => {
                        app.apply_event(ev, now);
                        app.sysproxy =
                            SysproxyDisplay::from_status(&sysproxy::status(paths, PAC_URL));
                    }
                    BackendMsg::SaveResult(r) => app.on_save_result(r, now),
                    BackendMsg::ExportProfileResult(r) => app.on_export_profile_result(r, now),
                    BackendMsg::ImportProfileResult(r) => app.on_import_profile_result(r, now),
                    BackendMsg::DetectedProxies(Ok(list)) => app.on_detected_proxies(list),
                    BackendMsg::DetectedProxies(Err(e)) => {
                        if let Some(form) = app.settings_form.as_mut() {
                            form.detecting = false;
                            form.error = Some(e);
                        }
                    }
                    BackendMsg::Diagnostics(Ok(report)) => {
                        let outcome = clipboard::copy_text(&report);
                        app.set_copy_outcome(CopySlot::Diagnostics, outcome, now);
                    }
                    BackendMsg::Diagnostics(Err(e)) => {
                        app.set_banner(format!("Диагностика: {e}"), true, now);
                    }
                    BackendMsg::SubscriptionResult(result, checking) => app.subscription.receive(result, checking),
                    BackendMsg::CommandError(e) => {
                        app.set_banner(e, true, now);
                    }
                    BackendMsg::LogsLoaded(hop, sb) => {
                        app.logs.set_lines(hop, sb);
                    }
                    BackendMsg::Disconnected => {
                        if !app.stop_service {
                            app.set_banner("Связь с демоном потеряна", true, now);
                        }
                    }
                }
            }

            if last_sysproxy_poll.elapsed() >= Duration::from_secs(3) {
                last_sysproxy_poll = now;
                app.sysproxy = SysproxyDisplay::from_status(&sysproxy::status(paths, PAC_URL));
            }

            terminal.draw(|f| app.render(f))?;

            if event::poll(Duration::from_millis(80))? {
                match event::read()? {
                    TermEvent::Key(k) => {
                        if let Some(cmd) = app.handle_key(k, Instant::now()) {
                            dispatch_cmd(cmd, app, paths, backend, tx);
                        }
                    }
                    TermEvent::Mouse(m) => {
                        if let Some(cmd) = app.handle_mouse(m, Instant::now()) {
                            dispatch_cmd(cmd, app, paths, backend, tx);
                        }
                    }
                    TermEvent::Paste(text) => {
                        app.handle_paste(&text);
                    }
                    TermEvent::Resize(_, _) => {}
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn dispatch_cmd(
        cmd: UiCommand,
        app: &mut App,
        paths: &LinuxPaths,
        backend: &Arc<Backend>,
        tx: &mpsc::Sender<BackendMsg>,
    ) {
        let now = Instant::now();
        match cmd {
            UiCommand::Quit => {}
            UiCommand::StopServiceAndQuit => match backend.as_ref() {
                Backend::Daemon { paths } => {
                    let _ = send_request(&paths.socket_path(), &Request::Shutdown);
                    let hop_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
                    let svc = ServiceManager::new(paths.clone(), hop_exe);
                    let _ = svc.stop();
                }
                Backend::Standalone { .. } => {}
            },
            UiCommand::CopyProxy { slot, text } => {
                let outcome = clipboard::copy_text(&text);
                app.set_copy_outcome(slot, outcome, now);
            }
            UiCommand::RefreshLogs => {
                let logs_dir = paths.logs_dir.clone();
                let tx = tx.clone();
                thread::spawn(move || {
                    let hop = read_tail_utf8(&logs_dir.join("hop.log"), 128 * 1024);
                    let sb = read_tail_utf8(&logs_dir.join("sing-box.log"), 128 * 1024);
                    let _ = tx.send(BackendMsg::LogsLoaded(hop, sb));
                });
            }
            UiCommand::ToggleAutostart(enable) => {
                let hop_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
                let svc = ServiceManager::new(paths.clone(), hop_exe);
                let res = if enable { svc.enable() } else { svc.disable() };
                match res {
                    Ok(()) => {
                        app.service_enabled = svc.is_enabled();
                        app.set_banner(
                            if app.service_enabled {
                                "Автозапуск включён"
                            } else {
                                "Автозапуск выключен"
                            },
                            false,
                            now,
                        );
                    }
                    Err(e) => {
                        app.set_banner(format!("Автозапуск: {e}"), true, now);
                    }
                }
            }
            UiCommand::SetExit(exit) => {
                let b = backend.clone();
                let tx = tx.clone();
                thread::spawn(move || {
                    let res = match b.as_ref() {
                        Backend::Daemon { paths } => {
                            map_ok_resp(send_request(&paths.socket_path(), &Request::SetExit(exit)))
                        }
                        Backend::Standalone { core, .. } => {
                            core.set_exit(exit).map_err(|e| e.to_string())
                        }
                    };
                    if let Err(e) = res {
                        let _ = tx.send(BackendMsg::CommandError(e));
                    }
                });
            }
            UiCommand::CheckNow => {
                let b = backend.clone();
                let tx = tx.clone();
                thread::spawn(move || match b.as_ref() {
                    Backend::Daemon { paths } => {
                        if let Err(e) =
                            map_ok_resp(send_request(&paths.socket_path(), &Request::CheckNow))
                        {
                            let _ = tx.send(BackendMsg::CommandError(e));
                        }
                    }
                    Backend::Standalone { core, .. } => core.check_now(),
                });
            }
            UiCommand::ToggleSystemProxy(on) => {
                let b = backend.clone();
                let tx = tx.clone();
                thread::spawn(move || {
                    let res = match b.as_ref() {
                        Backend::Daemon { paths } => map_ok_resp(send_request(
                            &paths.socket_path(),
                            &Request::SetSystemProxy(on),
                        )),
                        Backend::Standalone { core, .. } => {
                            core.set_system_proxy(on).map_err(|e| e.to_string())
                        }
                    };
                    if let Err(e) = res {
                        let _ = tx.send(BackendMsg::CommandError(e));
                    }
                });
            }
            UiCommand::SaveConfig(cfg) => {
                let b = backend.clone();
                let tx = tx.clone();
                thread::spawn(move || {
                    let res = match b.as_ref() {
                        Backend::Daemon { paths } => map_ok_resp(send_request(
                            &paths.socket_path(),
                            &Request::SaveConfig(cfg),
                        )),
                        Backend::Standalone { core, .. } => {
                            core.save_config(cfg.into()).map_err(|e| e.to_string())
                        }
                    };
                    let _ = tx.send(BackendMsg::SaveResult(res));
                });
            }
            UiCommand::DetectProxies => {
                let b = backend.clone();
                let tx = tx.clone();
                thread::spawn(move || {
                    let res = match b.as_ref() {
                        Backend::Daemon { paths } => {
                            match send_request(&paths.socket_path(), &Request::DetectProxies) {
                                Ok(Response::Proxies(list)) => Ok(list),
                                Ok(Response::Error(e)) => Err(e),
                                Ok(other) => Err(format!("неожиданный ответ: {other:?}")),
                                Err(e) => Err(e.to_string()),
                            }
                        }
                        Backend::Standalone { core, .. } => Ok(core
                            .detect_local_proxies()
                            .iter()
                            .map(DetectedProxyDto::from)
                            .collect()),
                    };
                    let _ = tx.send(BackendMsg::DetectedProxies(res));
                });
            }
            UiCommand::ExportProfile {
                path,
                include_servers,
            } => {
                let b = backend.clone();
                let tx = tx.clone();
                thread::spawn(move || {
                    let target = expand_user_path(&path);
                    let res = (|| -> std::result::Result<String, String> {
                        match b.as_ref() {
                            Backend::Daemon { paths } => {
                                let json = match send_request(
                                    &paths.socket_path(),
                                    &Request::ExportProfile { include_servers },
                                ) {
                                    Ok(Response::ProfileJson(s)) => s,
                                    Ok(Response::Error(e)) => return Err(e),
                                    Ok(other) => {
                                        return Err(format!("неожиданный ответ: {other:?}"));
                                    }
                                    Err(e) => return Err(e.to_string()),
                                };
                                let profile =
                                    HopProfile::from_json_str(&json).map_err(|e| e.to_string())?;
                                profile.write_to_file(&target).map_err(|e| e.to_string())?;
                            }
                            Backend::Standalone { core, .. } => {
                                core.export_profile_to(&target, include_servers)
                                    .map_err(|e| e.to_string())?;
                            }
                        }
                        Ok(target.display().to_string())
                    })();
                    let _ = tx.send(BackendMsg::ExportProfileResult(res));
                });
            }
            UiCommand::ImportProfile {
                path,
                allow_custom_dns,
            } => {
                let b = backend.clone();
                let tx = tx.clone();
                thread::spawn(move || {
                    let source = expand_user_path(&path);
                    let res = (|| -> std::result::Result<(bool, UserConfigDto), String> {
                        let profile =
                            HopProfile::read_from_file(&source).map_err(|e| e.to_string())?;
                        crate::ipc::require_custom_dns_consent(
                            &profile.settings.smart_dns,
                            allow_custom_dns,
                        )
                        .map_err(|_| "Сторонний DNS в профиле. Откройте импорт и нажмите Tab.".to_owned())?;
                        let json = profile.to_json_pretty().map_err(|e| e.to_string())?;
                        match b.as_ref() {
                            Backend::Daemon { paths } => {
                                let sock = paths.socket_path();
                                let servers_imported =
                                    match send_request(&sock, &Request::ImportProfile { json, allow_custom_dns }) {
                                        Ok(Response::ProfileImported {
                                            servers_imported,
                                            ..
                                        }) => servers_imported,
                                        Ok(Response::Error(e)) => return Err(e),
                                        Ok(other) => {
                                            return Err(format!("неожиданный ответ: {other:?}"));
                                        }
                                        Err(e) => return Err(e.to_string()),
                                    };
                                let cfg = match send_request(&sock, &Request::GetState) {
                                    Ok(Response::State(s)) => s.config,
                                    Ok(Response::Error(e)) => return Err(e),
                                    Ok(other) => {
                                        return Err(format!("неожиданный ответ: {other:?}"));
                                    }
                                    Err(e) => return Err(e.to_string()),
                                };
                                Ok((servers_imported, cfg))
                            }
                            Backend::Standalone { core, .. } => {
                                let outcome =
                                    core.import_profile_str(&json).map_err(|e| e.to_string())?;
                                let cfg = UserConfigDto::from(core.current_config());
                                Ok((outcome.servers_imported, cfg))
                            }
                        }
                    })();
                    let _ = tx.send(BackendMsg::ImportProfileResult(res));
                });
            }
            cmd @ (UiCommand::Subscription(_) | UiCommand::ImportSubscription(_)) => {
                let b = backend.clone();
                let tx = tx.clone();
                thread::spawn(move || {
                    let checking = matches!(&cmd, UiCommand::Subscription(SubscriptionAction::Check));
                    let result = (|| -> Result<SubscriptionReply> {
                        let Backend::Daemon { paths } = b.as_ref() else {
                            anyhow::bail!("Для управления подпиской запустите службу Hop");
                        };
                        let action = match cmd {
                            UiCommand::Subscription(action) => action,
                            UiCommand::ImportSubscription(path) => {
                                let path = expand_user_path(&path);
                                let file = std::fs::File::open(path).context("Не удалось открыть файл подписки")?;
                                SubscriptionAction::Import(crate::subscription::read_source(file)?)
                            }
                            _ => unreachable!(),
                        };
                        crate::subscription::request(paths, action)
                    })();
                    let _ = tx.send(BackendMsg::SubscriptionResult(result.map_err(|err| err.to_string()), checking));
                });
            }
            UiCommand::CopyDiagnostics => {
                let b = backend.clone();
                let tx = tx.clone();
                thread::spawn(move || {
                    let res = match b.as_ref() {
                        Backend::Daemon { paths } => {
                            match send_request(&paths.socket_path(), &Request::GetDiagnostics) {
                                Ok(Response::Diagnostics(s)) => Ok(s),
                                Ok(Response::Error(e)) => Err(e),
                                Ok(other) => Err(format!("неожиданный ответ: {other:?}")),
                                Err(e) => Err(e.to_string()),
                            }
                        }
                        Backend::Standalone { core, .. } => Ok(core.diagnostics_report()),
                    };
                    let _ = tx.send(BackendMsg::Diagnostics(res));
                });
            }
        }
    }

    fn map_ok_resp(res: Result<Response>) -> Result<(), String> {
        match res {
            Ok(Response::Ok) => Ok(()),
            Ok(Response::Error(e)) => Err(e),
            Ok(other) => Err(format!("неожиданный ответ демона: {other:?}")),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::ipc::ProcStatusDto;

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
                        latency_ms: Some(112),
                    }),
                    openai: Some(ProbeResultDto {
                        verdict: VerdictDto::Allows,
                        latency_ms: Some(85),
                    }),
                    antigravity: Some(ProbeResultDto {
                        verdict: VerdictDto::Blocked,
                        latency_ms: Some(200),
                    }),
                }),
                fallback_check: None,
                proxy_check: None,
                checked_at_hm: Some("12:34".into()),
                config_error: None,
                available_update: None,
                subscription_active: false,
                subscription_healthy: None,
            },
            config: UserConfigDto {
                own_link: "vless://uuid@tcp.example:443".into(),
                udp_link: "hysteria2://pass@udp.example:443?sni=udp.example".into(),
                proxy_link: String::new(),
                proxy_all_google: false,
                smart_dns: SmartDns::default(),
                presets: DomainPresets {
                    gemini: true,
                    dev_ai: false,
                    design: false,
                },
                custom_domains: vec!["example.com".into()],
                ads_allow: vec![],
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

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl_key(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    #[test]
    fn main_screen_navigation_and_commands() {
        let mut app = App::new(
            sample_state(),
            false,
            SysproxyDisplay::Applied,
            true,
            true,
        );
        let now = Instant::now();

        assert_eq!(app.handle_key(key(KeyCode::Char('1')), now), Some(UiCommand::SetExit(ExitSetting::Auto)));
        assert_eq!(app.handle_key(key(KeyCode::Char('2')), now), Some(UiCommand::SetExit(ExitSetting::OwnUdp)));
        assert_eq!(app.handle_key(key(KeyCode::Char('3')), now), Some(UiCommand::SetExit(ExitSetting::Own)));
        // Proxy не настроен — команда не отправляется.
        assert_eq!(app.handle_key(key(KeyCode::Char('4')), now), None);

        assert_eq!(
            app.handle_key(key(KeyCode::Char('c')), now),
            Some(UiCommand::CopyProxy {
                slot: CopySlot::MainProxy,
                text: "http://127.0.0.1:1400".into(),
            })
        );
        assert_eq!(
            app.handle_key(key(KeyCode::Char('a')), now),
            Some(UiCommand::CopyProxy {
                slot: CopySlot::AgProxy,
                text: "http://127.0.0.1:1414".into(),
            })
        );
        assert_eq!(
            app.handle_key(key(KeyCode::Char('p')), now),
            Some(UiCommand::ToggleSystemProxy(false))
        );
        assert_eq!(
            app.handle_key(key(KeyCode::Char('u')), now),
            Some(UiCommand::ToggleAutostart(false))
        );
        assert_eq!(app.handle_key(key(KeyCode::Char('d')), now), Some(UiCommand::CopyDiagnostics));
        assert_eq!(app.handle_key(key(KeyCode::Char('r')), now), Some(UiCommand::CheckNow));
    }

    #[test]
    fn quit_keeps_daemon_and_shift_x_stops_service() {
        let now = Instant::now();
        let mut app1 = App::new(sample_state(), false, SysproxyDisplay::Applied, true, true);
        assert_eq!(app1.handle_key(key(KeyCode::Char('q')), now), Some(UiCommand::Quit));
        assert!(app1.should_quit);
        assert!(!app1.stop_service);

        let mut app2 = App::new(sample_state(), false, SysproxyDisplay::Applied, true, true);
        assert_eq!(
            app2.handle_key(KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT), now),
            Some(UiCommand::StopServiceAndQuit)
        );
        assert!(app2.should_quit);
        assert!(app2.stop_service);
    }

    #[test]
    fn copy_feedback_expires_after_ttl() {
        let mut app = App::new(sample_state(), false, SysproxyDisplay::Applied, true, true);
        let t0 = Instant::now();
        app.set_copy_outcome(CopySlot::MainProxy, ClipboardOutcome::Osc52Sent, t0);
        assert_eq!(app.copy_feedback.as_ref().unwrap().badge, CopyBadge::Osc52);

        app.tick(t0 + Duration::from_millis(2400));
        assert!(app.copy_feedback.is_some());

        app.tick(t0 + Duration::from_millis(2500));
        assert!(app.copy_feedback.is_none());
    }

    #[test]
    fn settings_form_smart_dns_preserves_independent_choices() {
        let mut form = SettingsForm::from_config(&sample_state().config);
        form.focus = SettingsField::SmartDnsEnabled;
        form.toggle_focused_checkbox();
        form.focus = form.focus.next();
        assert_eq!(form.focus, SettingsField::SmartDnsUrl);
        form.active_input_mut().unwrap().set("https://dns.example/dns-query");
        form.focus = SettingsField::SmartDnsOpenAi;
        form.toggle_focused_checkbox();
        form.focus = SettingsField::SmartDnsClaude;
        form.toggle_focused_checkbox();
        let cfg = form.validate_and_build().unwrap();
        assert!(cfg.smart_dns.enabled && cfg.smart_dns.google && cfg.smart_dns.openai && cfg.smart_dns.claude);
        assert_eq!(cfg.smart_dns.custom_url.as_deref(), Some("https://dns.example/dns-query"));
        assert!(!cfg.proxy_all_google);
        form.smart_dns_url.set("http://dns.example/dns-query");
        assert!(form.validate_and_build().is_err());
        form.smart_dns_url.clear();
        assert!(form.validate_and_build().unwrap().smart_dns.custom_url.is_none());
    }

    #[test]
    fn settings_form_editing_presets_detect_and_validation() {
        let mut state = sample_state();
        state.config.smart_dns.enabled = true;
        state.config.smart_dns.google = true;
        let mut app = App::new(state, false, SysproxyDisplay::Applied, true, true);
        let now = Instant::now();

        app.handle_key(key(KeyCode::Char('s')), now);
        assert_eq!(app.screen, Screen::Settings);

        // Ctrl+F вызывает автопоиск прокси даже из текстового поля.
        assert_eq!(app.handle_key(ctrl_key('f'), now), Some(UiCommand::DetectProxies));
        app.on_detected_proxies(vec![DetectedProxyDto {
            host: "127.0.0.1".into(),
            port: 1080,
            proto: "socks5".into(),
            needs_auth: false,
            link: "socks5://127.0.0.1:1080".into(),
        }]);
        assert_eq!(
            app.settings_form.as_ref().unwrap().proxy_link.value,
            "socks5://127.0.0.1:1080"
        );

        // Переходим к пресету Dev ИИ и включаем его.
        let form = app.settings_form.as_mut().unwrap();
        form.focus = SettingsField::PresetDevAi;
        app.handle_key(key(KeyCode::Char(' ')), now);
        assert!(app.settings_form.as_ref().unwrap().presets.dev_ai);

        app.handle_key(key(KeyCode::Tab), now);
        app.handle_key(key(KeyCode::Tab), now);
        assert_eq!(
            app.settings_form.as_ref().unwrap().focus,
            SettingsField::ProxyAllGoogle
        );
        assert!(!app.settings_form.as_ref().unwrap().proxy_all_google);
        app.handle_key(key(KeyCode::Char(' ')), now);
        assert!(app.settings_form.as_ref().unwrap().proxy_all_google);

        let mut term = Terminal::new(TestBackend::new(48, 14)).unwrap();
        term.draw(|f| app.render(f)).unwrap();
        let hit = app
            .hits
            .iter()
            .find(|hit| {
                hit.action == ClickAction::FocusSettingsField(SettingsField::ProxyAllGoogle)
            })
            .unwrap()
            .rect;
        app.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: hit.right() - 1,
                row: hit.y,
                modifiers: KeyModifiers::NONE,
            },
            now,
        );
        assert!(!app.settings_form.as_ref().unwrap().proxy_all_google);
        app.handle_key(key(KeyCode::Enter), now);

        // Некорректный порт вызывает ошибку валидации и не отправляет SaveConfig.
        let form = app.settings_form.as_mut().unwrap();
        form.main_port.set("80");
        assert_eq!(app.handle_key(ctrl_key('s'), now), None);
        assert!(app.settings_form.as_ref().unwrap().error.is_some());

        // Корректный порт успешно формирует SaveConfig.
        let form = app.settings_form.as_mut().unwrap();
        form.main_port.set("1500");
        let cmd = app.handle_key(ctrl_key('s'), now);
        match cmd {
            Some(UiCommand::SaveConfig(cfg)) => {
                assert_eq!(cfg.main_port, 1500);
                assert_eq!(cfg.proxy_link, "socks5://127.0.0.1:1080");
                assert!(cfg.presets.dev_ai);
                assert!(cfg.proxy_all_google);
                assert!(cfg.smart_dns.enabled);
                assert!(cfg.smart_dns.google);
            }
            other => panic!("ожидался SaveConfig, получено {other:?}"),
        }

        app.on_save_result(Ok(()), now);
        assert_eq!(app.screen, Screen::Main);
        assert!(app.settings_form.is_none());
    }

    #[test]
    fn settings_profile_prompt_export_and_import_flow() {
        let mut app = App::new(sample_state(), false, SysproxyDisplay::Applied, true, true);
        let now = Instant::now();

        app.handle_key(key(KeyCode::Char('s')), now);
        assert_eq!(app.screen, Screen::Settings);

        // Открываем ввод пути экспорта по [e] (когда фокус не в текстовом поле).
        app.settings_form.as_mut().unwrap().focus = SettingsField::ExportBtn;
        assert_eq!(app.handle_key(key(KeyCode::Char('e')), now), None);
        let prompt = app
            .settings_form
            .as_ref()
            .unwrap()
            .profile_prompt
            .as_ref()
            .expect("должен открыться ввод пути экспорта");
        assert_eq!(prompt.mode, ProfilePromptMode::Export);
        assert!(prompt.include_servers);
        assert!(!prompt.path.value.is_empty());

        // Tab переключает включение серверов при экспорте.
        assert_eq!(app.handle_key(key(KeyCode::Tab), now), None);
        assert!(
            !app.settings_form
                .as_ref()
                .unwrap()
                .profile_prompt
                .as_ref()
                .unwrap()
                .include_servers
        );

        // Ctrl+U очищает путь, Enter с пустым путём показывает ошибку и не отправляет команду.
        assert_eq!(app.handle_key(ctrl_key('u'), now), None);
        assert_eq!(app.handle_key(key(KeyCode::Enter), now), None);
        assert!(app.settings_form.as_ref().unwrap().error.is_some());
        assert!(app.settings_form.as_ref().unwrap().profile_prompt.is_some());

        // Вставка пути и Enter отправляет ExportProfile.
        app.handle_paste("/tmp/my-backup.hop");
        assert_eq!(
            app.handle_key(key(KeyCode::Enter), now),
            Some(UiCommand::ExportProfile {
                path: "/tmp/my-backup.hop".into(),
                include_servers: false,
            })
        );
        assert!(app.settings_form.as_ref().unwrap().profile_prompt.is_none());
        assert!(app.settings_form.as_ref().unwrap().profile_busy);

        app.on_export_profile_result(Ok("/tmp/my-backup.hop".into()), now);
        assert!(!app.settings_form.as_ref().unwrap().profile_busy);
        assert!(
            app.settings_form
                .as_ref()
                .unwrap()
                .info
                .as_deref()
                .is_some_and(|s| s.contains("/tmp/my-backup.hop"))
        );

        // Esc закрывает prompt импорта, а повторный [i] и Enter отправляют ImportProfile.
        app.settings_form.as_mut().unwrap().focus = SettingsField::ImportBtn;
        app.handle_key(key(KeyCode::Char('i')), now);
        assert_eq!(
            app.settings_form
                .as_ref()
                .unwrap()
                .profile_prompt
                .as_ref()
                .unwrap()
                .mode,
            ProfilePromptMode::Import
        );
        app.handle_key(key(KeyCode::Esc), now);
        assert!(app.settings_form.as_ref().unwrap().profile_prompt.is_none());

        app.handle_key(key(KeyCode::Char('i')), now);
        app.handle_key(ctrl_key('u'), now);
        app.handle_paste("/tmp/imported.hop");
        assert_eq!(
            app.handle_key(key(KeyCode::Enter), now),
            Some(UiCommand::ImportProfile {
                path: "/tmp/imported.hop".into(),
                allow_custom_dns: false,
            })
        );

        app.on_import_profile_result(Err("Требуется согласие".into()), now);
        app.open_profile_prompt(ProfilePromptMode::Import);
        app.handle_key(key(KeyCode::Tab), now);
        assert_eq!(
            app.handle_key(key(KeyCode::Enter), now),
            Some(UiCommand::ImportProfile {
                path: default_hop_profile_path(),
                allow_custom_dns: true,
            })
        );

        let mut updated_cfg = sample_state().config;
        updated_cfg.main_port = 1550;
        updated_cfg.proxy_all_google = true;
        updated_cfg.smart_dns.enabled = true;
        updated_cfg.smart_dns.custom_url = Some("https://dns.example/dns-query".into());
        app.on_import_profile_result(Ok((true, updated_cfg)), now);
        let form = app.settings_form.as_ref().unwrap();
        assert_eq!(form.main_port.value, "1550");
        assert!(form.proxy_all_google);
        assert!(form.smart_dns.enabled);
        assert_eq!(form.smart_dns_url.value, "https://dns.example/dns-query");
        assert!(form.error.is_none());

        // Рендер настроек с открытым prompt не паникует.
        app.open_profile_prompt(ProfilePromptMode::Export);
        let mut term = Terminal::new(TestBackend::new(64, 18)).unwrap();
        term.draw(|f| app.render(f)).unwrap();
    }

    #[test]
    fn logs_screen_tabs_and_scrolling() {
        let mut app = App::new(sample_state(), false, SysproxyDisplay::Applied, true, true);
        let now = Instant::now();
        assert_eq!(app.handle_key(key(KeyCode::Char('l')), now), Some(UiCommand::RefreshLogs));
        assert_eq!(app.screen, Screen::Logs);

        let lines: Vec<String> = (1..=30).map(|i| format!("line {i}")).collect();
        app.logs.viewport_height = 10;
        app.logs
            .set_lines(Some(lines.join("\n")), Some("sb 1\nsb 2".into()));
        assert_eq!(app.logs.tab, LogTab::Hop);
        assert_eq!(app.logs.scroll, 20);

        app.handle_key(key(KeyCode::Up), now);
        assert_eq!(app.logs.scroll, 19);
        assert!(!app.logs.follow_tail);

        app.handle_key(key(KeyCode::Home), now);
        assert_eq!(app.logs.scroll, 0);

        app.handle_key(key(KeyCode::Tab), now);
        assert_eq!(app.logs.tab, LogTab::SingBox);

        assert_eq!(app.handle_key(key(KeyCode::Char('d')), now), Some(UiCommand::CopyDiagnostics));

        app.handle_key(key(KeyCode::Esc), now);
        assert_eq!(app.screen, Screen::Main);
    }

    #[test]
    fn renders_all_screens_at_minimum_64x18_and_large() {
        for (w, h) in [(64u16, 18u16), (120, 40)] {
            let mut app = App::new(sample_state(), false, SysproxyDisplay::Unknown, true, false);
            let now = Instant::now();
            app.set_copy_outcome(CopySlot::MainProxy, ClipboardOutcome::Copied("wl-copy"), now);

            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| app.render(f)).unwrap();

            app.open_settings();
            term.draw(|f| app.render(f)).unwrap();

            app.open_logs();
            app.logs.set_lines(Some("hop log line".into()), Some("sb log line".into()));
            term.draw(|f| app.render(f)).unwrap();
        }
    }
}
