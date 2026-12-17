//! Парсер и исполнители команд CLI `hop`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use hop_core::settings::{ExitSetting, Servers, Settings, SmartDns};
use hop_core::singbox_config::{DEFAULT_ANTIGRAVITY_PORT, DEFAULT_MAIN_PORT};
use hop_core::state::Level;
use serde::Serialize;

use crate::ipc::{DaemonState, ExitCheckDto, ExitKindDto, ProbeResultDto, UpdateInfoDto, VerdictDto};
use crate::subscription::{Action as SubscriptionAction, Service as SubscriptionService, Target, valid_route};
use crate::sysproxy::SysproxyStatus;
use crate::tui::snapshot_level;

/// Параметры команды `hop setup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupArgs {
    pub udp: Option<String>,
    pub tcp: Option<String>,
    pub proxy: Option<String>,
    pub domains: Option<String>,
    pub main_port: u16,
    pub ag_port: u16,
    pub no_service: bool,
}

impl Default for SetupArgs {
    fn default() -> Self {
        Self {
            udp: None,
            tcp: None,
            proxy: None,
            domains: None,
            main_port: DEFAULT_MAIN_PORT,
            ag_port: DEFAULT_ANTIGRAVITY_PORT,
            no_service: false,
        }
    }
}

/// Цель для `hop copy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyTarget {
    Main,
    Ag,
    Diag,
}

/// Формат вывода `hop env`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvShell {
    Sh,
    Fish,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SmartDnsAction {
    Status,
    Enable(SmartDns),
    Disable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscriptionCommand {
    Run(SubscriptionAction),
    Import(Option<PathBuf>),
}

/// Разобранная команда CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Tui { standalone: bool },
    Daemon,
    Setup(SetupArgs),
    SmartDns(SmartDnsAction),
    Subscription(SubscriptionCommand),
    Status { json: bool },
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
    Uninstall,
    Logs { sing_box: bool, lines: usize },
    Diag {
        copy: bool,
        services: bool,
        conflicts: bool,
    },
    Copy(CopyTarget),
    Env { shell: EnvShell, unset: bool },
    Run { ag: bool, cmd: Vec<String> },
    Antigravity { cli: bool, args: Vec<String> },
    Export { path: PathBuf, no_servers: bool },
    Import { path: PathBuf, allow_custom_dns: bool },
    InstallDesktop,
    Version,
    Help,
}

/// Разбирает аргументы командной строки (без имени программы `argv[0]`).
pub fn parse_args<I, S>(args: I) -> Result<Command>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut it = args.into_iter().map(Into::into);
    let Some(first) = it.next() else {
        return Ok(Command::Tui { standalone: false });
    };

    match first.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "tui" => parse_tui(it),
        "daemon" => {
            ensure_no_extra(it, "daemon")?;
            Ok(Command::Daemon)
        }
        "setup" => parse_setup(it),
        "smart-dns" => parse_smart_dns(it),
        "subscription" => parse_subscription(it),
        "status" => parse_status(it),
        "start" => {
            ensure_no_extra(it, "start")?;
            Ok(Command::Start)
        }
        "stop" => {
            ensure_no_extra(it, "stop")?;
            Ok(Command::Stop)
        }
        "restart" => {
            ensure_no_extra(it, "restart")?;
            Ok(Command::Restart)
        }
        "enable" => {
            ensure_no_extra(it, "enable")?;
            Ok(Command::Enable)
        }
        "disable" => {
            ensure_no_extra(it, "disable")?;
            Ok(Command::Disable)
        }
        "uninstall" => {
            ensure_no_extra(it, "uninstall")?;
            Ok(Command::Uninstall)
        }
        "logs" => parse_logs(it),
        "diag" => parse_diag(it),
        "copy" => parse_copy(it),
        "env" => parse_env(it),
        "run" => parse_run(it),
        "antigravity" => parse_antigravity(it),
        "export" => parse_export(it),
        "import" => parse_import(it),
        "install-desktop" => {
            ensure_no_extra(it, "install-desktop")?;
            Ok(Command::InstallDesktop)
        }
        other => bail!("неизвестная команда «{other}» (используйте `hop --help`)"),
    }
}

fn ensure_no_extra(mut it: impl Iterator<Item = String>, cmd: &str) -> Result<()> {
    if let Some(arg) = it.next() {
        if matches!(arg.as_str(), "-h" | "--help") {
            return Ok(());
        }
        bail!("команда `{cmd}` не принимает аргумент «{arg}»");
    }
    Ok(())
}

fn parse_tui(it: impl Iterator<Item = String>) -> Result<Command> {
    let mut standalone = false;
    for arg in it {
        match arg.as_str() {
            "--standalone" => standalone = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => bail!("неизвестный флаг для `tui`: «{other}»"),
        }
    }
    Ok(Command::Tui { standalone })
}

fn take_opt_val(flag: &str, inline: Option<&str>, it: &mut impl Iterator<Item = String>) -> Result<String> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    it.next()
        .with_context(|| format!("флаг `{flag}` требует значение"))
}

fn parse_setup(mut it: impl Iterator<Item = String>) -> Result<Command> {
    let mut out = SetupArgs::default();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (arg.as_str(), None),
        };
        match flag {
            "--udp" => out.udp = Some(take_opt_val(flag, inline, &mut it)?),
            "--tcp" => out.tcp = Some(take_opt_val(flag, inline, &mut it)?),
            "--proxy" => out.proxy = Some(take_opt_val(flag, inline, &mut it)?),
            "--domains" => out.domains = Some(take_opt_val(flag, inline, &mut it)?),
            "--port" => {
                let raw = take_opt_val(flag, inline, &mut it)?;
                out.main_port = raw
                    .parse()
                    .with_context(|| format!("некорректный порт `{raw}`"))?;
            }
            "--ag-port" => {
                let raw = take_opt_val(flag, inline, &mut it)?;
                out.ag_port = raw
                    .parse()
                    .with_context(|| format!("некорректный порт Antigravity `{raw}`"))?;
            }
            "--no-service" if inline.is_none() => out.no_service = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => bail!("неизвестный параметр для `setup`: «{other}»"),
        }
    }
    Ok(Command::Setup(out))
}

fn parse_status(it: impl Iterator<Item = String>) -> Result<Command> {
    let mut json = false;
    for arg in it {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => bail!("неизвестный флаг для `status`: «{other}»"),
        }
    }
    Ok(Command::Status { json })
}

fn parse_logs(mut it: impl Iterator<Item = String>) -> Result<Command> {
    let mut sing_box = false;
    let mut lines: usize = 40;
    while let Some(arg) = it.next() {
        if arg == "--sing-box" {
            sing_box = true;
        } else if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if let Some(rest) = arg.strip_prefix("-n") {
            let raw = if rest.is_empty() {
                it.next().context("флаг `-n` требует число строк")?
            } else {
                rest.to_string()
            };
            lines = raw
                .parse()
                .with_context(|| format!("некорректное число строк `{raw}`"))?;
        } else if let Some(raw) = arg.strip_prefix("--lines=") {
            lines = raw
                .parse()
                .with_context(|| format!("некорректное число строк `{raw}`"))?;
        } else if arg == "--lines" {
            let raw = it.next().context("флаг `--lines` требует число строк")?;
            lines = raw
                .parse()
                .with_context(|| format!("некорректное число строк `{raw}`"))?;
        } else {
            bail!("неизвестный параметр для `logs`: «{arg}»");
        }
    }
    Ok(Command::Logs { sing_box, lines })
}

fn parse_diag(it: impl Iterator<Item = String>) -> Result<Command> {
    let mut copy = false;
    let mut services = false;
    let mut conflicts = false;
    for arg in it {
        match arg.as_str() {
            "--copy" => copy = true,
            "--services" => services = true,
            "--conflicts" => conflicts = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => bail!("неизвестный флаг для `diag`: «{other}»"),
        }
    }
    Ok(Command::Diag {
        copy,
        services,
        conflicts,
    })
}

fn parse_copy(mut it: impl Iterator<Item = String>) -> Result<Command> {
    let target = match it.next().as_deref() {
        None | Some("main") => CopyTarget::Main,
        Some("ag") => CopyTarget::Ag,
        Some("diag") => CopyTarget::Diag,
        Some("-h") | Some("--help") => return Ok(Command::Help),
        Some(other) => bail!("неизвестная цель для `copy`: «{other}» (ожидалось: main, ag или diag)"),
    };
    ensure_no_extra(it, "copy")?;
    Ok(Command::Copy(target))
}

fn parse_env(it: impl Iterator<Item = String>) -> Result<Command> {
    let mut shell = EnvShell::Sh;
    let mut unset = false;
    for arg in it {
        match arg.as_str() {
            "--fish" => shell = EnvShell::Fish,
            "--sh" => shell = EnvShell::Sh,
            "--unset" => unset = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => bail!("неизвестный флаг для `env`: «{other}»"),
        }
    }
    Ok(Command::Env { shell, unset })
}

fn parse_run(mut it: impl Iterator<Item = String>) -> Result<Command> {
    let mut ag = false;
    let mut cmd = Vec::new();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--ag" => ag = true,
            "--" => {
                cmd.extend(it);
                break;
            }
            "-h" | "--help" => return Ok(Command::Help),
            s if s.starts_with('-') => bail!("неизвестный флаг для `run`: «{s}»"),
            _ => {
                cmd.push(arg);
                cmd.extend(it);
                break;
            }
        }
    }
    if cmd.is_empty() {
        bail!("укажите команду для запуска, например: `hop run claude`");
    }
    Ok(Command::Run { ag, cmd })
}

fn parse_antigravity(mut it: impl Iterator<Item = String>) -> Result<Command> {
    let mut cli = false;
    let mut args = Vec::new();
    while let Some(arg) = it.next() {
        if arg == "--cli" && args.is_empty() && !cli {
            cli = true;
        } else if (arg == "-h" || arg == "--help") && args.is_empty() && !cli {
            return Ok(Command::Help);
        } else {
            args.push(arg);
            args.extend(it);
            break;
        }
    }
    Ok(Command::Antigravity { cli, args })
}

fn parse_export(it: impl Iterator<Item = String>) -> Result<Command> {
    let mut path: Option<PathBuf> = None;
    let mut no_servers = false;
    for arg in it {
        match arg.as_str() {
            "--no-servers" => no_servers = true,
            "-h" | "--help" => return Ok(Command::Help),
            s if s.starts_with('-') => bail!("неизвестный флаг для `export`: «{s}»"),
            _ => {
                if arg.trim().is_empty() {
                    bail!("путь к файлу профиля не может быть пустым");
                }
                if path.is_some() {
                    bail!("команда `export` принимает только один путь («{arg}»)");
                }
                path = Some(PathBuf::from(arg));
            }
        }
    }
    let path =
        path.context("укажите путь к файлу профиля, например: `hop export hop-config.hop`")?;
    Ok(Command::Export { path, no_servers })
}

fn parse_smart_dns(mut it: impl Iterator<Item = String>) -> Result<Command> {
    let action = match it.next().as_deref() {
        None => SmartDnsAction::Status,
        Some("-h" | "--help") => return Ok(Command::Help),
        Some("off") => match it.next().as_deref() {
            None => SmartDnsAction::Disable,
            Some("-h" | "--help") => return Ok(Command::Help),
            Some(_) => bail!("Команда hop smart-dns off не принимает параметров"),
        },
        Some("on") => {
            let mut dns = SmartDns {
                enabled: true,
                custom_url: None,
                google: false,
                openai: false,
                claude: false,
            };
            while let Some(arg) = it.next() {
                let (flag, inline) = arg
                    .split_once('=')
                    .map_or((arg.as_str(), None), |(name, value)| (name, Some(value)));
                match flag {
                    "--doh" => dns.custom_url = Some(take_opt_val(flag, inline, &mut it)?),
                    "--google" if inline.is_none() => dns.google = true,
                    "--openai" if inline.is_none() => dns.openai = true,
                    "--claude" if inline.is_none() => dns.claude = true,
                    "-h" | "--help" => return Ok(Command::Help),
                    _ => bail!("Неизвестный параметр для hop smart-dns on"),
                }
            }
            dns.validate()?;
            SmartDnsAction::Enable(dns)
        }
        Some(_) => bail!("Используйте hop smart-dns с действием on или off"),
    };
    Ok(Command::SmartDns(action))
}

fn parse_subscription(mut it: impl Iterator<Item = String>) -> Result<Command> {
    let action = match it.next().as_deref() {
        None | Some("status") => SubscriptionAction::Status,
        Some("refresh") => SubscriptionAction::Refresh,
        Some("check") => SubscriptionAction::Check,
        Some("clear") => SubscriptionAction::Clear,
        Some("import") => {
            let file = match it.next() {
                None => None,
                Some(arg) if matches!(arg.as_str(), "-h" | "--help") => return Ok(Command::Help),
                Some(arg) if arg == "-" => None,
                Some(arg) if arg.contains("://") || arg.starts_with('-') || arg.trim().is_empty() => {
                    bail!("Передайте источник подписки из файла или через stdin");
                }
                Some(arg) => Some(PathBuf::from(arg)),
            };
            if it.next().is_some() {
                bail!("hop subscription import принимает только один путь");
            }
            return Ok(Command::Subscription(SubscriptionCommand::Import(file)));
        }
        Some("set") => {
            let target = match it.next().as_deref() {
                Some("all") => Target::All,
                Some("claude") => Target::Service(SubscriptionService::Claude),
                Some("codex") => Target::Service(SubscriptionService::Codex),
                Some("antigravity") => Target::Service(SubscriptionService::Antigravity),
                Some("-h" | "--help") => return Ok(Command::Help),
                _ => bail!("Выберите сервис: claude, codex, antigravity или all"),
            };
            let route = it.next().filter(|route| valid_route(route))
                .context("Укажите off, auto или номер сервера")?;
            SubscriptionAction::Set { target, route }
        }
        Some("-h" | "--help") => return Ok(Command::Help),
        _ => bail!("Неизвестная команда подписки. См. hop subscription --help"),
    };
    match it.next().as_deref() {
        None => Ok(Command::Subscription(SubscriptionCommand::Run(action))),
        Some("-h" | "--help") => Ok(Command::Help),
        _ => bail!("Лишний аргумент команды подписки"),
    }
}

fn parse_import(it: impl Iterator<Item = String>) -> Result<Command> {
    let mut path = None;
    let mut allow_custom_dns = false;
    for arg in it {
        match arg.as_str() {
            "--allow-custom-dns" => allow_custom_dns = true,
            "-h" | "--help" => return Ok(Command::Help),
            s if s.starts_with('-') => bail!("неизвестный флаг для команды import: «{s}»"),
            _ if arg.trim().is_empty() => bail!("путь к файлу профиля не может быть пустым"),
            _ if path.is_some() => bail!("команда import принимает только один путь"),
            _ => path = Some(PathBuf::from(arg)),
        }
    }
    Ok(Command::Import {
        path: path.context("Укажите путь к файлу .hop")?,
        allow_custom_dns,
    })
}

/// Текст справки CLI.
pub fn help_text() -> String {
    format!(
        "Hop {} — клиент ИИ-прокси для Linux\n\n\
         Использование:\n  \
           hop                       Запустить TUI (при необходимости поднимет фоновую службу)\n  \
           hop tui [--standalone]    Запустить TUI (--standalone: локально без демона)\n  \
           hop daemon                Запустить фоновый демон (Unix-сокет + sing-box)\n  \
           hop setup [опции]         Настроить серверы и конфиг (интерактивно без флагов ссылок)\n  \
           hop smart-dns             Показать настройки Smart DNS\n  \
           hop smart-dns on [--doh URL] [--google] [--openai] [--claude]\n  \
           hop smart-dns off         Выключить Smart DNS\n  \
           hop subscription          Показать маршруты и серверы подписки\n  \
           hop subscription import [файл|-]  Импортировать ссылки или HTTPS-адрес из файла или stdin\n  \
           hop subscription set <all|claude|codex|antigravity> <off|auto|номер>\n  \
           hop subscription refresh  Загрузить список заново по сохранённому адресу\n  \
           hop subscription check    Запросить проверку серверов\n  \
           hop subscription clear    Удалить подписку\n  \
           hop status [--json]       Показать состояние, адреса прокси, сервисы и sysproxy\n  \
           hop start|stop|restart    Управление фоновой службой\n  \
           hop enable|disable        Включить/выключить автозапуск systemd --user\n  \
           hop uninstall             Остановить и удалить службу, .desktop и конфиги Hop\n  \
           hop logs [--sing-box] [-n N]  Показать последние N строк журнала (по умолчанию 40)\n  \
           hop diag [--copy]         Показать обезличенную диагностику\n  \
           hop diag --services       Проверить сервисы через Hop и определить страну выхода\n  \
           hop diag --conflicts      Проверить возможные конфликты прокси и портов\n  \
           hop copy [main|ag|diag]   Скопировать адрес прокси или диагностику в буфер\n  \
           hop env [--fish|--sh|--unset] Вывести переменные окружения для shell\n  \
           hop run [--ag] [--] <cmd...>  Запустить команду с переменными прокси Hop\n  \
           hop antigravity [--cli] [args...]  Запустить Antigravity IDE или CLI (agy)\n  \
           hop export <файл.hop> [--no-servers]  Экспортировать профиль .hop\n  \
           hop import <файл.hop> [--allow-custom-dns]  Импортировать профиль .hop\n  \
           hop install-desktop       Установить hop.desktop и вывести подсказку Hyprland/Omarchy\n  \
           hop -V, --version         Показать версию\n  \
           hop -h, --help            Показать эту справку\n\n\
         Флаги диагностики можно сочетать, --copy копирует результат.\n\
         Проверка сервисов занимает до 15 секунд.\n\
\n\
         Маршруты подписки: off — обычный маршрут Hop, auto — автовыбор.\n\
         Номер задаёт конкретный сервер. Чтобы включить подписку без других серверов, выберите маршрут для всех сервисов.\n\
\n\
         Smart DNS использует MagicDNS или HTTPS-адрес из --doh.\n\
         Выберите сервисы. --google включает и вход в аккаунт Google для YouTube.\n\
         Остальные DNS-запросы YouTube идут обычным путём.\n\
         --allow-custom-dns разрешает сторонний Smart DNS из профиля .hop.\n\
\n\
         Опции `hop setup`:\n  \
           --udp LINK        Ссылка hysteria2://... или hy2://...\n  \
           --tcp LINK        Ссылка vless://... или trojan://...\n  \
           --proxy LINK      Внешний прокси http://... / https://... / socks5://...\n  \
           --domains LIST    Свои домены через запятую\n  \
           --port N          Основной локальный порт (по умолчанию 1400)\n  \
           --ag-port N       Порт Antigravity (по умолчанию 1414)\n  \
           --no-service      Только сохранить конфиг без запуска службы\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// Генерирует строки окружения для `hop env`.
pub fn render_env(main_port: u16, ag_port: u16, shell: EnvShell, unset: bool) -> String {
    let vars = [
        ("HTTP_PROXY", format!("http://127.0.0.1:{main_port}")),
        ("HTTPS_PROXY", format!("http://127.0.0.1:{main_port}")),
        ("http_proxy", format!("http://127.0.0.1:{main_port}")),
        ("https_proxy", format!("http://127.0.0.1:{main_port}")),
        ("NO_PROXY", "localhost,127.0.0.1,::1".to_string()),
        ("no_proxy", "localhost,127.0.0.1,::1".to_string()),
        ("HOP_AG_PROXY", format!("http://127.0.0.1:{ag_port}")),
    ];

    if unset {
        let names = "HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy HOP_AG_PROXY";
        return match shell {
            EnvShell::Sh => format!("unset {names}\n"),
            EnvShell::Fish => format!("set -e {names}\n"),
        };
    }

    let mut out = String::new();
    for (k, v) in vars {
        match shell {
            EnvShell::Sh => out.push_str(&format!("export {k}=\"{v}\"\n")),
            EnvShell::Fish => out.push_str(&format!("set -gx {k} \"{v}\"\n")),
        }
    }
    out
}

/// Сводка статусов сервисов для `hop status --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceCheckJson {
    pub enabled: bool,
    pub verdict: Option<String>,
    pub latency_ms: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServicesStatusJson {
    pub anthropic: ServiceCheckJson,
    pub openai: ServiceCheckJson,
    pub antigravity: ServiceCheckJson,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProxyUrlsJson {
    pub main: String,
    pub antigravity: String,
    pub main_port: u16,
    pub antigravity_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StatusReport {
    pub running: bool,
    pub service_mode: String,
    pub service_enabled: bool,
    pub singbox_ready: bool,
    pub level: String,
    pub setting: ExitSetting,
    pub current: Option<ExitKindDto>,
    pub exit_name: Option<String>,
    pub proxies: ProxyUrlsJson,
    pub sysproxy: String,
    pub sysproxy_setting: bool,
    pub sysproxy_detail: Option<String>,
    pub services: ServicesStatusJson,
    pub checked_at: Option<String>,
    pub error: Option<String>,
    pub available_update: Option<UpdateInfoDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_healthy: Option<bool>,
}

pub fn sysproxy_wire_str(status: &SysproxyStatus) -> (&'static str, Option<String>) {
    match status {
        SysproxyStatus::Applied => ("applied", None),
        SysproxyStatus::NotApplied => ("not_applied", None),
        SysproxyStatus::Unknown(reason) => ("unknown", Some(reason.clone())),
    }
}

/// Формирует структуру `StatusReport` (используется и для `--json`, и для текстового вывода).
pub fn build_status_report(
    daemon: Option<&DaemonState>,
    service_active: bool,
    service_mode: &str,
    service_enabled: bool,
    sysproxy_status: &SysproxyStatus,
    fallback_settings: &Settings,
    fallback_servers: &Servers,
) -> StatusReport {
    let (sysproxy_str, sysproxy_detail) = sysproxy_wire_str(sysproxy_status);

    if let Some(d) = daemon {
        let snap = &d.snapshot;
        let cur_check: Option<ExitCheckDto> = match snap.current {
            Some(ExitKindDto::Own) => snap.own_check,
            Some(ExitKindDto::OwnUdp) => snap.own_udp_check,
            Some(ExitKindDto::Fallback) => snap.fallback_check,
            Some(ExitKindDto::Proxy) => snap.proxy_check,
            None => None,
        };
        let exit_name = match snap.current {
            Some(ExitKindDto::OwnUdp) => snap.own_udp_name.clone(),
            Some(ExitKindDto::Own) => snap.own_name.clone(),
            Some(ExitKindDto::Fallback) => snap.fallback_name.clone(),
            Some(ExitKindDto::Proxy) => snap.proxy_name.clone(),
            None => None,
        };
        let level = match snapshot_level(snap) {
            Level::Green => "green",
            Level::Yellow => "yellow",
            Level::Red => "red",
            Level::Gray => "gray",
        };
        let error = snap
            .config_error
            .clone()
            .or_else(|| snap.singbox.error.clone());

        StatusReport {
            running: true,
            service_mode: d.service_mode.clone(),
            service_enabled,
            singbox_ready: snap.singbox.ready,
            level: level.to_string(),
            setting: snap.setting,
            current: snap.current,
            exit_name,
            proxies: ProxyUrlsJson {
                main: format!("http://127.0.0.1:{}", d.config.main_port),
                antigravity: format!("http://127.0.0.1:{}", d.config.antigravity_port),
                main_port: d.config.main_port,
                antigravity_port: d.config.antigravity_port,
            },
            sysproxy: sysproxy_str.to_string(),
            sysproxy_setting: d.system_proxy_setting,
            sysproxy_detail,
            services: ServicesStatusJson {
                anthropic: probe_to_json(snap.targets.anthropic, cur_check.and_then(|c| c.anthropic)),
                openai: probe_to_json(snap.targets.openai, cur_check.and_then(|c| c.openai)),
                antigravity: probe_to_json(
                    snap.targets.antigravity,
                    cur_check.and_then(|c| c.antigravity),
                ),
            },
            checked_at: snap.checked_at_hm.clone(),
            error,
            available_update: snap.available_update.clone(),
            subscription_active: Some(snap.subscription_active),
            subscription_healthy: snap.subscription_healthy,
        }
    } else {
        let has_any = !fallback_servers.is_empty();
        StatusReport {
            running: service_active,
            service_mode: service_mode.to_string(),
            service_enabled,
            singbox_ready: false,
            level: "gray".to_string(),
            setting: fallback_settings.exit,
            current: None,
            exit_name: None,
            proxies: ProxyUrlsJson {
                main: format!("http://127.0.0.1:{}", fallback_settings.main_port),
                antigravity: format!("http://127.0.0.1:{}", fallback_settings.antigravity_port),
                main_port: fallback_settings.main_port,
                antigravity_port: fallback_settings.antigravity_port,
            },
            sysproxy: sysproxy_str.to_string(),
            sysproxy_setting: fallback_settings.system_proxy,
            sysproxy_detail,
            services: ServicesStatusJson {
                anthropic: probe_to_json(fallback_settings.check_targets.anthropic, None),
                openai: probe_to_json(fallback_settings.check_targets.openai, None),
                antigravity: probe_to_json(fallback_settings.check_targets.antigravity, None),
            },
            checked_at: None,
            error: if has_any {
                Some("демон hop не запущен".to_string())
            } else {
                Some("серверы не настроены".to_string())
            },
            available_update: None,
            subscription_active: None,
            subscription_healthy: None,
        }
    }
}

fn probe_to_json(enabled: bool, probe: Option<ProbeResultDto>) -> ServiceCheckJson {
    let (verdict, latency_ms) = match probe {
        None => (None, None),
        Some(p) => {
            let v = match p.verdict {
                VerdictDto::Allows => "allows".to_string(),
                VerdictDto::Blocked => "blocked".to_string(),
                VerdictDto::Error(c) => format!("error_{c}"),
                VerdictDto::NoConnection => "no_connection".to_string(),
            };
            (Some(v), p.latency_ms)
        }
    };
    ServiceCheckJson {
        enabled,
        verdict,
        latency_ms,
    }
}

/// Форматирует человекочитаемый вывод `hop status`.
pub fn format_status_human(r: &StatusReport) -> String {
    let mut out = String::new();
    let state_txt = if r.running { "запущен" } else { "остановлен" };
    let auto_txt = if r.service_enabled { "автозапуск вкл" } else { "автозапуск выкл" };
    out.push_str(&format!(
        "Служба Hop ({}, {auto_txt}): {state_txt}\n",
        r.service_mode
    ));

    let exit_str = match (r.current, r.exit_name.as_deref()) {
        (Some(ExitKindDto::OwnUdp), Some(n)) => format!("UDP · {n}"),
        (Some(ExitKindDto::Own), Some(n)) => format!("TCP · {n}"),
        (Some(ExitKindDto::Fallback), Some(n)) => format!("Резервный TCP · {n}"),
        (Some(ExitKindDto::Fallback), None) => "Резервный TCP".to_string(),
        (Some(ExitKindDto::Proxy), Some(n)) => format!("Прокси · {n}"),
        (Some(k), None) => format!("{k:?}"),
        (None, _) if r.subscription_active == Some(true) => "подписка для выбранных сервисов".to_string(),
        (None, _) => "не выбран".to_string(),
    };
    out.push_str(&format!("Активный выход: {exit_str} (режим: {:?})\n", r.setting));
    out.push_str(&format!(
        "Прокси: основной {} | Antigravity {}\n",
        r.proxies.main, r.proxies.antigravity
    ));

    let sys_lbl = match r.sysproxy.as_str() {
        "applied" => "применён (✓)",
        "not_applied" => "не применён (—)",
        _ => "неизвестно (?)",
    };
    if let Some(detail) = &r.sysproxy_detail {
        out.push_str(&format!("Системный прокси: {sys_lbl} ({detail})\n"));
    } else {
        out.push_str(&format!("Системный прокси: {sys_lbl}\n"));
    }

    out.push_str("Сервисы:\n");
    for (name, svc) in [
        ("Anthropic", &r.services.anthropic),
        ("OpenAI", &r.services.openai),
        ("Antigravity", &r.services.antigravity),
    ] {
        if !svc.enabled {
            continue;
        }
        let st = match (svc.verdict.as_deref(), svc.latency_ms) {
            (Some("allows"), Some(ms)) => format!("✓ {ms} мс"),
            (Some("allows"), None) => "✓ ок".to_string(),
            (Some("blocked"), _) => "✗ блок 403".to_string(),
            (Some("no_connection"), _) => "✗ нет связи".to_string(),
            (Some(other), _) => format!("✗ {other}"),
            (None, _) => "…".to_string(),
        };
        out.push_str(&format!("  {name:<12} {st}\n"));
    }

    if let Some(t) = &r.checked_at {
        out.push_str(&format!("Время проверки: {t}\n"));
    }
    if let Some(err) = &r.error {
        out.push_str(&format!("Примечание: {err}\n"));
    }
    if let Some(upd) = &r.available_update {
        out.push_str(&format!("Доступно обновление: v{} ({})\n", upd.version, upd.url));
    }
    out
}

/// Генерирует содержимое `.desktop`-файла для тайлинговых WM и меню приложений.
pub fn render_desktop_entry(hop_exe: &Path, icon: &str) -> String {
    let raw = hop_exe.to_string_lossy();
    let exec_part = if raw.contains([' ', '\t', '"', '\\']) {
        let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        raw.into_owned()
    };
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Hop\n\
         Comment=Hop AI Proxy\n\
         Exec={exec_part} tui\n\
         Icon={icon}\n\
         Terminal=true\n\
         StartupWMClass=hop-tui\n\
         Categories=Network;Utility;\n"
    )
}

/// Подсказка правил окна для Hyprland / Omarchy.
pub fn hyprland_windowrule_hint() -> &'static str {
    "# Для Hyprland / Omarchy (~/.config/hypr/hyprland.conf или ~/.config/hypr/apps.conf):\n\
     windowrulev2 = float, class:^(hop-tui)$\n\
     windowrulev2 = size 900 620, class:^(hop-tui)$\n\
     windowrulev2 = center, class:^(hop-tui)$\n\
     \n\
     # Для Hyprland >= 0.53 (новый синтаксис):\n\
     # windowrule = float on, match:class ^(hop-tui)$\n\
     # windowrule = size 900 620, match:class ^(hop-tui)$\n\
     # windowrule = center on, match:class ^(hop-tui)$"
}

/// Определяет XDG data home (`~/.local/share` по умолчанию).
pub fn resolve_data_home(home: &Path, xdg_data_home: Option<&OsStr>) -> PathBuf {
    if let Some(val) = xdg_data_home
        && !val.is_empty()
    {
        let p = PathBuf::from(val);
        if p.is_absolute() || val.to_str().is_some_and(|s| s.starts_with('/')) {
            return p;
        }
    }
    home.join(".local/share")
}

/// Точка входа CLI (Linux).
#[cfg(target_os = "linux")]
pub fn run() -> Result<()> {
    let cmd = parse_args(std::env::args().skip(1))?;
    linux_exec::execute(cmd)
}

#[cfg(not(target_os = "linux"))]
pub fn run() -> Result<()> {
    let cmd = parse_args(std::env::args().skip(1))?;
    match cmd {
        Command::Help => {
            print!("{}", help_text());
            Ok(())
        }
        Command::Version => {
            println!("hop {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            eprintln!("Бинарник hop (hop-linux) предназначен только для Linux.");
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_exec {
    use std::env;
    use std::fs;
    use std::io::{self, BufRead, IsTerminal, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command as ProcCmd, Stdio};
    use std::time::Duration;

    use anyhow::{Context, Result, bail};
    use hop_core::diag::{
        RedactSecrets, check_ports, collect_singbox_log_errors, collect_singbox_stderr_errors,
        read_tail_utf8, sanitize_text, strip_ansi,
    };
    use hop_core::hy2;
    use hop_core::pac::PAC_URL;
    use hop_core::profile::HopProfile;
    use hop_core::proxy_link::ProxyLink;
    use hop_core::settings::{
        ExitSetting, OwnServer, Servers, Settings, parse_custom_domains, validate_ports,
        validate_smart_dns,
    };
    use hop_core::singbox_config::{self, Options};
    use hop_core::state::ExitKind;
    use hop_core::trojan::TcpLink;

    use super::{
        Command, CopyTarget, EnvShell, SetupArgs, SmartDnsAction, SubscriptionCommand, build_status_report,
        format_status_human, help_text, hyprland_windowrule_hint, render_desktop_entry, render_env,
        resolve_data_home,
    };
    use crate::clipboard::{self, ClipboardOutcome};
    use crate::ipc::unix::send_request;
    use crate::ipc::{DaemonState, Request, Response, UserConfigDto};
    use crate::paths::{LinuxPaths, expand_user_path};
    use crate::service::{self, ServiceManager};
    use crate::sysproxy;

    pub fn execute(cmd: Command) -> Result<()> {
        match cmd {
            Command::Help => {
                print!("{}", help_text());
                Ok(())
            }
            Command::Version => {
                println!("hop {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            Command::Daemon => crate::daemon::run(),
            Command::Tui { standalone } => crate::tui::run(standalone),
            Command::Setup(args) => cmd_setup(args),
            Command::SmartDns(action) => cmd_smart_dns(action),
            Command::Subscription(action) => cmd_subscription(action),
            Command::Status { json } => cmd_status(json),
            Command::Start => cmd_service_action("start"),
            Command::Stop => cmd_service_action("stop"),
            Command::Restart => cmd_service_action("restart"),
            Command::Enable => cmd_service_action("enable"),
            Command::Disable => cmd_service_action("disable"),
            Command::Uninstall => cmd_uninstall(),
            Command::Logs { sing_box, lines } => cmd_logs(sing_box, lines),
            Command::Diag {
                copy,
                services,
                conflicts,
            } => cmd_diag(copy, services, conflicts),
            Command::Copy(target) => cmd_copy(target),
            Command::Env { shell, unset } => cmd_env(shell, unset),
            Command::Run { ag, cmd } => cmd_run(ag, cmd),
            Command::Antigravity { cli, args } => cmd_antigravity(cli, args),
            Command::Export { path, no_servers } => cmd_export(&path, no_servers),
            Command::Import {
                path,
                allow_custom_dns,
            } => cmd_import(&path, allow_custom_dns),
            Command::InstallDesktop => cmd_install_desktop(),
        }
    }

    fn service_mgr(paths: &LinuxPaths) -> ServiceManager {
        let hop_exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
        ServiceManager::new(paths.clone(), hop_exe)
    }

    fn cmd_service_action(action: &str) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let svc = service_mgr(&paths);
        match action {
            "start" => {
                service::start_or_spawn(&paths)?;
                println!("Служба Hop запущена.");
            }
            "stop" => {
                let sock = paths.socket_path();
                if UnixStream::connect(&sock).is_ok() {
                    let _ = send_request(&sock, &Request::Shutdown);
                }
                svc.stop()?;
                println!("Служба Hop остановлена.");
            }
            "restart" => {
                svc.restart()?;
                println!("Служба Hop перезапущена.");
            }
            "enable" => {
                svc.enable()?;
                println!("Автозапуск Hop (systemd --user) включён.");
            }
            "disable" => {
                svc.disable()?;
                println!("Автозапуск Hop (systemd --user) выключен.");
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn prompt_line(out: &mut impl Write, reader: &mut impl BufRead, label: &str) -> Result<String> {
        write!(out, "{label}")?;
        out.flush()?;
        let mut buf = String::new();
        reader.read_line(&mut buf)?;
        Ok(buf.trim().to_string())
    }

    fn retain_local_fallback(servers: &mut Servers, previous: Servers) {
        if servers.own.as_ref().map(|s| s.link.trim())
            == previous.own.as_ref().map(|s| s.link.trim())
            && servers.own_udp.as_ref().map(|s| s.link.trim())
                == previous.own_udp.as_ref().map(|s| s.link.trim())
        {
            servers.fallback = previous.fallback;
        }
    }

    fn cmd_setup(mut args: SetupArgs) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let core_paths = paths.to_core(
            paths
                .find_sing_box()
                .unwrap_or_else(|| PathBuf::from("sing-box")),
        );

        let no_links_given =
            args.udp.is_none() && args.tcp.is_none() && args.proxy.is_none();
        if no_links_given {
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut stdout = io::stdout();
            println!("=== Настройка Hop ===");
            let u = prompt_line(
                &mut stdout,
                &mut reader,
                "1) UDP-сервер — рекомендуется (hysteria2://... или hy2://..., Enter пропустить): ",
            )?;
            let t = prompt_line(
                &mut stdout,
                &mut reader,
                "2) TCP-сервер — запасной (vless://... или trojan://..., Enter пропустить): ",
            )?;
            let p = prompt_line(
                &mut stdout,
                &mut reader,
                "3) Сторонний прокси (http://... или socks5://..., Enter пропустить): ",
            )?;
            args.udp = Some(u);
            args.tcp = Some(t);
            args.proxy = Some(p);
            if args.domains.is_none() {
                let d = prompt_line(
                    &mut stdout,
                    &mut reader,
                    "4) Свои домены через запятую (Enter пропустить): ",
                )?;
                args.domains = Some(d);
            }
        }

        validate_ports(args.main_port, args.ag_port)?;
        let custom_domains = parse_custom_domains(args.domains.as_deref().unwrap_or(""))?;

        let existing_settings = Settings::load(&core_paths.settings());
        let udp_raw = args.udp.unwrap_or_default().trim().to_string();
        let tcp_raw = args.tcp.unwrap_or_default().trim().to_string();
        let proxy_raw = args.proxy.unwrap_or_default().trim().to_string();

        let udp_parsed = if udp_raw.is_empty() {
            None
        } else {
            Some(hy2::parse(&udp_raw)?)
        };
        let tcp_parsed = if tcp_raw.is_empty() {
            None
        } else {
            Some(TcpLink::parse(&tcp_raw)?)
        };
        let proxy_parsed = if proxy_raw.is_empty() {
            None
        } else {
            let p = ProxyLink::parse_and_probe(&proxy_raw)?;
            if p.conflicts_with_hop_ports(args.main_port, args.ag_port, &[]) {
                bail!(
                    "Внешний прокси не может указывать на локальный порт Hop ({})",
                    p.port
                );
            }
            Some(p)
        };

        let sock = paths.socket_path();
        if UnixStream::connect(&sock).is_ok() {
            let dto = UserConfigDto {
                own_link: tcp_raw,
                udp_link: udp_raw,
                proxy_link: proxy_raw,
                presets: existing_settings.presets,
                proxy_all_google: existing_settings.proxy_all_google,
                smart_dns: existing_settings.smart_dns,
                custom_domains,
                ads_allow: existing_settings.ads_allow,
                check_targets: existing_settings.check_targets,
                main_port: args.main_port,
                antigravity_port: args.ag_port,
            };
            match send_request(&sock, &Request::SaveConfig(dto))? {
                Response::Ok => println!("Конфигурация обновлена и применена в работающем демоне."),
                Response::Error(e) => bail!("{e}"),
                other => bail!("неожиданный ответ демона: {other:?}"),
            }
        } else {
            let mut new_servers = Servers {
                own: tcp_parsed.as_ref().map(|p| OwnServer {
                    link: tcp_raw.clone(),
                    name: p.display_name(),
                }),
                own_udp: udp_parsed.as_ref().map(|p| OwnServer {
                    link: udp_raw.clone(),
                    name: p.display_name(),
                }),
                fallback: None,
                proxy: proxy_parsed.as_ref().map(|p| OwnServer {
                    link: p.normalized_link(),
                    name: p.display_name(),
                }),
            };
            retain_local_fallback(&mut new_servers, Servers::load(&core_paths.servers()));
            let fallback_parsed = new_servers
                .fallback
                .as_ref()
                .and_then(|s| TcpLink::parse(&s.link).ok());

            validate_smart_dns(
                &existing_settings.smart_dns,
                tcp_parsed.is_some() || udp_parsed.is_some(),
            )?;
            let mut settings = existing_settings;
            settings.main_port = args.main_port;
            settings.antigravity_port = args.ag_port;
            settings.custom_domains = custom_domains;

            fs::create_dir_all(&core_paths.config_dir)?;
            fs::create_dir_all(&core_paths.data_dir)?;
            fs::create_dir_all(&core_paths.logs_dir)?;

            if new_servers.is_empty() && !hop_core::subscription::active(&core_paths)? {
                new_servers.save(&core_paths.servers())?;
                settings.save(&core_paths.settings())?;
                let _ = fs::remove_file(core_paths.sing_box_config());
                println!("Сохранено (серверы пока не заданы).");
            } else {
                let sb_exe = paths.find_sing_box().context(
                    "не найден бинарник sing-box (установите sing-box или поместите в ~/.local/share/hop/bin/sing-box)",
                )?;
                let check_paths = paths.to_core(sb_exe);
                let effective_domains = settings.effective_domains();
                let iface = crate::netif::physical_default_interface();
                let default_exit = if udp_parsed.is_some() {
                    Some(ExitKind::OwnUdp)
                } else if tcp_parsed.is_some() {
                    Some(ExitKind::Own)
                } else if proxy_parsed.is_some() {
                    Some(ExitKind::Proxy)
                } else {
                    fallback_parsed.as_ref().map(|_| ExitKind::Fallback)
                };
                let cfg = singbox_config::build_for_paths(
                    &Options {
                        own: tcp_parsed.as_ref(),
                        own_udp: udp_parsed.as_ref(),
                        fallback: fallback_parsed.as_ref(),
                        proxy: proxy_parsed.as_ref(),
                        proxy_check_port: None,
                        default_exit,
                        secret: "hop-setup-check",
                        bind_interface: iface.as_deref(),
                        main_port: settings.main_port,
                        antigravity_port: settings.antigravity_port,
                        proxy_all_google: settings.proxy_all_google,
                        smart_dns: &settings.smart_dns,
                        custom_domains: &effective_domains,
                        ads: None,
                        dns_in: false,
                        dns_redirect: false,
                        dns_server: settings.dns_server.as_deref(),
                        dns_bootstrap: settings.dns_bootstrap.as_deref(),
                    },
                    &check_paths,
                )?;
                singbox_config::write_and_check(&check_paths, &cfg)?;
                new_servers.save(&check_paths.servers())?;
                settings.save(&check_paths.settings())?;
                println!("Конфигурация проверена через sing-box и сохранена.");
            }

            if !args.no_service {
                service::start_or_spawn(&paths)?;
                println!("Фоновая служба Hop запущена.");
            }
        }

        println!(
            "\nЛокальные прокси:\n  Основной:    http://127.0.0.1:{}\n  Antigravity: http://127.0.0.1:{}\n\n\
             Полезные команды:\n  eval \"$(hop env)\"\n  hop run claude\n  hop antigravity --cli",
            args.main_port, args.ag_port
        );
        Ok(())
    }

    fn try_fetch_state(paths: &LinuxPaths) -> Option<DaemonState> {
        let sock = paths.socket_path();
        if !sock.exists() {
            return None;
        }
        match send_request(&sock, &Request::GetState) {
            Ok(Response::State(s)) => Some(s),
            _ => None,
        }
    }

    fn cmd_status(json: bool) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let core_paths = paths.to_core(PathBuf::from("sing-box"));
        let svc = service_mgr(&paths);
        let active = svc.is_active();
        let enabled = svc.is_enabled();
        let mode = svc.mode().as_str().to_string();
        let daemon = try_fetch_state(&paths);
        let sysproxy_st = sysproxy::status(&paths, PAC_URL);
        let settings = Settings::load(&core_paths.settings());
        let servers = Servers::load(&core_paths.servers());

        let report = build_status_report(
            daemon.as_ref(),
            active,
            &mode,
            enabled,
            &sysproxy_st,
            &settings,
            &servers,
        );

        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!("{}", format_status_human(&report));
        }
        Ok(())
    }

    fn cmd_uninstall() -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let svc = service_mgr(&paths);

        let sock = paths.socket_path();
        if UnixStream::connect(&sock).is_ok() {
            let _ = send_request(&sock, &Request::Shutdown);
        }
        let _ = svc.disable();
        let _ = svc.stop();

        let _ = sysproxy::restore(&paths, PAC_URL);

        if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from) {
            let unit = crate::service::systemd_unit_path(&home);
            if unit.exists() {
                let _ = fs::remove_file(&unit);
            }
            if svc.systemd_info().available {
                let _ = ProcCmd::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }

            let data_home = resolve_data_home(&home, env::var_os("XDG_DATA_HOME").as_deref());
            let _ = fs::remove_file(data_home.join("applications/hop.desktop"));
            let _ = fs::remove_file(data_home.join("icons/hicolor/256x256/apps/hop.png"));
            let _ = fs::remove_file(data_home.join("icons/hicolor/scalable/apps/hop.svg"));
        }

        for dir in [&paths.config_dir, &paths.data_dir, &paths.logs_dir] {
            if dir.exists() {
                let _ = fs::remove_dir_all(dir);
            }
        }
        for file in [paths.socket_path(), paths.lock_path(), paths.pid_path()] {
            let _ = fs::remove_file(file);
        }

        println!("Служба, desktop-ярлык и конфиги Hop удалены.");
        Ok(())
    }

    fn cmd_logs(sing_box: bool, lines: usize) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let file_name = if sing_box { "sing-box.log" } else { "hop.log" };
        let path = paths.logs_dir.join(file_name);
        if !path.exists() {
            println!("Журнал пока не создан ({}).", path.display());
            return Ok(());
        }
        let Some(raw) = read_tail_utf8(&path, 256 * 1024) else {
            println!("Не удалось прочитать журнал {}.", path.display());
            return Ok(());
        };
        let clean = strip_ansi(&raw);
        let all: Vec<&str> = clean.lines().collect();
        let start = all.len().saturating_sub(lines);
        for line in &all[start..] {
            println!("{line}");
        }
        Ok(())
    }

    fn build_diagnostics(paths: &LinuxPaths) -> Result<String> {
        let sock = paths.socket_path();
        if sock.exists()
            && let Ok(Response::Diagnostics(report)) = send_request(&sock, &Request::GetDiagnostics)
        {
            return Ok(report);
        }

        // Офлайн-отчёт, если демон не запущен.
        let core_paths = paths.to_core(PathBuf::from("sing-box"));
        let settings = Settings::load(&core_paths.settings());
        let servers = Servers::load(&core_paths.servers());
        let secrets = RedactSecrets::from_runtime(&servers, "").with_smart_dns(&settings.smart_dns).with_subscription(&core_paths);
        let ports = check_ports(settings.main_port, settings.antigravity_port, 1412);
        let stderr_errs = collect_singbox_stderr_errors(&core_paths.sing_box_stderr_log());
        let log_errs = collect_singbox_log_errors(&core_paths.sing_box_log());

        let mut out = String::new();
        out.push_str("=== Диагностика Hop (демон остановлен) ===\n");
        out.push_str(&format!(
            "Версия Hop: {} ({})\n",
            env!("CARGO_PKG_VERSION"),
            env::consts::ARCH
        ));
        out.push_str(&format!(
            "ОС: {} {}\n\n",
            env::consts::OS,
            env::consts::ARCH
        ));
        out.push_str("--- Локальные порты (127.0.0.1) ---\n");
        for p in ports {
            let st = if p.open { "слушает" } else { "закрыт" };
            out.push_str(&format!("{}: {} — {st}\n", p.label, p.port));
        }
        if servers.fallback.is_some() {
            let port = ExitKind::Fallback.check_port();
            let st = if port_is_listening(port) { "слушает" } else { "закрыт" };
            out.push_str(&format!("Проверка резервного TCP: {port} — {st}\n"));
        }
        out.push_str("\n--- Последние ошибки sing-box ---\n");
        if stderr_errs.is_empty() && log_errs.is_empty() {
            out.push_str("(ошибок в логах не обнаружено)\n");
        } else {
            for line in stderr_errs.into_iter().chain(log_errs) {
                out.push_str(&format!("{}\n", sanitize_text(&line, &secrets)));
            }
        }
        Ok(out)
    }

    fn print_copy_outcome(label: &str, outcome: ClipboardOutcome) -> Result<()> {
        match outcome {
            ClipboardOutcome::Copied(tool) => {
                println!("Скопировано ({tool}): {label}");
                Ok(())
            }
            ClipboardOutcome::Osc52Sent => {
                println!("Отправлено в буфер через OSC 52: {label}");
                Ok(())
            }
            ClipboardOutcome::Failed(e) => bail!("не удалось скопировать: {e}"),
        }
    }

    fn cmd_diag(copy: bool, services: bool, conflicts: bool) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let report = if services || conflicts {
            let daemon = try_fetch_state(&paths);
            let mut sections = Vec::new();
            if conflicts {
                sections.push(crate::conflicts::report(&paths, daemon.as_ref()));
            }
            if services {
                if let Some(state) = daemon.as_ref().filter(|s| s.snapshot.singbox.ready) {
                    eprintln!("Проверяю сервисы через Hop. Это займёт до 15 секунд.");
                    sections.push(hop_core::ag_diag::services_report(
                        state.config.main_port,
                        state.config.antigravity_port,
                    ));
                } else {
                    sections.push("Проверка сервисов недоступна. Запустите демон Hop и дождитесь подключения sing-box.".to_owned());
                }
            }
            format!("{}\n", sections.join("\n").trim_end())
        } else {
            build_diagnostics(&paths)?
        };
        if copy {
            let outcome = clipboard::copy_text(&report);
            print_copy_outcome("диагностический отчёт", outcome)?;
        } else {
            print!("{report}");
        }
        Ok(())
    }

    fn cmd_copy(target: CopyTarget) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let core_paths = paths.to_core(PathBuf::from("sing-box"));
        let settings = Settings::load(&core_paths.settings());
        match target {
            CopyTarget::Main => {
                let url = format!("http://127.0.0.1:{}", settings.main_port);
                let outcome = clipboard::copy_text(&url);
                print_copy_outcome(&url, outcome)
            }
            CopyTarget::Ag => {
                let url = format!("http://127.0.0.1:{}", settings.antigravity_port);
                let outcome = clipboard::copy_text(&url);
                print_copy_outcome(&url, outcome)
            }
            CopyTarget::Diag => {
                let report = build_diagnostics(&paths)?;
                let outcome = clipboard::copy_text(&report);
                print_copy_outcome("диагностический отчёт", outcome)
            }
        }
    }

    fn cmd_env(shell: EnvShell, unset: bool) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let core_paths = paths.to_core(PathBuf::from("sing-box"));
        let settings = Settings::load(&core_paths.settings());
        print!(
            "{}",
            render_env(settings.main_port, settings.antigravity_port, shell, unset)
        );
        Ok(())
    }

    fn port_is_listening(port: u16) -> bool {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
    }

    fn cmd_run(ag: bool, cmd: Vec<String>) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let core_paths = paths.to_core(PathBuf::from("sing-box"));
        let settings = Settings::load(&core_paths.settings());
        let port = if ag {
            settings.antigravity_port
        } else {
            settings.main_port
        };
        if !port_is_listening(port) {
            eprintln!(
                "Предупреждение: локальный прокси 127.0.0.1:{port} не отвечает (выполните `hop start` или `hop setup`)."
            );
        }
        let proxy = format!("http://127.0.0.1:{port}");
        let ag_proxy = format!("http://127.0.0.1:{}", settings.antigravity_port);
        let prog = &cmd[0];
        let mut proc = ProcCmd::new(prog);
        proc.args(&cmd[1..])
            .env("HTTP_PROXY", &proxy)
            .env("HTTPS_PROXY", &proxy)
            .env("http_proxy", &proxy)
            .env("https_proxy", &proxy)
            .env("NO_PROXY", "localhost,127.0.0.1,::1")
            .env("no_proxy", "localhost,127.0.0.1,::1")
            .env("HOP_AG_PROXY", &ag_proxy);
        let err = proc.exec();
        Err(err).with_context(|| format!("не удалось запустить «{prog}»"))
    }

    fn find_in_path(bin: &str) -> Option<PathBuf> {
        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join(bin);
            if let Ok(meta) = fs::metadata(&cand)
                && meta.is_file()
                && (meta.permissions().mode() & 0o111 != 0)
            {
                return Some(cand);
            }
        }
        None
    }

    fn cmd_antigravity(cli: bool, args: Vec<String>) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let core_paths = paths.to_core(PathBuf::from("sing-box"));
        let settings = Settings::load(&core_paths.settings());
        let ag_port = settings.antigravity_port;
        if !port_is_listening(ag_port) {
            bail!(
                "Порт Antigravity {ag_port} не отвечает. Сначала выполните `hop setup` или `hop start`."
            );
        }

        let proxy = format!("http://127.0.0.1:{ag_port}");
        let mut proc = if cli {
            let bin = find_in_path("agy").context("не найден CLI `agy` в PATH")?;
            let mut c = ProcCmd::new(bin);
            c.args(&args);
            c
        } else {
            let bin = find_in_path("antigravity-ide")
                .or_else(|| find_in_path("antigravity"))
                .context("не найден Antigravity IDE (`antigravity-ide` / `antigravity`) в PATH")?;
            let mut c = ProcCmd::new(bin);
            c.arg(format!("--proxy-server={proxy}")).args(&args);
            c
        };

        proc.env("HTTP_PROXY", &proxy)
            .env("HTTPS_PROXY", &proxy)
            .env("http_proxy", &proxy)
            .env("https_proxy", &proxy)
            .env("NO_PROXY", "localhost,127.0.0.1,::1")
            .env("no_proxy", "localhost,127.0.0.1,::1")
            .env("HOP_AG_PROXY", &proxy);
        let err = proc.exec();
        Err(err).context("не удалось запустить Antigravity")
    }

    fn install_icon_if_present(exe: &Path, data_home: &Path) -> &'static str {
        let mut candidates: Vec<(PathBuf, &'static str, &'static str)> = Vec::new();
        if let Some(dir) = exe.parent() {
            candidates.push((dir.join("hop.svg"), "scalable/apps/hop.svg", "hop"));
            candidates.push((dir.join("hop.png"), "256x256/apps/hop.png", "hop"));
            candidates.push((dir.join("assets/hop.svg"), "scalable/apps/hop.svg", "hop"));
            candidates.push((dir.join("assets/hop.png"), "256x256/apps/hop.png", "hop"));
            candidates.push((
                dir.join("../share/icons/hicolor/scalable/apps/hop.svg"),
                "scalable/apps/hop.svg",
                "hop",
            ));
            candidates.push((
                dir.join("../share/icons/hicolor/256x256/apps/hop.png"),
                "256x256/apps/hop.png",
                "hop",
            ));
            candidates.push((dir.join("../share/pixmaps/hop.png"), "256x256/apps/hop.png", "hop"));
        }

        let icons_root = data_home.join("icons/hicolor");
        for (src, rel_dst, icon_name) in candidates {
            if src.is_file() {
                let dst = icons_root.join(rel_dst);
                if let Some(p) = dst.parent() {
                    let _ = fs::create_dir_all(p);
                }
                if fs::copy(&src, &dst).is_ok() {
                    let _ = ProcCmd::new("gtk-update-icon-cache")
                        .arg("-f")
                        .arg("-t")
                        .arg(&icons_root)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    println!("Иконка скопирована: {}", dst.display());
                    return icon_name;
                }
            }
        }

        if icons_root.join("scalable/apps/hop.svg").is_file()
            || icons_root.join("256x256/apps/hop.png").is_file()
            || Path::new("/usr/share/icons/hicolor/scalable/apps/hop.svg").is_file()
            || Path::new("/usr/share/icons/hicolor/256x256/apps/hop.png").is_file()
        {
            "hop"
        } else {
            "network-vpn"
        }
    }

    fn cmd_subscription(command: SubscriptionCommand) -> Result<()> {
        use crate::subscription::{Action, Service, read_source, report_with_servers, request};

        let paths = LinuxPaths::resolve()?;
        let action = match command {
            SubscriptionCommand::Run(action) => action,
            SubscriptionCommand::Import(Some(path)) => {
                let path = expand_user_path(&path.to_string_lossy());
                let file = fs::File::open(path).context("Не удалось открыть файл подписки")?;
                Action::Import(read_source(file)?)
            }
            SubscriptionCommand::Import(None) => {
                let stdin = io::stdin();
                if stdin.is_terminal() {
                    bail!("Передайте источник подписки из файла или перенаправьте его в stdin");
                }
                Action::Import(read_source(stdin.lock())?)
            }
        };
        let checking = matches!(action, Action::Check);
        let reply = request(&paths, action)?;
        if let Some(count) = reply.imported {
            println!("Серверов в подписке: {count}");
        }
        if checking {
            println!("Проверка запрошена. Результаты доступны в hop subscription status.");
            return Ok(());
        }
        for service in Service::ALL {
            println!("{} — {}", service.label(), service.choice(&reply.status.choices));
        }
        let report = report_with_servers(&reply.status);
        if !report.trim().is_empty() {
            println!("\n{}", report.trim_end());
        }
        println!("Обновление по сохранённому адресу — {}", if reply.status.can_refresh { "доступно" } else { "недоступно" });
        Ok(())
    }

    fn cmd_smart_dns(action: SmartDnsAction) -> Result<()> {
        let paths = LinuxPaths::resolve()?;
        let sock = paths.socket_path();
        let core_paths = paths.to_core(PathBuf::from("sing-box"));
        let connected = UnixStream::connect(&sock).is_ok();

        let config = match action {
            SmartDnsAction::Status => {
                let dns = if connected {
                    match send_request(&sock, &Request::GetState)? {
                        Response::State(state) => state.config.smart_dns,
                        Response::Error(e) => bail!("{e}"),
                        _ => bail!("Не удалось прочитать настройки Smart DNS"),
                    }
                } else {
                    Settings::load(&core_paths.settings()).smart_dns
                };
                println!("Smart DNS {}", if dns.enabled { "включён" } else { "выключен" });
                let provider = if dns.custom_url.is_some() {
                    "свой HTTPS DNS"
                } else {
                    "MagicDNS"
                };
                println!("Провайдер — {provider}");
                for (label, selected) in [
                    ("Google (вход и сервисы, кроме YouTube)", dns.google),
                    ("OpenAI и ChatGPT", dns.openai),
                    ("Claude", dns.claude),
                ] {
                    println!("{} — {}", label, if selected { "да" } else { "нет" });
                }
                return Ok(());
            }
            SmartDnsAction::Enable(dns) => Some(dns),
            SmartDnsAction::Disable => None,
        };
        if connected {
            match send_request(&sock, &Request::SetSmartDns { config })? {
                Response::Ok => println!("Настройки Smart DNS применены."),
                Response::Error(e) => bail!("{e}"),
                _ => bail!("Не удалось применить настройки Smart DNS"),
            }
        } else {
            let mut settings = Settings::load(&core_paths.settings());
            match config {
                Some(dns) => {
                    let servers = Servers::load(&core_paths.servers());
                    let tcp = servers.own.as_ref().map(|s| TcpLink::parse(&s.link)).transpose()?;
                    let udp = servers.own_udp.as_ref().map(|s| hy2::parse(&s.link)).transpose()?;
                    singbox_config::validate_smart_dns_relays(&dns, tcp.as_ref(), udp.as_ref())?;
                    settings.smart_dns = dns;
                }
                None => settings.smart_dns.enabled = false,
            }
            fs::create_dir_all(&core_paths.config_dir)?;
            settings.save(&core_paths.settings())?;
            println!("Настройки Smart DNS сохранены и вступят в силу при запуске Hop.");
        }
        Ok(())
    }

    fn cmd_export(path: &Path, no_servers: bool) -> Result<()> {
        let target = expand_user_path(&path.to_string_lossy());
        let include_servers = !no_servers;
        let paths = LinuxPaths::resolve()?;
        let sock = paths.socket_path();

        let profile = if UnixStream::connect(&sock).is_ok() {
            match send_request(&sock, &Request::ExportProfile { include_servers })? {
                Response::ProfileJson(json) => HopProfile::from_json_str(&json)?,
                Response::Error(e) => bail!("{e}"),
                other => bail!("неожиданный ответ демона: {other:?}"),
            }
        } else {
            let core_paths = paths.to_core(PathBuf::from("sing-box"));
            let settings = Settings::load(&core_paths.settings());
            let servers = include_servers.then(|| Servers::load(&core_paths.servers()));
            HopProfile::new(settings, servers)
        };

        profile.write_to_file(&target)?;
        println!(
            "Профиль экспортирован в {} (серверы: {}).",
            target.display(),
            if include_servers { "включены" } else { "нет" }
        );
        Ok(())
    }

    fn cmd_import(path: &Path, allow_custom_dns: bool) -> Result<()> {
        let source = expand_user_path(&path.to_string_lossy());
        let profile = HopProfile::read_from_file(&source)?;
        crate::ipc::require_custom_dns_consent(&profile.settings.smart_dns, allow_custom_dns)
            .context("Сторонний DNS в профиле. Для доверенного профиля повторите импорт с --allow-custom-dns.")?;
        let json = profile.to_json_pretty()?;

        let paths = LinuxPaths::resolve()?;
        let sock = paths.socket_path();
        if UnixStream::connect(&sock).is_ok() {
            match send_request(&sock, &Request::ImportProfile { json, allow_custom_dns })? {
                Response::ProfileImported {
                    servers_imported,
                    has_any_server,
                } => {
                    if servers_imported {
                        println!("Профиль .hop импортирован и применён в работающем демоне.");
                    } else {
                        println!(
                            "Настройки из .hop импортированы в работающий демон (текущие серверы сохранены)."
                        );
                    }
                    if !has_any_server {
                        println!("Примечание: серверы не заданы.");
                    }
                    return Ok(());
                }
                Response::Error(e) => bail!("{e}"),
                other => bail!("неожиданный ответ демона: {other:?}"),
            }
        }

        let core_paths = paths.to_core(
            paths
                .find_sing_box()
                .unwrap_or_else(|| PathBuf::from("sing-box")),
        );
        fs::create_dir_all(&core_paths.config_dir)?;
        fs::create_dir_all(&core_paths.data_dir)?;
        fs::create_dir_all(&core_paths.logs_dir)?;

        let mut st = Settings::load(&core_paths.settings());
        let servers_imported = profile.servers.is_some();
        let previous = Servers::load(&core_paths.servers());
        let servers = match profile.servers {
            Some(mut s) => {
                s.fallback = None;
                retain_local_fallback(&mut s, previous);
                s
            }
            None => previous,
        };

        let own_parsed = servers
            .own
            .as_ref()
            .map(|s| TcpLink::parse(&s.link))
            .transpose()?;
        let udp_parsed = servers
            .own_udp
            .as_ref()
            .map(|s| hy2::parse(&s.link))
            .transpose()?;
        let fallback_parsed = servers
            .fallback
            .as_ref()
            .and_then(|s| TcpLink::parse(&s.link).ok());
        let proxy_parsed = servers
            .proxy
            .as_ref()
            .map(|s| ProxyLink::parse(&s.link))
            .transpose()?;
        if let Some(ref p) = proxy_parsed
            && p.conflicts_with_hop_ports(
                profile.settings.main_port,
                profile.settings.antigravity_port,
                &[],
            )
        {
            bail!(
                "Внешний прокси в профиле указывает на локальный порт Hop ({})",
                p.port
            );
        }
        let has_any_server = !servers.is_empty() || hop_core::subscription::active(&core_paths)?;

        st.dns_server = profile.settings.dns_server;
        st.dns_bootstrap = profile.settings.dns_bootstrap;
        if profile.settings.check_interval_sec > 0 {
            st.check_interval_sec = profile.settings.check_interval_sec;
        }
        st.presets = profile.settings.presets;
        st.proxy_all_google = profile.settings.proxy_all_google;
        singbox_config::validate_smart_dns_relays(
            &profile.settings.smart_dns,
            own_parsed.as_ref(),
            udp_parsed.as_ref(),
        )?;
        st.smart_dns = profile.settings.smart_dns;
        st.custom_domains = profile.settings.custom_domains;
        st.ads_allow = profile.settings.ads_allow;
        st.check_targets = profile.settings.check_targets;
        st.main_port = profile.settings.main_port;
        st.antigravity_port = profile.settings.antigravity_port;
        st.ads_block = profile.settings.ads_block;
        st.system_proxy = profile.settings.system_proxy;
        if has_any_server {
            st.exit = profile.settings.exit;
        }

        if !has_any_server {
            servers.save(&core_paths.servers())?;
            st.save(&core_paths.settings())?;
            let _ = fs::remove_file(core_paths.sing_box_config());
        } else {
            if let Some(sb_exe) = paths.find_sing_box() {
                let check_paths = paths.to_core(sb_exe);
                let effective_domains = st.effective_domains();
                let iface = crate::netif::physical_default_interface();
                let default_exit = match st.exit {
                    ExitSetting::Own if own_parsed.is_some() => Some(ExitKind::Own),
                    ExitSetting::OwnUdp if udp_parsed.is_some() => Some(ExitKind::OwnUdp),
                    ExitSetting::Proxy if proxy_parsed.is_some() => Some(ExitKind::Proxy),
                    _ if udp_parsed.is_some() => Some(ExitKind::OwnUdp),
                    _ if own_parsed.is_some() => Some(ExitKind::Own),
                    _ if proxy_parsed.is_some() => Some(ExitKind::Proxy),
                    _ => fallback_parsed.as_ref().map(|_| ExitKind::Fallback),
                };
                let cfg = singbox_config::build_for_paths(
                    &Options {
                        own: own_parsed.as_ref(),
                        own_udp: udp_parsed.as_ref(),
                        fallback: fallback_parsed.as_ref(),
                        proxy: proxy_parsed.as_ref(),
                        proxy_check_port: None,
                        default_exit,
                        secret: "hop-import-check",
                        bind_interface: iface.as_deref(),
                        main_port: st.main_port,
                        antigravity_port: st.antigravity_port,
                        proxy_all_google: st.proxy_all_google,
                        smart_dns: &st.smart_dns,
                        custom_domains: &effective_domains,
                        ads: None,
                        dns_in: false,
                        dns_redirect: false,
                        dns_server: st.dns_server.as_deref(),
                        dns_bootstrap: st.dns_bootstrap.as_deref(),
                    },
                    &check_paths,
                )?;
                singbox_config::write_and_check(&check_paths, &cfg)?;
            }
            servers.save(&core_paths.servers())?;
            st.save(&core_paths.settings())?;
        }

        if servers_imported {
            println!("Профиль .hop импортирован в оффлайн-конфигурацию.");
        } else {
            println!("Настройки из .hop импортированы (текущие серверы сохранены).");
        }

        let svc = service_mgr(&paths);
        if svc.is_active() {
            svc.restart()?;
            println!("Служба Hop перезапущена.");
        }
        Ok(())
    }

    fn cmd_install_desktop() -> Result<()> {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .context("не задана переменная окружения HOME")?;
        let data_home = resolve_data_home(&home, env::var_os("XDG_DATA_HOME").as_deref());
        let apps_dir = data_home.join("applications");
        fs::create_dir_all(&apps_dir)
            .with_context(|| format!("не удалось создать {}", apps_dir.display()))?;

        let hop_exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
        let icon = install_icon_if_present(&hop_exe, &data_home);
        let desktop_path = apps_dir.join("hop.desktop");
        let content = render_desktop_entry(&hop_exe, icon);
        fs::write(&desktop_path, content)
            .with_context(|| format!("не удалось записать {}", desktop_path.display()))?;
        fs::set_permissions(&desktop_path, fs::Permissions::from_mode(0o644))?;

        let _ = ProcCmd::new("update-desktop-database")
            .arg(&apps_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        println!("Ярлык установлен: {}", desktop_path.display());
        println!("\n{}", hyprland_windowrule_hint());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{ProcStatusDto, SnapshotDto, UserConfigDto};
    use hop_core::settings::{CheckTargets, DomainPresets};

    #[test]
    fn subscription_commands_require_a_file_or_stdin_and_support_all_services() {
        assert_eq!(
            parse_args(["subscription", "import", "-"]).unwrap(),
            Command::Subscription(SubscriptionCommand::Import(None)),
        );
        assert_eq!(
            parse_args(["subscription", "import", "/tmp/list.txt"]).unwrap(),
            Command::Subscription(SubscriptionCommand::Import(Some(PathBuf::from("/tmp/list.txt")))),
        );
        for route in ["auto", "off"] {
            assert_eq!(
                parse_args(["subscription", "set", "all", route]).unwrap(),
                Command::Subscription(SubscriptionCommand::Run(SubscriptionAction::Set {
                    target: Target::All,
                    route: route.into(),
                })),
            );
        }
        let source = "https://example.org/private-token";
        for args in [vec!["subscription", "import", source], vec!["subscription", "set", "codex", source]] {
            let error = parse_args(args).unwrap_err().to_string();
            assert!(!error.contains("private-token"));
        }
    }

    #[test]
    fn parses_smart_dns_provider_and_services() {
        assert_eq!(parse_args(["smart-dns"]).unwrap(), Command::SmartDns(SmartDnsAction::Status));
        assert_eq!(
            parse_args(["smart-dns", "off"]).unwrap(),
            Command::SmartDns(SmartDnsAction::Disable),
        );
        assert_eq!(parse_args(["smart-dns", "off", "--help"]).unwrap(), Command::Help);
        assert_eq!(
            parse_args(["smart-dns", "on", "--google"]).unwrap(),
            Command::SmartDns(SmartDnsAction::Enable(SmartDns { enabled: true, ..SmartDns::default() })),
        );
        assert_eq!(
            parse_args(["smart-dns", "on", "--doh=https://dns.example/dns-query", "--openai", "--claude"]).unwrap(),
            Command::SmartDns(SmartDnsAction::Enable(SmartDns {
                enabled: true,
                custom_url: Some("https://dns.example/dns-query".into()),
                google: false,
                openai: true,
                claude: true,
            })),
        );
        assert!(parse_args(["smart-dns", "on"]).is_err());
        assert!(parse_args(["smart-dns", "on", "--youtube"]).is_err());
        assert!(parse_args(["smart-dns", "on", "--doh", "http://dns.example/query", "--google"]).is_err());
    }

    #[test]
    fn parses_consent_to_import_custom_dns() {
        assert_eq!(
            parse_args(["import", "--allow-custom-dns", "shared.hop"]).unwrap(),
            Command::Import { path: PathBuf::from("shared.hop"), allow_custom_dns: true },
        );
    }


    #[test]
    fn parses_all_cli_commands_and_flags() {
        assert_eq!(parse_args::<_, &str>([]).unwrap(), Command::Tui { standalone: false });
        assert_eq!(parse_args(["tui"]).unwrap(), Command::Tui { standalone: false });
        assert_eq!(
            parse_args(["tui", "--standalone"]).unwrap(),
            Command::Tui { standalone: true }
        );
        assert_eq!(parse_args(["daemon"]).unwrap(), Command::Daemon);

        assert_eq!(
            parse_args([
                "setup",
                "--udp",
                "hy2://a@b:443",
                "--tcp=vless://id@c:443",
                "--proxy",
                "socks5://127.0.0.1:1080",
                "--domains",
                "cursor.sh,figma.com",
                "--port",
                "1500",
                "--ag-port",
                "1514",
                "--no-service",
            ])
            .unwrap(),
            Command::Setup(SetupArgs {
                udp: Some("hy2://a@b:443".into()),
                tcp: Some("vless://id@c:443".into()),
                proxy: Some("socks5://127.0.0.1:1080".into()),
                domains: Some("cursor.sh,figma.com".into()),
                main_port: 1500,
                ag_port: 1514,
                no_service: true,
            })
        );

        assert_eq!(parse_args(["status"]).unwrap(), Command::Status { json: false });
        assert_eq!(parse_args(["status", "--json"]).unwrap(), Command::Status { json: true });

        assert_eq!(parse_args(["start"]).unwrap(), Command::Start);
        assert_eq!(parse_args(["stop"]).unwrap(), Command::Stop);
        assert_eq!(parse_args(["restart"]).unwrap(), Command::Restart);
        assert_eq!(parse_args(["enable"]).unwrap(), Command::Enable);
        assert_eq!(parse_args(["disable"]).unwrap(), Command::Disable);
        assert_eq!(parse_args(["uninstall"]).unwrap(), Command::Uninstall);

        assert_eq!(
            parse_args(["logs"]).unwrap(),
            Command::Logs {
                sing_box: false,
                lines: 40
            }
        );
        assert_eq!(
            parse_args(["logs", "--sing-box", "-n", "100"]).unwrap(),
            Command::Logs {
                sing_box: true,
                lines: 100
            }
        );
        assert_eq!(
            parse_args(["logs", "-n25"]).unwrap(),
            Command::Logs {
                sing_box: false,
                lines: 25
            }
        );

        assert_eq!(
            parse_args(["diag"]).unwrap(),
            Command::Diag { copy: false, services: false, conflicts: false },
        );
        assert_eq!(
            parse_args(["diag", "--copy"]).unwrap(),
            Command::Diag { copy: true, services: false, conflicts: false },
        );
        assert_eq!(
            parse_args(["diag", "--conflicts"]).unwrap(),
            Command::Diag { copy: false, services: false, conflicts: true },
        );
        assert_eq!(
            parse_args(["diag", "--services"]).unwrap(),
            Command::Diag { copy: false, services: true, conflicts: false },
        );
        assert_eq!(
            parse_args(["diag", "--services", "--conflicts", "--copy"]).unwrap(),
            Command::Diag { copy: true, services: true, conflicts: true },
        );

        assert_eq!(parse_args(["copy"]).unwrap(), Command::Copy(CopyTarget::Main));
        assert_eq!(parse_args(["copy", "ag"]).unwrap(), Command::Copy(CopyTarget::Ag));
        assert_eq!(parse_args(["copy", "diag"]).unwrap(), Command::Copy(CopyTarget::Diag));

        assert_eq!(
            parse_args(["env"]).unwrap(),
            Command::Env {
                shell: EnvShell::Sh,
                unset: false
            }
        );
        assert_eq!(
            parse_args(["env", "--fish"]).unwrap(),
            Command::Env {
                shell: EnvShell::Fish,
                unset: false
            }
        );
        assert_eq!(
            parse_args(["env", "--fish", "--unset"]).unwrap(),
            Command::Env {
                shell: EnvShell::Fish,
                unset: true
            }
        );

        assert_eq!(
            parse_args(["run", "--ag", "--", "claude", "--help"]).unwrap(),
            Command::Run {
                ag: true,
                cmd: vec!["claude".into(), "--help".into()]
            }
        );
        assert_eq!(
            parse_args(["run", "codex", "-v"]).unwrap(),
            Command::Run {
                ag: false,
                cmd: vec!["codex".into(), "-v".into()]
            }
        );

        assert_eq!(
            parse_args(["antigravity", "--cli", "chat", "--help"]).unwrap(),
            Command::Antigravity {
                cli: true,
                args: vec!["chat".into(), "--help".into()]
            }
        );
        assert_eq!(parse_args(["install-desktop"]).unwrap(), Command::InstallDesktop);
        assert_eq!(
            parse_args(["export", "backup.hop"]).unwrap(),
            Command::Export {
                path: PathBuf::from("backup.hop"),
                no_servers: false,
            }
        );
        assert_eq!(
            parse_args(["export", "--no-servers", "~/my.hop"]).unwrap(),
            Command::Export {
                path: PathBuf::from("~/my.hop"),
                no_servers: true,
            }
        );
        assert_eq!(
            parse_args(["export", "out.hop", "--no-servers"]).unwrap(),
            Command::Export {
                path: PathBuf::from("out.hop"),
                no_servers: true,
            }
        );
        assert_eq!(
            parse_args(["import", "/tmp/my.hop"]).unwrap(),
            Command::Import {
                path: PathBuf::from("/tmp/my.hop"),
                allow_custom_dns: false,
            }
        );
        assert_eq!(parse_args(["export", "--help"]).unwrap(), Command::Help);
        assert_eq!(parse_args(["import", "-h"]).unwrap(), Command::Help);
        assert_eq!(parse_args(["--version"]).unwrap(), Command::Version);
        assert_eq!(parse_args(["-V"]).unwrap(), Command::Version);
        assert_eq!(parse_args(["--help"]).unwrap(), Command::Help);
        assert_eq!(parse_args(["-h"]).unwrap(), Command::Help);

        assert!(parse_args(["unknown-cmd"]).is_err());
        assert!(parse_args(["run"]).is_err());
        assert!(parse_args(["copy", "bad"]).is_err());
        assert!(parse_args(["export"]).is_err());
        assert!(parse_args(["export", "a.hop", "b.hop"]).is_err());
        assert!(parse_args(["export", "--bad", "a.hop"]).is_err());
        assert!(parse_args(["import"]).is_err());
        assert!(parse_args(["import", "a.hop", "b.hop"]).is_err());
        assert!(parse_args(["import", "--bad"]).is_err());
        assert!(help_text().contains("hop export"));
        assert!(help_text().contains("hop import"));
    }

    #[test]
    fn generates_hop_env_for_sh_fish_and_unset() {
        let sh = render_env(1400, 1414, EnvShell::Sh, false);
        assert!(sh.contains("export HTTP_PROXY=\"http://127.0.0.1:1400\"\n"));
        assert!(sh.contains("export HTTPS_PROXY=\"http://127.0.0.1:1400\"\n"));
        assert!(sh.contains("export http_proxy=\"http://127.0.0.1:1400\"\n"));
        assert!(sh.contains("export https_proxy=\"http://127.0.0.1:1400\"\n"));
        assert!(sh.contains("export NO_PROXY=\"localhost,127.0.0.1,::1\"\n"));
        assert!(sh.contains("export HOP_AG_PROXY=\"http://127.0.0.1:1414\"\n"));

        let fish = render_env(1500, 1514, EnvShell::Fish, false);
        assert!(fish.contains("set -gx HTTP_PROXY \"http://127.0.0.1:1500\"\n"));
        assert!(fish.contains("set -gx HOP_AG_PROXY \"http://127.0.0.1:1514\"\n"));

        let sh_unset = render_env(1400, 1414, EnvShell::Sh, true);
        assert_eq!(
            sh_unset,
            "unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy HOP_AG_PROXY\n"
        );

        let fish_unset = render_env(1400, 1414, EnvShell::Fish, true);
        assert_eq!(
            fish_unset,
            "set -e HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy HOP_AG_PROXY\n"
        );
    }

    #[test]
    fn builds_status_json_with_all_sysproxy_variants() {
        let state = DaemonState {
            snapshot: SnapshotDto {
                singbox: ProcStatusDto {
                    ready: true,
                    error: None,
                },
                setting: ExitSetting::Auto,
                targets: CheckTargets::default(),
                own_name: None,
                own_udp_name: Some("de-udp".into()),
                fallback_name: None,
                proxy_name: None,
                current: Some(ExitKindDto::OwnUdp),
                own_check: None,
                own_udp_check: Some(ExitCheckDto {
                    anthropic: Some(ProbeResultDto {
                        verdict: VerdictDto::Allows,
                        latency_ms: Some(90),
                    }),
                    openai: Some(ProbeResultDto {
                        verdict: VerdictDto::Blocked,
                        latency_ms: Some(150),
                    }),
                    antigravity: None,
                }),
                fallback_check: None,
                proxy_check: None,
                checked_at_hm: Some("10:20".into()),
                config_error: None,
                available_update: None,
                subscription_active: false,
                subscription_healthy: None,
            },
            config: UserConfigDto {
                own_link: String::new(),
                udp_link: "hy2://pass@host:443".into(),
                proxy_link: String::new(),
                presets: DomainPresets::default(),
                proxy_all_google: false,
                smart_dns: SmartDns::default(),
                custom_domains: vec![],
                ads_allow: vec![],
                check_targets: CheckTargets::default(),
                main_port: 1400,
                antigravity_port: 1414,
            },
            system_proxy_setting: true,
            sysproxy_applied: true,
            service_mode: "systemd".into(),
            service_enabled: true,
        };

        let settings = Settings::default();
        let servers = Servers::default();

        for (st, expected) in [
            (SysproxyStatus::Applied, "applied"),
            (SysproxyStatus::NotApplied, "not_applied"),
            (SysproxyStatus::Unknown("no dbus".into()), "unknown"),
        ] {
            let report = build_status_report(
                Some(&state),
                true,
                "systemd",
                true,
                &st,
                &settings,
                &servers,
            );
            let json = serde_json::to_value(&report).unwrap();
            assert_eq!(json["sysproxy"], expected);
            assert_eq!(json["proxies"]["main"], "http://127.0.0.1:1400");
            assert_eq!(json["proxies"]["antigravity"], "http://127.0.0.1:1414");
            assert_eq!(json["services"]["anthropic"]["verdict"], "allows");
            assert_eq!(json["services"]["anthropic"]["latency_ms"], 90);
            assert_eq!(json["services"]["openai"]["verdict"], "blocked");
            assert_eq!(json["level"], "red");
        }
    }

    #[test]
    fn renders_desktop_entry_and_hyprland_hint() {
        let plain = render_desktop_entry(Path::new("/usr/local/bin/hop"), "hop");
        assert!(plain.contains("Terminal=true\n"));
        assert!(plain.contains("StartupWMClass=hop-tui\n"));
        assert!(plain.contains("Exec=/usr/local/bin/hop tui\n"));
        assert!(plain.contains("Icon=hop\n"));

        let spaced = render_desktop_entry(Path::new("/opt/my apps/hop"), "network-vpn");
        assert!(spaced.contains("Exec=\"/opt/my apps/hop\" tui\n"));
        assert!(spaced.contains("Icon=network-vpn\n"));

        let hint = hyprland_windowrule_hint();
        assert!(hint.contains("hop-tui"));
        assert!(hint.contains("windowrule"));
    }
}
