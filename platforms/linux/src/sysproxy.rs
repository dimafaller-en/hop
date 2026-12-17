//! Управление системным прокси в Linux:
//! - GNOME / GTK / Chromium (`gsettings` `org.gnome.system.proxy`)
//! - KDE Plasma 5/6 (`kioslaverc` + `kwriteconfig6`/`kwriteconfig5` + `dbus-send`)
//! - Тайлинговые WM / CLI (`~/.config/hop/proxy.env`, не трогая `~/.config/environment.d/`)

use std::fs;
use std::path::Path;

use anyhow::Result;
use hop_core::applog::log;
use hop_core::pac::is_hop_pac_url;
#[cfg(test)]
use hop_core::pac::{PAC_URL, pac_url};
use hop_core::settings::write_atomic;
use serde::{Deserialize, Serialize};

use crate::paths::LinuxPaths;

/// Статус системного прокси Hop на Linux.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SysproxyStatus {
    Applied,
    NotApplied,
    Unknown(String),
}

/// Сохранённые настройки GNOME (`org.gnome.system.proxy`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GnomeProxyBackup {
    pub mode: String,
    pub autoconfig_url: String,
}

/// Сохранённые настройки KDE (`~/.config/kioslaverc`, секция `[Proxy Settings]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdeProxyConfig {
    pub proxy_type: Option<String>,
    pub proxy_config_script: Option<String>,
}

/// Резервная копия исходных настроек прокси до включения Hop.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysproxyBackup {
    pub gnome: Option<GnomeProxyBackup>,
    pub kde: Option<KdeProxyConfig>,
}

/// Очищает строковое значение из вывода `gsettings get` от внешних кавычек и пробелов.
pub fn parse_gsettings_value(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Проверяет, указывает ли строка (в т.ч. в кавычках из `gsettings`) на наш PAC URL.
pub fn is_our_pac_url(raw: &str, configured_url: &str) -> bool {
    let v = parse_gsettings_value(raw);
    !v.is_empty() && (v == configured_url || is_hop_pac_url(&v))
}

/// Разбирает секцию `[Proxy Settings]` из содержимого `kioslaverc`.
pub fn parse_kioslaverc(content: &str) -> KdeProxyConfig {
    let mut cfg = KdeProxyConfig::default();
    let mut in_section = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_section = trimmed == "[Proxy Settings]";
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=') {
            let value = val.trim().to_string();
            match key.trim() {
                "ProxyType" => cfg.proxy_type = Some(value),
                "Proxy Config Script" => cfg.proxy_config_script = Some(value),
                _ => {}
            }
        }
    }

    cfg
}

/// Формирует содержимое `~/.config/hop/proxy.env` для тайлинговых WM и CLI.
pub fn format_proxy_env(main_port: u16, ag_port: u16) -> String {
    format!(
        "HTTP_PROXY=\"http://127.0.0.1:{main_port}\"\n\
         HTTPS_PROXY=\"http://127.0.0.1:{main_port}\"\n\
         http_proxy=\"http://127.0.0.1:{main_port}\"\n\
         https_proxy=\"http://127.0.0.1:{main_port}\"\n\
         NO_PROXY=\"localhost,127.0.0.1,::1\"\n\
         no_proxy=\"localhost,127.0.0.1,::1\"\n\
         HOP_AG_PROXY=\"http://127.0.0.1:{ag_port}\"\n"
    )
}

/// Записывает `~/.config/hop/proxy.env` атомарно.
pub fn write_proxy_env(paths: &LinuxPaths, main_port: u16, ag_port: u16) -> Result<()> {
    let env_path = paths.proxy_env_path();
    if let Some(parent) = env_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let body = format_proxy_env(main_port, ag_port);
    write_atomic(&env_path, body.as_bytes())
}

/// Удаляет `~/.config/hop/proxy.env`, если он существует.
pub fn remove_proxy_env(paths: &LinuxPaths) {
    let env_path = paths.proxy_env_path();
    if let Err(e) = fs::remove_file(&env_path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        log(format!("системный прокси: не удалось удалить {}: {e}", env_path.display()));
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn load_backup(path: &Path) -> Option<SysproxyBackup> {
    match fs::read_to_string(path) {
        Ok(raw) => match serde_json::from_str::<SysproxyBackup>(&raw) {
            Ok(b) => Some(b),
            Err(e) => {
                log(format!(
                    "системный прокси: повреждён backup {}: {e}",
                    path.display()
                ));
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            log(format!(
                "системный прокси: не удалось прочитать {}: {e}",
                path.display()
            ));
            None
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn save_backup(path: &Path, backup: &SysproxyBackup) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(backup)?;
    write_atomic(path, json.as_bytes())
}

/// Применяет системный прокси (GNOME, KDE и `proxy.env`).
pub fn apply(paths: &LinuxPaths, pac_url: &str, main_port: u16, ag_port: u16) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::apply_linux(paths, pac_url, main_port, ag_port)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (paths, pac_url, main_port, ag_port);
        anyhow::bail!("системный прокси Linux поддерживается только на Linux")
    }
}

/// Возвращает исходные системные настройки прокси, удаляет бэкап и `proxy.env`.
pub fn restore(paths: &LinuxPaths, pac_url: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::restore_linux(paths, pac_url)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (paths, pac_url);
        Ok(())
    }
}

/// Возвращает статус системного прокси (`Applied`, `NotApplied`, `Unknown`).
pub fn status(paths: &LinuxPaths, pac_url: &str) -> SysproxyStatus {
    #[cfg(target_os = "linux")]
    {
        linux_impl::status_linux(paths, pac_url)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (paths, pac_url);
        SysproxyStatus::NotApplied
    }
}

/// Названия окружений с альтернативным системным прокси.
#[cfg(target_os = "linux")]
pub(crate) fn other_proxy_sources() -> Vec<&'static str> {
    linux_impl::other_proxy_sources()
}

/// Восстанавливает системный прокси при старте, если остался stale-бэкап после `SIGKILL` и `want_on == false`.
pub fn recover_stale_backup(paths: &LinuxPaths, want_on: bool, pac_url: &str) {
    if want_on {
        return;
    }
    let backup_exists = paths.sysproxy_backup_path().exists();
    let env_exists = paths.proxy_env_path().exists();
    if !backup_exists && !env_exists {
        return;
    }
    log("системный прокси: обнаружены следы прошлого запуска при выключенной настройке, восстанавливаю");
    if let Err(e) = restore(paths, pac_url) {
        log(format!("системный прокси: не удалось восстановить stale-состояние: {e}"));
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::env;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use anyhow::{Context, Result};
    use hop_core::applog::log;

    use super::{
        GnomeProxyBackup, KdeProxyConfig, SysproxyStatus, is_our_pac_url, load_backup,
        parse_gsettings_value, parse_kioslaverc, remove_proxy_env, save_backup, write_proxy_env,
    };
    use crate::paths::LinuxPaths;

    const GNOME_SCHEMA: &str = "org.gnome.system.proxy";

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

    fn has_dbus_session() -> bool {
        env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
    }

    fn run_cmd(bin: &Path, args: &[&str]) -> Result<String> {
        let out = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("не удалось запустить {}", bin.display()))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            anyhow::bail!(
                "{} {:?} завершился с кодом {:?}: {err}",
                bin.display(),
                args,
                out.status.code()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    enum GnomeState {
        Unavailable,
        Unknown(String),
        Ready {
            bin: PathBuf,
            mode: String,
            autoconfig_url: String,
        },
    }

    fn inspect_gnome() -> GnomeState {
        let Some(bin) = find_in_path("gsettings") else {
            return GnomeState::Unavailable;
        };
        if !has_dbus_session() {
            return GnomeState::Unknown("DBUS_SESSION_BUS_ADDRESS недоступен".into());
        }
        let writable = match run_cmd(&bin, &["writable", GNOME_SCHEMA, "mode"]) {
            Ok(s) => s,
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("No such schema") {
                    return GnomeState::Unavailable;
                }
                return GnomeState::Unknown(format!("gsettings недоступен: {msg}"));
            }
        };
        if writable.trim() != "true" {
            return GnomeState::Unavailable;
        }
        let mode = match run_cmd(&bin, &["get", GNOME_SCHEMA, "mode"]) {
            Ok(s) => parse_gsettings_value(&s),
            Err(e) => return GnomeState::Unknown(format!("gsettings get mode: {e}")),
        };
        let autoconfig_url = match run_cmd(&bin, &["get", GNOME_SCHEMA, "autoconfig-url"]) {
            Ok(s) => parse_gsettings_value(&s),
            Err(e) => return GnomeState::Unknown(format!("gsettings get autoconfig-url: {e}")),
        };
        GnomeState::Ready {
            bin,
            mode,
            autoconfig_url,
        }
    }

    fn gnome_is_applied(mode: &str, url: &str, pac_url: &str) -> bool {
        mode == "auto" && is_our_pac_url(url, pac_url)
    }

    #[derive(Clone, Copy)]
    enum KdeVersion {
        Plasma6,
        Plasma5,
    }

    struct KdeTool {
        bin: PathBuf,
        version: KdeVersion,
    }

    fn find_kde_tool() -> Option<KdeTool> {
        if let Some(bin) = find_in_path("kwriteconfig6") {
            return Some(KdeTool {
                bin,
                version: KdeVersion::Plasma6,
            });
        }
        if let Some(bin) = find_in_path("kwriteconfig5") {
            return Some(KdeTool {
                bin,
                version: KdeVersion::Plasma5,
            });
        }
        None
    }

    fn is_kde_desktop() -> bool {
        env::var("XDG_CURRENT_DESKTOP")
            .map(|v| v.to_ascii_uppercase().contains("KDE"))
            .unwrap_or(false)
    }

    fn kioslaverc_path() -> Option<PathBuf> {
        if let Some(xdg) = env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            let p = PathBuf::from(xdg);
            if p.is_absolute() {
                return Some(p.join("kioslaverc"));
            }
        }
        let home = env::var_os("HOME").filter(|v| !v.is_empty())?;
        Some(PathBuf::from(home).join(".config").join("kioslaverc"))
    }

    fn read_kde_config() -> KdeProxyConfig {
        let Some(path) = kioslaverc_path() else {
            return KdeProxyConfig::default();
        };
        match fs::read_to_string(&path) {
            Ok(content) => parse_kioslaverc(&content),
            Err(_) => KdeProxyConfig::default(),
        }
    }

    fn kde_is_applied(cfg: &KdeProxyConfig, pac_url: &str) -> bool {
        cfg.proxy_type.as_deref() == Some("2")
            && cfg
                .proxy_config_script
                .as_deref()
                .is_some_and(|u| is_our_pac_url(u, pac_url))
    }

    fn notify_kde_reparse(version: KdeVersion) {
        if !has_dbus_session() {
            return;
        }
        let Some(dbus_send) = find_in_path("dbus-send") else {
            return;
        };
        let dest = match version {
            KdeVersion::Plasma6 => "org.kde.kded6",
            KdeVersion::Plasma5 => "org.kde.kded5",
        };
        if run_cmd(
            &dbus_send,
            &[
                "--type=method_call",
                &format!("--dest={dest}"),
                "/modules/proxyscout",
                "org.kde.KIO.Scheduler.reparseConfiguration",
            ],
        )
        .is_err()
        {
            let fallback_dest = match version {
                KdeVersion::Plasma6 => "org.kde.kded5",
                KdeVersion::Plasma5 => "org.kde.kded6",
            };
            let _ = run_cmd(
                &dbus_send,
                &[
                    "--type=method_call",
                    &format!("--dest={fallback_dest}"),
                    "/modules/proxyscout",
                    "org.kde.KIO.Scheduler.reparseConfiguration",
                ],
            );
        }
    }

    pub fn apply_linux(paths: &LinuxPaths, pac_url: &str, main_port: u16, ag_port: u16) -> Result<()> {
        let backup_path = paths.sysproxy_backup_path();
        let mut backup = load_backup(&backup_path).unwrap_or_default();
        let mut backup_dirty = false;

        match inspect_gnome() {
            GnomeState::Ready {
                bin,
                mode,
                autoconfig_url,
            } => {
                let ours = gnome_is_applied(&mode, &autoconfig_url, pac_url);
                if backup.gnome.is_none() || !ours {
                    backup.gnome = Some(if ours {
                        GnomeProxyBackup {
                            mode: "none".into(),
                            autoconfig_url: String::new(),
                        }
                    } else {
                        GnomeProxyBackup {
                            mode,
                            autoconfig_url,
                        }
                    });
                    backup_dirty = true;
                }
                if backup_dirty {
                    save_backup(&backup_path, &backup)?;
                    backup_dirty = false;
                }
                run_cmd(&bin, &["set", GNOME_SCHEMA, "mode", "auto"])?;
                run_cmd(&bin, &["set", GNOME_SCHEMA, "autoconfig-url", pac_url])?;
            }
            GnomeState::Unknown(reason) => {
                log(format!("системный прокси (GNOME): пропущено ({reason})"));
            }
            GnomeState::Unavailable => {}
        }

        let kde_tool = find_kde_tool();
        if is_kde_desktop() || kde_tool.is_some() {
            if let Some(tool) = kde_tool {
                let cur_kde = read_kde_config();
                let ours = kde_is_applied(&cur_kde, pac_url);
                if backup.kde.is_none() || !ours {
                    backup.kde = Some(if ours {
                        KdeProxyConfig {
                            proxy_type: Some("0".into()),
                            proxy_config_script: None,
                        }
                    } else {
                        cur_kde
                    });
                    backup_dirty = true;
                }
                if backup_dirty {
                    save_backup(&backup_path, &backup)?;
                }
                run_cmd(
                    &tool.bin,
                    &[
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "ProxyType",
                        "2",
                    ],
                )?;
                run_cmd(
                    &tool.bin,
                    &[
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "Proxy Config Script",
                        pac_url,
                    ],
                )?;
                notify_kde_reparse(tool.version);
            } else {
                log("системный прокси (KDE): не найден kwriteconfig6/kwriteconfig5");
            }
        }

        write_proxy_env(paths, main_port, ag_port)?;
        Ok(())
    }

    pub fn restore_linux(paths: &LinuxPaths, pac_url: &str) -> Result<()> {
        let backup_path = paths.sysproxy_backup_path();
        let backup = load_backup(&backup_path);

        match inspect_gnome() {
            GnomeState::Ready {
                bin,
                mode,
                autoconfig_url,
            } => {
                if gnome_is_applied(&mode, &autoconfig_url, pac_url) {
                    let (orig_mode, orig_url) = match backup.as_ref().and_then(|b| b.gnome.as_ref())
                    {
                        Some(g) => (
                            if g.mode.is_empty() {
                                "none"
                            } else {
                                g.mode.as_str()
                            },
                            g.autoconfig_url.as_str(),
                        ),
                        None => ("none", ""),
                    };
                    run_cmd(&bin, &["set", GNOME_SCHEMA, "mode", orig_mode])?;
                    run_cmd(&bin, &["set", GNOME_SCHEMA, "autoconfig-url", orig_url])?;
                }
            }
            GnomeState::Unknown(reason) => {
                log(format!(
                    "системный прокси (GNOME): не удалось проверить при восстановлении ({reason})"
                ));
            }
            GnomeState::Unavailable => {}
        }

        let kde_tool = find_kde_tool();
        if (is_kde_desktop() || kde_tool.is_some())
            && let Some(tool) = kde_tool
        {
            let cur_kde = read_kde_config();
            if kde_is_applied(&cur_kde, pac_url) {
                let orig = backup.as_ref().and_then(|b| b.kde.as_ref());
                match orig.and_then(|k| k.proxy_type.as_deref()) {
                    Some(t) => {
                        run_cmd(
                            &tool.bin,
                            &[
                                "--file",
                                "kioslaverc",
                                "--group",
                                "Proxy Settings",
                                "--key",
                                "ProxyType",
                                t,
                            ],
                        )?;
                    }
                    None => {
                        if orig.is_some() {
                            run_cmd(
                                &tool.bin,
                                &[
                                    "--file",
                                    "kioslaverc",
                                    "--group",
                                    "Proxy Settings",
                                    "--key",
                                    "ProxyType",
                                    "--delete",
                                ],
                            )?;
                        } else {
                            run_cmd(
                                &tool.bin,
                                &[
                                    "--file",
                                    "kioslaverc",
                                    "--group",
                                    "Proxy Settings",
                                    "--key",
                                    "ProxyType",
                                    "0",
                                ],
                            )?;
                        }
                    }
                }
                match orig.and_then(|k| k.proxy_config_script.as_deref()) {
                    Some(script) => {
                        run_cmd(
                            &tool.bin,
                            &[
                                "--file",
                                "kioslaverc",
                                "--group",
                                "Proxy Settings",
                                "--key",
                                "Proxy Config Script",
                                script,
                            ],
                        )?;
                    }
                    None => {
                        let _ = run_cmd(
                            &tool.bin,
                            &[
                                "--file",
                                "kioslaverc",
                                "--group",
                                "Proxy Settings",
                                "--key",
                                "Proxy Config Script",
                                "--delete",
                            ],
                        );
                    }
                }
                notify_kde_reparse(tool.version);
            }
        }

        if let Err(e) = fs::remove_file(&backup_path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            log(format!(
                "системный прокси: не удалось удалить {}: {e}",
                backup_path.display()
            ));
        }
        remove_proxy_env(paths);
        Ok(())
    }

    pub(super) fn other_proxy_sources() -> Vec<&'static str> {
        let mut sources = Vec::new();
        let pac_url = hop_core::pac::PAC_URL;
        if let GnomeState::Ready {
            mode,
            autoconfig_url,
            ..
        } = inspect_gnome()
            && (mode == "manual"
                || (mode == "auto"
                    && !autoconfig_url.is_empty()
                    && !gnome_is_applied(&mode, &autoconfig_url, pac_url)))
        {
            sources.push("GNOME");
        }
        if is_kde_desktop() || find_kde_tool().is_some() {
            let cfg = read_kde_config();
            if matches!(cfg.proxy_type.as_deref(), Some("1" | "2" | "3" | "4"))
                && !kde_is_applied(&cfg, pac_url)
            {
                sources.push("KDE");
            }
        }
        sources
    }

    pub fn status_linux(paths: &LinuxPaths, pac_url: &str) -> SysproxyStatus {
        let mut unknown_reasons = Vec::new();
        let mut any_checked_de = false;

        match inspect_gnome() {
            GnomeState::Ready {
                mode,
                autoconfig_url,
                ..
            } => {
                any_checked_de = true;
                if gnome_is_applied(&mode, &autoconfig_url, pac_url) {
                    return SysproxyStatus::Applied;
                }
            }
            GnomeState::Unknown(reason) => {
                unknown_reasons.push(reason);
            }
            GnomeState::Unavailable => {}
        }

        if is_kde_desktop() || find_kde_tool().is_some() {
            any_checked_de = true;
            let cur_kde = read_kde_config();
            if kde_is_applied(&cur_kde, pac_url) {
                return SysproxyStatus::Applied;
            }
        }

        if !unknown_reasons.is_empty() {
            return SysproxyStatus::Unknown(unknown_reasons.join("; "));
        }

        if !any_checked_de && paths.proxy_env_path().exists() {
            return SysproxyStatus::Applied;
        }

        SysproxyStatus::NotApplied
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "hop-linux-sysproxy-test-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn backup_serialization_roundtrip() {
        let backup = SysproxyBackup {
            gnome: Some(GnomeProxyBackup {
                mode: "manual".into(),
                autoconfig_url: "http://example.local/old.pac".into(),
            }),
            kde: Some(KdeProxyConfig {
                proxy_type: Some("1".into()),
                proxy_config_script: Some("http://kde.local/pac".into()),
            }),
        };

        let dir = temp_dir("backup");
        let path = dir.join("sysproxy-backup.json");
        save_backup(&path, &backup).unwrap();
        let loaded = load_backup(&path).expect("backup should deserialize");
        assert_eq!(loaded, backup);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generates_proxy_env_with_ports() {
        let text = format_proxy_env(1500, 1514);
        assert!(text.contains("HTTP_PROXY=\"http://127.0.0.1:1500\"\n"));
        assert!(text.contains("HTTPS_PROXY=\"http://127.0.0.1:1500\"\n"));
        assert!(text.contains("http_proxy=\"http://127.0.0.1:1500\"\n"));
        assert!(text.contains("https_proxy=\"http://127.0.0.1:1500\"\n"));
        assert!(text.contains("NO_PROXY=\"localhost,127.0.0.1,::1\"\n"));
        assert!(text.contains("no_proxy=\"localhost,127.0.0.1,::1\"\n"));
        assert!(text.contains("HOP_AG_PROXY=\"http://127.0.0.1:1514\"\n"));
    }

    #[test]
    fn parses_kioslaverc_proxy_settings_section() {
        let raw = r#"
[General]
ProxyType=99

[Proxy Settings]
# comment
ProxyType=2
Proxy Config Script=http://127.0.0.1:1403/proxy.pac
Authmode=0

[Other]
ProxyType=0
Proxy Config Script=http://ignored.local/pac
"#;
        let parsed = parse_kioslaverc(raw);
        assert_eq!(
            parsed,
            KdeProxyConfig {
                proxy_type: Some("2".into()),
                proxy_config_script: Some("http://127.0.0.1:1403/proxy.pac".into()),
            }
        );

        let empty = parse_kioslaverc("[General]\nFoo=Bar\n");
        assert_eq!(empty, KdeProxyConfig::default());
    }

    #[test]
    fn parses_gsettings_values_and_matches_pac_url() {
        assert_eq!(parse_gsettings_value("'auto'\n"), "auto");
        assert_eq!(parse_gsettings_value("''"), "");
        assert_eq!(
            parse_gsettings_value(" 'http://127.0.0.1:1403/proxy.pac' "),
            "http://127.0.0.1:1403/proxy.pac"
        );
        assert!(is_our_pac_url("'http://127.0.0.1:1403/proxy.pac'", PAC_URL));
        assert!(is_our_pac_url(
            "'http://127.0.0.1:1403/proxy.pac?google=all'",
            PAC_URL
        ));
        assert!(is_our_pac_url(PAC_URL, pac_url(true)));
        assert!(is_our_pac_url(
            "'http://127.0.0.1:1403/proxy.pac?smart=5'",
            PAC_URL,
        ));
        assert!(!is_our_pac_url(
            "http://127.0.0.1:1403/proxy.pac?google=other",
            PAC_URL
        ));
        assert!(!is_our_pac_url("'http://127.0.0.1:9999/other.pac'", PAC_URL));
        assert!(!is_our_pac_url("''", PAC_URL));
    }

    #[test]
    fn write_and_remove_proxy_env_in_config_dir() {
        let dir = temp_dir("env");
        let paths = LinuxPaths {
            config_dir: dir.join("config/hop"),
            data_dir: dir.join("data/hop"),
            logs_dir: dir.join("logs/hop"),
            runtime_dir: dir.join("run/hop"),
        };
        write_proxy_env(&paths, 1400, 1414).unwrap();
        let written = fs::read_to_string(paths.proxy_env_path()).unwrap();
        assert!(written.contains("HTTP_PROXY=\"http://127.0.0.1:1400\""));
        assert!(written.contains("HOP_AG_PROXY=\"http://127.0.0.1:1414\""));

        remove_proxy_env(&paths);
        assert!(!paths.proxy_env_path().exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
