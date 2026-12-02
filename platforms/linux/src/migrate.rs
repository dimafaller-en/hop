//! Миграция конфигурации со старого `scripts/hop-unix.sh` (`sing-box.json` + `meta.env`).

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use hop_core::CorePaths;
use hop_core::applog::log;
use hop_core::settings::{OwnServer, Servers, Settings, parse_custom_domains, validate_ports};
use hop_core::singbox_config::{DEFAULT_ANTIGRAVITY_PORT, DEFAULT_MAIN_PORT};
use serde_json::Value;

use crate::paths::LinuxPaths;

const LEGACY_ANTHROPIC_OPENAI: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "clau.de",
    "claude.site",
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
];

/// Результат миграции legacy-конфига.
#[derive(Clone, Debug, PartialEq)]
pub struct MigratedData {
    pub servers: Servers,
    pub settings: Settings,
}

/// Проверяет наличие legacy `sing-box.json` при отсутствии `servers.json` и переносит настройки.
/// Возвращает `Ok(true)`, если миграция выполнена.
pub fn migrate_if_needed(paths: &LinuxPaths, core_paths: &CorePaths) -> Result<bool> {
    if core_paths.servers().exists() {
        return Ok(false);
    }
    let legacy_cfg = paths.legacy_singbox_config();
    if !legacy_cfg.exists() {
        return Ok(false);
    }

    let raw_cfg = fs::read_to_string(&legacy_cfg)
        .with_context(|| format!("не удалось прочитать {}", legacy_cfg.display()))?;
    let raw_meta = fs::read_to_string(paths.legacy_meta_env()).ok();

    let Some(migrated) = parse_legacy_config(&raw_cfg, raw_meta.as_deref())? else {
        return Ok(false);
    };

    #[cfg(target_os = "linux")]
    crate::service::stop_legacy_systemd_unit_if_needed();

    fs::create_dir_all(&core_paths.config_dir)?;

    let bak_cfg = legacy_cfg.with_file_name("sing-box.json.legacy-bak");
    fs::rename(&legacy_cfg, &bak_cfg)
        .with_context(|| format!("не удалось создать бэкап {}", bak_cfg.display()))?;

    let legacy_meta = paths.legacy_meta_env();
    if legacy_meta.exists() {
        let bak_meta = legacy_meta.with_file_name("meta.env.legacy-bak");
        let _ = fs::rename(&legacy_meta, &bak_meta);
    }

    migrated.servers.save(&core_paths.servers())?;
    migrated.settings.save(&core_paths.settings())?;

    log("миграция: перенесена конфигурация из legacy sing-box.json");
    Ok(true)
}

/// Извлекает `Servers` и `Settings` из содержимого legacy `sing-box.json` и `meta.env`.
pub fn parse_legacy_config(
    singbox_json: &str,
    meta_env: Option<&str>,
) -> Result<Option<MigratedData>> {
    let val: Value = serde_json::from_str(singbox_json).context("некорректный JSON sing-box.json")?;
    let outbounds = val
        .get("outbounds")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut servers = Servers::default();
    for ob in outbounds {
        let tag = ob.get("tag").and_then(Value::as_str).unwrap_or("");
        let kind = ob.get("type").and_then(Value::as_str).unwrap_or("");
        match (tag, kind) {
            ("own-udp", "hysteria2") if servers.own_udp.is_none() => {
                if let Some(link) = extract_hy2_link(ob)
                    && let Ok(parsed) = hop_core::hy2::parse(&link)
                {
                    servers.own_udp = Some(OwnServer {
                        name: parsed.display_name(),
                        link,
                    });
                }
            }
            ("own", "vless") if servers.own.is_none() => {
                if let Some(link) = extract_vless_link(ob)
                    && let Ok(parsed) = hop_core::vless::parse(&link)
                {
                    servers.own = Some(OwnServer {
                        name: parsed.display_name(),
                        link,
                    });
                }
            }
            ("own", "trojan") if servers.own.is_none() => {
                if let Some(link) = extract_trojan_link(ob)
                    && let Ok(parsed) = hop_core::trojan::parse(&link)
                {
                    servers.own = Some(OwnServer {
                        name: parsed.display_name(),
                        link,
                    });
                }
            }
            _ => {}
        }
    }

    if servers.is_empty() {
        return Ok(None);
    }

    let (meta_main, meta_ag) = meta_env.map(parse_meta_env).unwrap_or((None, None));
    let (in_main, in_ag) = extract_inbound_ports(&val);
    let mut main_port = meta_main.or(in_main).unwrap_or(DEFAULT_MAIN_PORT);
    let mut ag_port = meta_ag.or(in_ag).unwrap_or(DEFAULT_ANTIGRAVITY_PORT);
    if validate_ports(main_port, ag_port).is_err() {
        main_port = DEFAULT_MAIN_PORT;
        ag_port = DEFAULT_ANTIGRAVITY_PORT;
    }

    let custom_domains = extract_custom_domains(&val);

    let settings = Settings {
        main_port,
        antigravity_port: ag_port,
        custom_domains,
        ..Settings::default()
    };

    Ok(Some(MigratedData { servers, settings }))
}

fn extract_hy2_link(ob: &Value) -> Option<String> {
    let server = ob.get("server")?.as_str()?;
    let port = ob.get("server_port")?.as_u64()? as u16;
    let password = ob.get("password")?.as_str()?;
    let tls = ob.get("tls")?;
    let sni = tls.get("server_name")?.as_str()?;

    let mut params = vec![format!("sni={}", percent_encode(sni))];
    if let Some(pks) = tls
        .get("certificate_public_key_sha256")
        .and_then(Value::as_array)
    {
        let joined: Vec<&str> = pks.iter().filter_map(Value::as_str).collect();
        if !joined.is_empty() {
            params.push(format!("pubkey-sha256={}", percent_encode(&joined.join(","))));
        }
    }
    if tls.get("insecure").and_then(Value::as_bool) == Some(true) {
        params.push("insecure=1".into());
    }
    if let Some(obfs) = ob.get("obfs")
        && obfs.get("type").and_then(Value::as_str) == Some("salamander")
        && let Some(opw) = obfs.get("password").and_then(Value::as_str)
    {
        params.push("obfs=salamander".into());
        params.push(format!("obfs-password={}", percent_encode(opw)));
    }

    Some(format!(
        "hysteria2://{}@{}:{}?{}",
        percent_encode(password),
        format_host(server),
        port,
        params.join("&")
    ))
}

fn extract_vless_link(ob: &Value) -> Option<String> {
    let server = ob.get("server")?.as_str()?;
    let port = ob.get("server_port")?.as_u64()? as u16;
    let uuid = ob.get("uuid")?.as_str()?;
    let tls = ob.get("tls")?;
    let sni = tls.get("server_name").and_then(Value::as_str).unwrap_or(server);

    let mut params = Vec::new();
    if let Some(reality) = tls.get("reality")
        && reality.get("enabled").and_then(Value::as_bool) == Some(true)
    {
        params.push("security=reality".into());
        if let Some(pbk) = reality.get("public_key").and_then(Value::as_str) {
            params.push(format!("pbk={}", percent_encode(pbk)));
        }
        if let Some(sid) = reality.get("short_id").and_then(Value::as_str) {
            params.push(format!("sid={}", percent_encode(sid)));
        }
    } else {
        params.push("security=tls".into());
        if tls.get("insecure").and_then(Value::as_bool) == Some(true) {
            params.push("insecure=1".into());
        }
    }

    params.push(format!("sni={}", percent_encode(sni)));
    if let Some(fp) = tls
        .get("utls")
        .and_then(|u| u.get("fingerprint"))
        .and_then(Value::as_str)
    {
        params.push(format!("fp={}", percent_encode(fp)));
    }
    if let Some(flow) = ob.get("flow").and_then(Value::as_str) {
        params.push(format!("flow={}", percent_encode(flow)));
    }
    append_transport_params(ob.get("transport"), &mut params);

    Some(format!(
        "vless://{}@{}:{}?{}",
        percent_encode(uuid),
        format_host(server),
        port,
        params.join("&")
    ))
}

fn extract_trojan_link(ob: &Value) -> Option<String> {
    let server = ob.get("server")?.as_str()?;
    let port = ob.get("server_port")?.as_u64()? as u16;
    let password = ob.get("password")?.as_str()?;
    let tls = ob.get("tls")?;
    let sni = tls.get("server_name").and_then(Value::as_str).unwrap_or(server);

    let mut params = vec![
        "security=tls".to_string(),
        format!("sni={}", percent_encode(sni)),
    ];
    if let Some(fp) = tls
        .get("utls")
        .and_then(|u| u.get("fingerprint"))
        .and_then(Value::as_str)
    {
        params.push(format!("fp={}", percent_encode(fp)));
    }
    if tls.get("insecure").and_then(Value::as_bool) == Some(true) {
        params.push("insecure=1".into());
    }
    append_transport_params(ob.get("transport"), &mut params);

    Some(format!(
        "trojan://{}@{}:{}?{}",
        percent_encode(password),
        format_host(server),
        port,
        params.join("&")
    ))
}

fn append_transport_params(transport: Option<&Value>, params: &mut Vec<String>) {
    let Some(tr) = transport else {
        return;
    };
    let Some(kind) = tr.get("type").and_then(Value::as_str) else {
        return;
    };
    params.push(format!("type={}", percent_encode(kind)));
    if let Some(path) = tr.get("path").and_then(Value::as_str) {
        params.push(format!("path={}", percent_encode(path)));
    }
    if let Some(host) = tr
        .get("headers")
        .and_then(|h| h.get("Host"))
        .and_then(Value::as_str)
    {
        params.push(format!("host={}", percent_encode(host)));
    }
    if let Some(svc) = tr.get("service_name").and_then(Value::as_str) {
        params.push(format!("serviceName={}", percent_encode(svc)));
    }
}

fn extract_inbound_ports(val: &Value) -> (Option<u16>, Option<u16>) {
    let mut main_port = None;
    let mut ag_port = None;
    if let Some(inbounds) = val.get("inbounds").and_then(Value::as_array) {
        for ib in inbounds {
            let tag = ib.get("tag").and_then(Value::as_str).unwrap_or("");
            let port = ib
                .get("listen_port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok());
            match tag {
                "main" => main_port = port,
                "antigravity-client" => ag_port = port,
                _ => {}
            }
        }
    }
    (main_port, ag_port)
}

fn parse_meta_env(raw: &str) -> (Option<u16>, Option<u16>) {
    let mut main_port = None;
    let mut ag_port = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().trim_matches(['"', '\'']);
            match k.trim() {
                "MAIN_PORT" => main_port = val.parse::<u16>().ok(),
                "AG_PORT" => ag_port = val.parse::<u16>().ok(),
                _ => {}
            }
        }
    }
    (main_port, ag_port)
}

fn extract_custom_domains(val: &Value) -> Vec<String> {
    let Some(rules) = val
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    let mut collected = Vec::new();
    for rule in rules {
        if rule.get("inbound").is_some() || rule.get("domain").is_some() {
            continue;
        }
        let Some(suffixes) = rule.get("domain_suffix").and_then(Value::as_array) else {
            continue;
        };
        let items: Vec<&str> = suffixes.iter().filter_map(Value::as_str).collect();
        if items.is_empty() {
            continue;
        }
        // Пропускаем встроенное правило anthropic + openai.
        if items.iter().all(|d| LEGACY_ANTHROPIC_OPENAI.contains(d)) {
            continue;
        }
        for item in items {
            if !LEGACY_ANTHROPIC_OPENAI.contains(&item) {
                collected.push(item.to_string());
            }
        }
    }

    if collected.is_empty() {
        return Vec::new();
    }
    parse_custom_domains(&collected.join("\n")).unwrap_or_default()
}

fn format_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

#[allow(dead_code)]
fn _unused(_: &Path) {}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    const LEGACY_CFG: &str = r#"{
  "log": { "level": "info", "output": "/tmp/sing-box.log", "timestamp": true },
  "inbounds": [
    { "type": "mixed", "tag": "main", "listen": "127.0.0.1", "listen_port": 1400 },
    { "type": "mixed", "tag": "antigravity-client", "listen": "127.0.0.1", "listen_port": 1414 }
  ],
  "outbounds": [
    {
      "type": "hysteria2",
      "tag": "own-udp",
      "server": "udp.example.com",
      "server_port": 8443,
      "password": "p@ss:word",
      "tls": {
        "enabled": true,
        "server_name": "cdn.example.com",
        "alpn": ["h3"],
        "certificate_public_key_sha256": ["abc+def/123="]
      },
      "obfs": {
        "type": "salamander",
        "password": "salam"
      }
    },
    {
      "type": "vless",
      "tag": "own",
      "server": "tcp.example.com",
      "server_port": 443,
      "uuid": "11111111-2222-3333-4444-555555555555",
      "flow": "xtls-rprx-vision",
      "tls": {
        "enabled": true,
        "server_name": "sni.example.com",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": { "enabled": true, "public_key": "PUBKEY", "short_id": "abcd" }
      }
    },
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "rules": [
      { "action": "sniff" },
      { "inbound": "antigravity-client", "domain": ["aicode.googleapis.com"], "outbound": "own-udp" },
      { "domain_suffix": ["anthropic.com", "openai.com"], "outbound": "own-udp" },
      { "domain_suffix": ["cursor.sh", "perplexity.ai"], "outbound": "own-udp" }
    ]
  }
}"#;

    const LEGACY_META: &str = "MAIN_PORT=1500\nAG_PORT=1514\n";

    #[test]
    fn parses_legacy_singbox_and_meta_env() {
        let migrated = parse_legacy_config(LEGACY_CFG, Some(LEGACY_META))
            .unwrap()
            .expect("должна выполниться миграция");

        let udp = migrated.servers.own_udp.expect("own_udp");
        assert!(udp.link.starts_with("hysteria2://"));
        assert_eq!(udp.name, "udp.example.com");
        let parsed_udp = hop_core::hy2::parse(&udp.link).unwrap();
        assert_eq!(parsed_udp.password, "p@ss:word");

        let own = migrated.servers.own.expect("own");
        assert!(own.link.starts_with("vless://"));
        assert_eq!(own.name, "tcp.example.com");
        let parsed_own = hop_core::vless::parse(&own.link).unwrap();
        assert_eq!(parsed_own.uuid, "11111111-2222-3333-4444-555555555555");

        assert_eq!(migrated.settings.main_port, 1500);
        assert_eq!(migrated.settings.antigravity_port, 1514);
        assert_eq!(
            migrated.settings.custom_domains,
            vec!["cursor.sh".to_string(), "perplexity.ai".to_string()]
        );
    }

    #[test]
    fn migrate_if_needed_creates_backups_and_new_files() {
        let tmp = std::env::temp_dir().join(format!("hop-migrate-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let cfg_dir = tmp.join("config");
        let data_dir = tmp.join("data");
        let logs_dir = tmp.join("logs");
        let rt_dir = tmp.join("run");
        fs::create_dir_all(&cfg_dir).unwrap();

        let paths = LinuxPaths {
            config_dir: cfg_dir.clone(),
            data_dir: data_dir.clone(),
            logs_dir: logs_dir.clone(),
            runtime_dir: rt_dir,
        };
        let core_paths = paths.to_core(PathBuf::from("/usr/bin/sing-box"));

        fs::write(paths.legacy_singbox_config(), LEGACY_CFG).unwrap();
        fs::write(paths.legacy_meta_env(), LEGACY_META).unwrap();

        let did = migrate_if_needed(&paths, &core_paths).unwrap();
        assert!(did);
        assert!(core_paths.servers().exists());
        assert!(core_paths.settings().exists());
        assert!(cfg_dir.join("sing-box.json.legacy-bak").exists());
        assert!(cfg_dir.join("meta.env.legacy-bak").exists());
        assert!(!paths.legacy_singbox_config().exists());

        // Повторный вызов не должен ничего перезаписывать.
        let did_again = migrate_if_needed(&paths, &core_paths).unwrap();
        assert!(!did_again);

        let _ = fs::remove_dir_all(&tmp);
    }
}
