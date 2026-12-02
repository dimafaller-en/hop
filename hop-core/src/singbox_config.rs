//! Генерация config/sing-box.json.

use std::process::Command;

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::hy2::Hy2Link;
use crate::paths::CorePaths;
use crate::settings::write_atomic;
use crate::state::ExitKind;
use crate::trojan::TcpLink;

pub const DEFAULT_MAIN_PORT: u16 = 1400;
pub const PORT_CLASH: u16 = 1402;
pub const DEFAULT_ANTIGRAVITY_PORT: u16 = 1414;

pub const ANTHROPIC: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "clau.de",
    "claude.site",
];
pub const OPENAI: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
];
pub const ANTIGRAVITY_SUFFIXES: &[&str] = &["antigravity.google", "antigravity.google.com"];
pub const ANTIGRAVITY_API: &[&str] = &[
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
];
// Эти суффиксы действуют только на входе Antigravity. В PAC остаются правила выше.
const ANTIGRAVITY_GOOGLE_SUFFIXES: &[&str] = &[
    "1e100.net",
    "android.com",
    "chrome.com",
    "chromium.org",
    "deps.dev",
    "doubleclick.net",
    "firebasedatabase.app",
    "firebaseio.com",
    "g.co",
    "gcr.io",
    "ggpht.com",
    "gmail.com",
    "goog",
    "google",
    "google-analytics.com",
    "google.com",
    "google.dev",
    "googleadservices.com",
    "googleapis.com",
    "googleblog.com",
    "googlecloud.com",
    "googlehosted.com",
    "googlemail.com",
    "googleplex.com",
    "googlesource.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "gvt6.com",
    "pkg.dev",
    "recaptcha.net",
    "withgoogle.com",
    "youtu.be",
    "youtube-nocookie.com",
    "youtube.com",
    "ytimg.com",
];
// Региональные поисковые домены из https://www.google.com/supported_domains.
const GOOGLE_REGIONAL_SUFFIXES: &str = "\
    ad ae al am as at az ba be bf bg bi bj bs bt by ca cat cd cf cg ch ci cl cm cn co.ao
    co.bw co.ck co.cr co.id co.il co.in co.jp co.ke co.kr co.ls co.ma co.mz co.nz co.th
    co.tz co.ug co.uk co.uz co.ve co.vi co.za co.zm co.zw com.af com.ag com.ar com.au
    com.bd com.bh com.bn com.bo com.br com.bz com.co com.cu com.cy com.do com.ec com.eg
    com.et com.fj com.gh com.gi com.gt com.hk com.jm com.kh com.kw com.lb com.ly com.mm
    com.mt com.mx com.my com.na com.ng com.ni com.np com.om com.pa com.pe com.pg com.ph
    com.pk com.pr com.py com.qa com.sa com.sb com.sg com.sl com.sv com.tj com.tr com.tw
    com.ua com.uy com.vc com.vn cv cz de dj dk dm dz ee es fi fm fr ga ge gg gl gm gr gy
    hn hr ht hu ie im iq is it je jo kg ki kz la li lk lt lu lv md me mg mk ml mn mu mv mw
    ne nl no nr nu pl pn ps pt ro rs ru rw sc se sh si sk sm sn so sr st td tg tl tm tn to
    tt vu ws";

// Адреса обновлений, MCP документации Gemini API и Google Safe Browsing.
const ANTIGRAVITY_GOOGLE_DOMAINS: &[&str] = &[
    "antigravity-auto-updater-insider-974169037036.us-central1.run.app",
    "antigravity-cli-auto-updater-974169037036.us-central1.run.app",
    "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
    "antigravity-ide-auto-updater-974169037036.us-central1.run.app",
    "gemini-api-docs-mcp.dev",
    "ohttp-relay-safebrowsing-chrome.google.fastly-edge.com",
];
pub const SELECTORS: &[&str] = &["claude", "codex", "antigravity", "custom"];

pub struct Options<'a> {
    pub own: Option<&'a TcpLink>,
    /// UDP-сервер: Hysteria2.
    pub own_udp: Option<&'a Hy2Link>,
    /// Выход, выставленный в селекторах по умолчанию.
    pub default_exit: Option<ExitKind>,
    pub secret: &'a str,
    /// Физический адаптер для outbound-подключений к серверу (обход чужого TUN-VPN).
    pub bind_interface: Option<&'a str>,
    pub main_port: u16,
    pub antigravity_port: u16,
    /// Дополнительные пользовательские домены (суффиксы).
    pub custom_domains: &'a [String],
}

/// Сервер в частной сети Tailscale (100.64.0.0/10 или *.ts.net): не привязываем к физическому адаптеру.
fn via_tailscale(host: &str) -> bool {
    if host.ends_with(".ts.net") {
        return true;
    }
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            let o = ip.octets();
            o[0] == 100 && (64..=127).contains(&o[1])
        }
        Err(_) => false,
    }
}

fn mixed(tag: &str, port: u16) -> Value {
    json!({ "type": "mixed", "tag": tag, "listen": "127.0.0.1", "listen_port": port })
}

fn antigravity_google_suffixes() -> Vec<String> {
    let suffixes = ANTIGRAVITY_GOOGLE_SUFFIXES
        .iter()
        .map(|&suffix| suffix.to_owned())
        .chain(GOOGLE_REGIONAL_SUFFIXES.split_whitespace().map(|tld| format!("google.{tld}")));
    include_absolute_dns_names(suffixes)
}

fn antigravity_google_domains() -> Vec<String> {
    include_absolute_dns_names(ANTIGRAVITY_GOOGLE_DOMAINS.iter().map(|&domain| domain.to_owned()))
}

// HTTP CONNECT может передать полное DNS-имя с точкой в конце.
fn include_absolute_dns_names(names: impl Iterator<Item = String>) -> Vec<String> {
    names.flat_map(|name| [format!("{name}."), name]).collect()
}

pub fn build(o: &Options) -> Value {
    let mut inbounds = vec![
        mixed("main", o.main_port),
        mixed("antigravity-client", o.antigravity_port),
    ];
    let mut outbounds = vec![];
    let mut group: Vec<&str> = vec![];
    let mut rules = vec![json!({ "action": "sniff" })];

    if let Some(own) = o.own {
        inbounds.push(mixed("chk-own", ExitKind::Own.check_port()));
        let mut ob = own.to_outbound();
        if let Some(name) = o.bind_interface.filter(|_| !via_tailscale(own.host())) {
            ob["bind_interface"] = json!(name);
        }
        outbounds.push(ob);
        group.push(ExitKind::Own.tag());
        rules.push(json!({ "inbound": "chk-own", "outbound": ExitKind::Own.tag() }));
    }
    if let Some(udp) = o.own_udp {
        inbounds.push(mixed("chk-own-udp", ExitKind::OwnUdp.check_port()));
        let mut ob = udp.to_outbound();
        if let Some(name) = o.bind_interface.filter(|_| !via_tailscale(&udp.host)) {
            ob["bind_interface"] = json!(name);
        }
        outbounds.push(ob);
        group.push(ExitKind::OwnUdp.tag());
        rules.push(json!({ "inbound": "chk-own-udp", "outbound": ExitKind::OwnUdp.tag() }));
    }

    if group.is_empty() {
        group.push("direct");
    }

    let default_tag = match o.default_exit {
        Some(ExitKind::Own) if o.own.is_some() => ExitKind::Own.tag(),
        Some(ExitKind::OwnUdp) if o.own_udp.is_some() => ExitKind::OwnUdp.tag(),
        _ => group[0],
    };

    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    for name in SELECTORS {
        outbounds.push(json!({
            "type": "selector",
            "tag": name,
            "outbounds": group,
            "default": default_tag,
            "interrupt_exist_connections": false,
        }));
    }

    rules.push(json!({
        "inbound": "antigravity-client",
        "domain": antigravity_google_domains(),
        "domain_suffix": antigravity_google_suffixes(),
        "outbound": "antigravity",
    }));
    rules.push(json!({ "inbound": "antigravity-client", "outbound": "direct" }));
    rules.push(json!({ "domain_suffix": ANTHROPIC, "outbound": "claude" }));
    rules.push(json!({ "domain_suffix": OPENAI, "outbound": "codex" }));
    rules.push(json!({ "domain": ANTIGRAVITY_API, "domain_suffix": ANTIGRAVITY_SUFFIXES, "outbound": "antigravity" }));
    if !o.custom_domains.is_empty() {
        rules.push(json!({ "domain_suffix": o.custom_domains, "outbound": "custom" }));
    }

    json!({
        "log": { "level": "info", "output": "logs/sing-box.log", "timestamp": true },
        "dns": {
            "servers": [
                { "type": "local", "tag": "local" }
            ],
            "final": "local"
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": "direct",
            "find_process": true,
            "default_domain_resolver": "local",
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{PORT_CLASH}"),
                "secret": o.secret,
            }
        }
    })
}

/// Случайный секрет clash API: hex, 32 символа.
pub fn random_secret() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("getrandom");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Построить конфиг и подставить путь к журналу `paths.sing_box_log()`,
/// если `logs_dir` отличается от стандартного `<data_dir>/logs`.
pub fn build_for_paths(o: &Options, paths: &CorePaths) -> Result<Value> {
    let mut cfg = build(o);
    if paths.logs_dir != paths.data_dir.join("logs") {
        let log_path = std::path::absolute(paths.sing_box_log())?;
        let Some(log_str) = log_path.to_str() else {
            bail!(
                "путь к журналу содержит некорректные символы UTF-8: {}",
                log_path.display()
            );
        };
        cfg["log"]["output"] = json!(log_str);
    }
    Ok(cfg)
}

/// Записать новый файл, проверить `sing-box check`, при успехе заменить рабочий конфиг.
/// При ошибке старый конфиг остаётся.
pub fn write_and_check(paths: &CorePaths, cfg: &Value) -> Result<()> {
    let new = paths.sing_box_config_new();
    write_atomic(&new, serde_json::to_string_pretty(cfg)?.as_bytes())?;
    std::fs::create_dir_all(&paths.data_dir)?;
    let data_dir = std::path::absolute(&paths.data_dir)?;
    let new_abs = std::path::absolute(&new)?;
    let exe = if paths.sing_box_exe.components().count() > 1 {
        std::path::absolute(&paths.sing_box_exe)?
    } else {
        paths.sing_box_exe.clone()
    };
    let mut cmd = Command::new(&exe);
    cmd.arg("check")
        .arg("-c")
        .arg(&new_abs)
        .current_dir(&data_dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output();
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_file(&new);
            bail!("не удалось запустить sing-box check: {e}");
        }
    };
    if !out.status.success() {
        let _ = std::fs::remove_file(&new);
        let mut msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if msg.is_empty() {
            msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
        }
        let msg: String = msg.chars().take(300).collect();
        bail!("sing-box check: {msg}");
    }
    if let Err(e) = std::fs::rename(&new, paths.sing_box_config()) {
        let _ = std::fs::remove_file(&new);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> TcpLink {
        TcpLink::parse(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=K&sid=a1&sni=www.microsoft.com&flow=xtls-rprx-vision#srv",
        )
        .unwrap()
    }

    fn find<'a>(v: &'a Value, key: &str, tag: &str) -> Option<&'a Value> {
        v[key].as_array()?.iter().find(|x| x["tag"] == tag)
    }

    #[test]
    fn without_server_falls_back_to_direct() {
        let c = build(&Options {
            own: None,
            own_udp: None,
            default_exit: None,
            secret: "s",
            bind_interface: None,
            main_port: DEFAULT_MAIN_PORT,
            antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
            custom_domains: &[],
        });
        assert_eq!(c["inbounds"].as_array().unwrap().len(), 2);
        let sel = find(&c, "outbounds", "claude").unwrap();
        assert_eq!(sel["outbounds"], json!(["direct"]));
        assert_eq!(sel["default"], "direct");
        assert_eq!(c["route"]["default_domain_resolver"], "local");
    }

    #[test]
    fn with_servers_ports_and_custom_domains() {
        let l = link();
        let u = crate::hy2::parse(
            "hysteria2://pw@example.com:8443/?sni=www.example.org&obfs=salamander&obfs-password=x&pubkey-sha256=abc%3D",
        )
        .unwrap();
        let custom = vec!["cursor.sh".to_string(), "copilot.github.com".to_string()];
        let c = build(&Options {
            own: Some(&l),
            own_udp: Some(&u),
            default_exit: Some(ExitKind::Own),
            secret: "s",
            bind_interface: Some("Wi-Fi"),
            main_port: 1500,
            antigravity_port: 1514,
            custom_domains: &custom,
        });
        assert_eq!(find(&c, "inbounds", "main").unwrap()["listen_port"], 1500);
        assert_eq!(find(&c, "inbounds", "antigravity-client").unwrap()["listen_port"], 1514);
        assert_eq!(find(&c, "outbounds", "own").unwrap()["bind_interface"], "Wi-Fi");
        assert_eq!(find(&c, "outbounds", "own-udp").unwrap()["bind_interface"], "Wi-Fi");
        assert!(find(&c, "outbounds", "direct").unwrap().get("bind_interface").is_none());
        let sel = find(&c, "outbounds", "custom").unwrap();
        assert_eq!(sel["outbounds"], json!(["own", "own-udp"]));
        assert_eq!(sel["default"], "own");
        let rules = c["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap()["domain_suffix"], json!(["cursor.sh", "copilot.github.com"]));
        assert_eq!(rules.last().unwrap()["outbound"], "custom");
    }

    #[test]
    fn no_bind_interface_for_tailscale_server() {
        let l = TcpLink::parse(
            "vless://11111111-2222-3333-4444-555555555555@100.64.0.10:8443?security=reality&pbk=K&sid=a1&sni=www.example.com#ts",
        )
        .unwrap();
        let c = build(&Options {
            own: Some(&l),
            own_udp: None,
            default_exit: Some(ExitKind::Own),
            secret: "s",
            bind_interface: Some("Wi-Fi"),
            main_port: DEFAULT_MAIN_PORT,
            antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
            custom_domains: &[],
        });
        assert!(find(&c, "outbounds", "own").unwrap().get("bind_interface").is_none());
        assert!(via_tailscale("node.example.ts.net"));
        assert!(via_tailscale("100.64.0.1") && via_tailscale("100.127.255.255"));
        assert!(!via_tailscale("100.128.0.1") && !via_tailscale("198.51.100.10") && !via_tailscale("example.com"));
    }

    #[test]
    fn build_for_paths_uses_custom_logs_dir() {
        let opts = Options {
            own: None,
            own_udp: None,
            default_exit: None,
            secret: "s",
            bind_interface: None,
            main_port: DEFAULT_MAIN_PORT,
            antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
            custom_domains: &[],
        };
        let std_paths = CorePaths::from_home("hop-data");
        let std_cfg = build_for_paths(&opts, &std_paths).unwrap();
        assert_eq!(std_cfg["log"]["output"], "logs/sing-box.log");

        let custom_paths = CorePaths::new("hop-data", "hop-cfg", "custom-logs", "sing-box");
        let custom_cfg = build_for_paths(&opts, &custom_paths).unwrap();
        let expected = std::path::absolute(custom_paths.sing_box_log()).unwrap();
        assert_eq!(custom_cfg["log"]["output"], expected.to_string_lossy().as_ref());
    }
}
