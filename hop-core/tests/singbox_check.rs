//! Интеграция: сгенерированный конфиг проходит `sing-box check`.
//! Ищет `sing-box` в `HOP_HOME/bin`, затем `CARGO_MANIFEST_DIR/../bin`,
//! а на non-Windows также в стандартных Unix-путях и `PATH`; иначе тест пропускается.

use std::path::PathBuf;
use std::process::Command;

use hop_core::CorePaths;
use hop_core::paths::SING_BOX_BIN_NAME;
use hop_core::proxy_link::ProxyLink;
use hop_core::singbox_config::{
    DEFAULT_ANTIGRAVITY_PORT, DEFAULT_MAIN_PORT, Options, build, build_for_paths, write_and_check,
};
use hop_core::settings::SmartDns;
use hop_core::state::ExitKind;
use hop_core::trojan::TcpLink;

const VLESS_REALITY: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&pbk=ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2U&sid=a1b2c3&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#test";
const VLESS_WS: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls&path=%2Fws&host=cdn.example.com&sni=cdn.example.com#ws";
const VLESS_GRPC: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=grpc&security=reality&pbk=ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2U&serviceName=gun&sni=www.microsoft.com#grpc";
const TROJAN_WS: &str = "trojan://secret@example.com:443?type=ws&path=%2Ftr&host=cdn.example.com&sni=cdn.example.com#trojan";
const HY2_LINK: &str = "hysteria2://secret@example.com:8443/?sni=www.example.org&obfs=salamander&obfs-password=obfs&pubkey-sha256=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY%3D#udp";

fn find_sing_box() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOP_HOME").map(PathBuf::from) {
        let exe = home.join("bin").join(SING_BOX_BIN_NAME);
        if exe.exists() {
            return Some(std::path::absolute(&exe).unwrap_or(exe));
        }
    }
    if let Some(fallback) = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.join("bin").join(SING_BOX_BIN_NAME))
        && fallback.exists()
    {
        return Some(std::path::absolute(&fallback).unwrap_or(fallback));
    }
    #[cfg(not(windows))]
    {
        for p in [
            "/usr/local/bin/sing-box",
            "/usr/bin/sing-box",
            "/opt/homebrew/bin/sing-box",
        ] {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(SING_BOX_BIN_NAME);
                if candidate.is_file() {
                    return Some(std::path::absolute(&candidate).unwrap_or(candidate));
                }
            }
        }
    }
    None
}

#[test]
fn generated_config_passes_singbox_check() {
    let Some(exe) = find_sing_box() else {
        if std::env::var_os("HOP_REQUIRE_SING_BOX").is_some_and(|v| !v.is_empty() && v != "0") {
            panic!("{SING_BOX_BIN_NAME} не найден при HOP_REQUIRE_SING_BOX=1");
        }
        eprintln!("{SING_BOX_BIN_NAME} не найден, тест пропущен");
        return;
    };
    let tmp = std::env::temp_dir().join(format!("hop-check-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let own_r = TcpLink::parse(VLESS_REALITY).unwrap();
    let own_ws = TcpLink::parse(VLESS_WS).unwrap();
    let own_grpc = TcpLink::parse(VLESS_GRPC).unwrap();
    let own_tr = TcpLink::parse(TROJAN_WS).unwrap();
    let udp = hop_core::hy2::parse(HY2_LINK).unwrap();
    let proxy_http = ProxyLink::parse("http://127.0.0.1:7890").unwrap();
    let proxy_socks = ProxyLink::parse("socks5://127.0.0.1:10808").unwrap();
    let custom = vec!["cursor.sh".to_string(), "copilot.github.com".to_string()];

    let disabled = SmartDns::default();
    let google = SmartDns { enabled: true, ..Default::default() };
    let openai = SmartDns { google: false, openai: true, ..google.clone() };
    let claude = SmartDns { google: false, claude: true, ..google.clone() };
    let all = SmartDns {
        openai: true, claude: true, custom_url: Some("https://doh.example.org:8443/tenant/dns-query".into()),
        ..google.clone()
    };

    let cases = [
        ("empty", None, None, None, None, &[][..], false, false, false, &disabled),
        ("vless-reality", Some(&own_r), None, None, Some(ExitKind::Own), &[][..], false, false, false, &disabled),
        ("vless-ws", Some(&own_ws), None, None, Some(ExitKind::Own), &custom[..], false, false, false, &disabled),
        ("vless-grpc", Some(&own_grpc), None, None, Some(ExitKind::Own), &custom[..], false, false, false, &disabled),
        ("trojan-ws-and-udp", Some(&own_tr), Some(&udp), None, Some(ExitKind::OwnUdp), &custom[..], false, false, false, &disabled),
        ("proxy-http", None, None, Some(&proxy_http), Some(ExitKind::Proxy), &custom[..], false, false, false, &disabled),
        ("proxy-socks5-with-own", Some(&own_r), None, Some(&proxy_socks), Some(ExitKind::Proxy), &custom[..], false, false, false, &disabled),
        ("dns-in-redirect", Some(&own_r), None, None, Some(ExitKind::Own), &custom[..], true, true, true, &disabled),
        ("dns-in-no-redirect", Some(&own_r), None, None, Some(ExitKind::Own), &custom[..], true, false, false, &disabled),
        ("smart-dns-google", Some(&own_r), Some(&udp), None, Some(ExitKind::Own), &custom[..], true, true, true, &google),
        ("smart-dns-openai", Some(&own_r), None, Some(&proxy_socks), Some(ExitKind::Proxy), &custom[..], false, false, false, &openai),
        ("smart-dns-claude", Some(&own_r), None, Some(&proxy_socks), Some(ExitKind::Proxy), &custom[..], true, false, false, &claude),
        ("smart-dns-all-with-custom-doh", Some(&own_r), Some(&udp), None, Some(ExitKind::Own), &custom[..], true, true, false, &all),
    ];

    for (name, o, u, p, def, domains, dns_in, dns_redirect, proxy_all_google, smart_dns) in cases {
        let cfg = build(&Options {
            own: o,
            own_udp: u,
            proxy: p,
            fallback: (dns_redirect && !smart_dns.enabled).then_some(&own_ws),
            proxy_check_port: None,
            default_exit: def,
            secret: "abc",
            bind_interface: if o.is_some() || u.is_some() || p.is_some() { Some("Wi-Fi") } else { None },
            main_port: DEFAULT_MAIN_PORT,
            antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
            custom_domains: domains,
            proxy_all_google,
            smart_dns,
            ads: None,
            dns_in,
            dns_redirect,
            dns_server: None,
            dns_bootstrap: None,
        });
        let file = tmp.join(format!("{name}.json"));
        std::fs::write(&file, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        let out = Command::new(&exe)
            .args(["check", "-c"])
            .arg(&file)
            .current_dir(&tmp)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Проверка конфига с скомпилированным .srs rule-set.
    let srs_src = tmp.join("ads-src.json");
    let srs_bin = tmp.join("ads.srs");
    std::fs::write(
        &srs_src,
        r#"{"version": 2, "rules": [{"domain_suffix": ["ads.example.com"]}]}"#,
    )
    .unwrap();
    let compile_out = Command::new(&exe)
        .args(["rule-set", "compile", "--output"])
        .arg(&srs_bin)
        .arg(&srs_src)
        .output()
        .unwrap();
    assert!(
        compile_out.status.success(),
        "rule-set compile: {}{}",
        String::from_utf8_lossy(&compile_out.stdout),
        String::from_utf8_lossy(&compile_out.stderr)
    );
    let srs_str = srs_bin.to_string_lossy().replace('\\', "/");
    let allow = vec!["metrika.yandex.ru".to_string()];
    let cfg_ads = build(&Options {
        own: Some(&own_r),
        own_udp: None,
        proxy: None,
        fallback: None,
        proxy_check_port: None,
        default_exit: Some(ExitKind::Own),
        secret: "abc",
        bind_interface: None,
        main_port: DEFAULT_MAIN_PORT,
        antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
        custom_domains: &custom,
        proxy_all_google: true,
        smart_dns: &SmartDns::default(),
        ads: Some((&srs_str, &allow)),
        dns_in: true,
        dns_redirect: true,
        dns_server: Some("dns.google/dns-query"),
        dns_bootstrap: Some("8.8.8.8"),
    });
    let ads_cfg_file = tmp.join("dns-ads.json");
    std::fs::write(&ads_cfg_file, serde_json::to_string_pretty(&cfg_ads).unwrap()).unwrap();
    let ads_check = Command::new(&exe)
        .args(["check", "-c"])
        .arg(&ads_cfg_file)
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(
        ads_check.status.success(),
        "dns-ads: {}{}",
        String::from_utf8_lossy(&ads_check.stdout),
        String::from_utf8_lossy(&ads_check.stderr)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn write_and_check_supports_relative_paths_and_custom_logs_dir() {
    let Some(exe) = find_sing_box() else {
        if std::env::var_os("HOP_REQUIRE_SING_BOX").is_some_and(|v| !v.is_empty() && v != "0") {
            panic!("{SING_BOX_BIN_NAME} не найден при HOP_REQUIRE_SING_BOX=1");
        }
        eprintln!("{SING_BOX_BIN_NAME} не найден, тест пропущен");
        return;
    };
    let rel_name = format!("target-rel-check-{}", std::process::id());
    let rel_base = PathBuf::from("..").join("target").join(&rel_name);
    let _ = std::fs::remove_dir_all(&rel_base);
    let paths = CorePaths::new(
        rel_base.join("data"),
        rel_base.join("cfg"),
        rel_base.join("custom-logs"),
        exe,
    );
    let own = TcpLink::parse(VLESS_REALITY).unwrap();
    let cfg = build_for_paths(
        &Options {
            own: Some(&own),
            own_udp: None,
            proxy: None,
            fallback: None,
            proxy_check_port: None,
            default_exit: Some(ExitKind::Own),
            secret: "abc",
            bind_interface: None,
            main_port: DEFAULT_MAIN_PORT,
            antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
            custom_domains: &[],
            proxy_all_google: false,
            smart_dns: &SmartDns::default(),
            ads: None,
            dns_in: false,
            dns_redirect: false,
            dns_server: None,
            dns_bootstrap: None,
        },
        &paths,
    )
    .unwrap();
    write_and_check(&paths, &cfg).unwrap();
    assert!(paths.sing_box_config().is_file());
    let _ = std::fs::remove_dir_all(&rel_base);
}
