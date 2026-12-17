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

/// Run the generated routing rules against loopback-only HTTP stand-ins. No
/// DNS lookup, external connection, real profile or running Hop is required.
#[test]
fn google_relay_and_antigravity_ip_are_isolated_in_singbox() {
    use serde_json::json;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    let Some(exe) = find_sing_box() else { return };
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let tmp = std::env::temp_dir().join(format!("hop-routing-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let server = TcpLink::parse(TROJAN_WS).unwrap();
    let local = || TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let relays = [local(), local()];
    for listener in &relays {
        listener.set_nonblocking(true).unwrap();
    }
    let smart = SmartDns { enabled: true, ..Default::default() };
    for all in [false, true] {
        let reserved = local();
        let addr = reserved.local_addr().unwrap();
        let mut config = build(&Options {
            own: Some(&server), own_udp: None, fallback: None, proxy: None,
            proxy_check_port: None, default_exit: None, secret: "test", bind_interface: None,
            main_port: DEFAULT_MAIN_PORT, antigravity_port: addr.port(), custom_domains: &[],
            proxy_all_google: all, smart_dns: &smart, ads: None, dns_in: false,
            dns_redirect: false, dns_server: None, dns_bootstrap: None,
        });
        config["log"] = json!({"disabled":true});
        config["experimental"] = json!({});
        config["inbounds"] = json!([{
            "type":"mixed","tag":"antigravity-client","listen":"127.0.0.1","listen_port":addr.port()
        }]);
        // The two destinations represent the protected group and all other exits.
        for outbound in config["outbounds"].as_array_mut().unwrap() {
            let index = usize::from(outbound["tag"] != "magic-auto");
            *outbound = json!({"tag":outbound["tag"],"type":"http","server":"127.0.0.1",
                "server_port":relays[index].local_addr().unwrap().port()});
        }
        let file = tmp.join("routes.json");
        std::fs::write(&file, config.to_string()).unwrap();
        drop(reserved);
        let mut child = Running(Command::new(&exe).args(["run", "-c"]).arg(&file)
            .current_dir(&tmp).spawn().unwrap());
        let start = Instant::now();
        while TcpStream::connect(addr).is_err() {
            assert!(child.0.try_wait().unwrap().is_none(), "sing-box stopped");
            assert!(start.elapsed() < Duration::from_secs(10), "sing-box startup timeout");
            std::thread::sleep(Duration::from_millis(30));
        }
        for (host, expected) in [
            ("mail.google.com:80", 0), ("cloudcode-pa.googleapis.com:8080", 0),
            ("accounts.youtube.com:80", 0), ("www.youtube.com:80", 1),
            ("142.250.191.14:443", 0), ("[2607:f8b0:4005:805::200e]:443", 0),
            ("192.168.5.7:443", 1), ("unrelated.example:80", 1),
        ] {
            let mut client = TcpStream::connect(addr).unwrap();
            write!(client, "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
            let start = Instant::now();
            let actual = 'wait: loop {
                for (index, listener) in relays.iter().enumerate() {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream.set_nonblocking(false).unwrap();
                            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                            let mut buf = [0; 512];
                            let n = stream.read(&mut buf).unwrap();
                            assert!(n > 0);
                            stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").unwrap();
                            break 'wait index;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                        Err(e) => panic!("{e}"),
                    }
                }
                assert!(start.elapsed() < Duration::from_secs(5), "{host} did not reach an exit");
                std::thread::sleep(Duration::from_millis(10));
            };
            assert_eq!(actual, expected, "{host}, proxy_all_google={all}");
        }
    }
    let _ = std::fs::remove_dir_all(tmp);
}
