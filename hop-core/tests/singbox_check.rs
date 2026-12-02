//! Интеграция: сгенерированный конфиг проходит `sing-box check`.
//! Ищет `sing-box` в `HOP_HOME/bin`, затем `CARGO_MANIFEST_DIR/../bin`,
//! а на non-Windows также в стандартных Unix-путях и `PATH`; иначе тест пропускается.

use std::path::PathBuf;
use std::process::Command;

use hop_core::CorePaths;
use hop_core::paths::SING_BOX_BIN_NAME;
use hop_core::singbox_config::{
    DEFAULT_ANTIGRAVITY_PORT, DEFAULT_MAIN_PORT, Options, build, build_for_paths, write_and_check,
};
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
    let custom = vec!["cursor.sh".to_string(), "copilot.github.com".to_string()];

    let cases = [
        ("empty", None, None, None, &[][..]),
        ("vless-reality", Some(&own_r), None, Some(ExitKind::Own), &[][..]),
        ("vless-ws", Some(&own_ws), None, Some(ExitKind::Own), &custom[..]),
        ("vless-grpc", Some(&own_grpc), None, Some(ExitKind::Own), &custom[..]),
        ("trojan-ws-and-udp", Some(&own_tr), Some(&udp), Some(ExitKind::OwnUdp), &custom[..]),
    ];

    for (name, o, u, def, domains) in cases {
        let cfg = build(&Options {
            own: o,
            own_udp: u,
            default_exit: def,
            secret: "abc",
            bind_interface: if o.is_some() || u.is_some() { Some("Wi-Fi") } else { None },
            main_port: DEFAULT_MAIN_PORT,
            antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
            custom_domains: domains,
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
            default_exit: Some(ExitKind::Own),
            secret: "abc",
            bind_interface: None,
            main_port: DEFAULT_MAIN_PORT,
            antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
            custom_domains: &[],
        },
        &paths,
    )
    .unwrap();
    write_and_check(&paths, &cfg).unwrap();
    assert!(paths.sing_box_config().is_file());
    let _ = std::fs::remove_dir_all(&rel_base);
}
