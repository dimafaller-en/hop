//! Интеграция: сгенерированный конфиг проходит `sing-box check`.
//! Нужен HOP_HOME с bin/sing-box.exe (или запуск из папки Hop-Public/app), иначе тест пропускается.

use std::path::PathBuf;
use std::process::Command;

use hop::singbox_config::{DEFAULT_ANTIGRAVITY_PORT, DEFAULT_MAIN_PORT, Options, build};
use hop::state::ExitKind;
use hop::trojan::TcpLink;

const VLESS_REALITY: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&pbk=ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2U&sid=a1b2c3&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#test";
const VLESS_WS: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls&path=%2Fws&host=cdn.example.com&sni=cdn.example.com#ws";
const VLESS_GRPC: &str = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=grpc&security=reality&pbk=ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2U&serviceName=gun&sni=www.microsoft.com#grpc";
const TROJAN_WS: &str = "trojan://secret@example.com:443?type=ws&path=%2Ftr&host=cdn.example.com&sni=cdn.example.com#trojan";
const HY2_LINK: &str = "hysteria2://secret@example.com:8443/?sni=www.example.org&obfs=salamander&obfs-password=obfs&pubkey-sha256=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY%3D#udp";

fn find_sing_box() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOP_HOME").map(PathBuf::from) {
        let exe = home.join("bin").join("sing-box.exe");
        if exe.exists() {
            return Some(exe);
        }
    }
    let fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()?
        .join("bin")
        .join("sing-box.exe");
    fallback.exists().then_some(fallback)
}

#[test]
fn generated_config_passes_singbox_check() {
    let Some(exe) = find_sing_box() else {
        eprintln!("bin/sing-box.exe не найден, тест пропущен");
        return;
    };
    let tmp = std::env::temp_dir().join(format!("hop-check-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let own_r = TcpLink::parse(VLESS_REALITY).unwrap();
    let own_ws = TcpLink::parse(VLESS_WS).unwrap();
    let own_grpc = TcpLink::parse(VLESS_GRPC).unwrap();
    let own_tr = TcpLink::parse(TROJAN_WS).unwrap();
    let udp = hop::hy2::parse(HY2_LINK).unwrap();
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
