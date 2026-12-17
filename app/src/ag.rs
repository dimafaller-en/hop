//! Дополнительные команды не запускают GUI, не меняют PAC, селекторы или настройки.
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{mem, thread};

use anyhow::{Context, Result, bail, ensure};
use hop_core::settings::{Servers, Settings};
use hop_core::singbox_config::{CREATE_NO_WINDOW, strict_fallback};
use hop_core::trojan::TcpLink;
use serde_json::{Value, json};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows::Win32::Networking::WinSock::AF_INET;

use crate::{netif, paths::Paths, supervisor::Job, sysproxy};

mod browser;
mod network;
mod windows_report;

/// Снимок конфликтов Windows, проверки сервисов и прежний отчёт Hop.
/// Вызывается из фонового потока и не меняет сетевые настройки.
pub fn extended_report(core: &hop_core::Core) -> String {
    let (main, ag) = core.diagnostic_proxy_ports();
    let ports = network::Ports::read();
    let ready = core.snapshot().singbox.ready;
    let findings = windows_report::inspect(&ports, main, ag, core.system_proxy_enabled(), ready);

    let controller = windows_report::loopback(&ports, hop_core::singbox_config::PORT_CLASH).flatten();
    let live_port = |port| {
        let owner = windows_report::loopback(&ports, port).flatten();
        if ready && controller.is_some() && owner == controller { port } else { 0 }
    };
    let routes = core.ai_live_routes().unwrap_or_else(|| {
        "Сведения об активных подключениях Claude, Codex и Antigravity через Hop недоступны.".to_owned()
    });
    let services = hop_core::ag_diag::services_report(live_port(main), live_port(ag));
    let mut report = String::from("Кратко\n");
    if !ready {
        report.push_str("• sing-box сейчас не готов принимать соединения.\n");
    }
    if findings.summary.is_empty() && ready {
        report.push_str("• В проверенных настройках Windows явных конфликтов не найдено.\n");
    }
    for finding in findings.summary {
        report.push_str("• ");
        report.push_str(finding);
        report.push('\n');
    }
    report.push('\n');
    report.push_str(&services);
    report.push_str("\n\nАктивные подключения через Hop\n");
    report.push_str(&routes);
    report.push_str("\n\nНастройки и сетевые интерфейсы Windows\n");
    report.push_str(&findings.details.join("\n"));
    report.push_str("\n\n");
    report.push_str(&redact_diagnostics_addresses(&core.diagnostics_report()));
    report
}

// В прежнем отчёте сохранялись локальные адреса и URL без учётных данных.
fn redact_diagnostics_addresses(text: &str) -> String {
    let mut report = String::with_capacity(text.len());
    for fragment in text.split_inclusive(char::is_whitespace) {
        let value = fragment.trim_end_matches(char::is_whitespace);
        let whitespace = &fragment[value.len()..];
        let contains_ipv4 = value
            .split(|c: char| !c.is_ascii_digit() && c != '.')
            .any(|part| part.trim_matches('.').parse::<Ipv4Addr>().is_ok());
        let contains_ipv6 = value
            .split(|c: char| !c.is_ascii_hexdigit() && !matches!(c, ':' | '.'))
            .any(|part| part.trim_matches('.').parse::<std::net::Ipv6Addr>().is_ok());
        if value.contains("://") || contains_ipv4 || contains_ipv6 {
            report.push_str("[адрес скрыт]");
        } else {
            report.push_str(value);
        }
        report.push_str(whitespace);
    }
    report
}

/// Редкая проверка рабочего порта без входа. Обычные проверки каждого выхода
/// специально обходят правила Smart DNS и не могут обнаружить его отказ.
pub fn monitor(core: std::sync::Weak<hop_core::Core>) {
    thread::spawn(move || {
        let mut state = None;
        let mut next = Instant::now();
        let mut failures = 0u32;
        loop {
            thread::sleep(Duration::from_secs(5));
            let Some(app) = core.upgrade() else { break };
            let port = app.magic_probe_port().filter(|_| app.snapshot().singbox.ready);
            if state != port {
                state = port;
                failures = 0;
                next = Instant::now();
            }
            let Some(port) = port else { continue };
            if Instant::now() < next { continue; }
            drop(app);
            let ok = hop_core::ag_diag::magic_route_reachable(port);
            let Some(app) = core.upgrade() else { break };
            if app.magic_probe_port() != Some(port) || !app.snapshot().singbox.ready { continue; }
            if ok {
                if failures >= 2 {
                    crate::toast("Antigravity через Smart DNS снова отвечает".into());
                }
                failures = 0;
            } else {
                failures = failures.saturating_add(1);
                if failures == 2 {
                    let msg = "Antigravity через Smart DNS не отвечает. Проверьте подключение к серверам Hop и настройки Smart DNS.";
                    hop_core::applog::log(msg);
                    crate::toast(msg.into());
                }
            }
            next = Instant::now() + Duration::from_secs(if failures == 1 { 20 } else { 300 });
        }
    });
}

fn listeners() -> Result<Vec<MIB_TCPROW_OWNER_PID>> {
    let mut words = vec![0u32; 1024];
    for _ in 0..3 {
        let mut size = (words.len() * 4) as u32;
        // Буфер выровнен для заголовка DWORD и строк MIB_TCPROW_OWNER_PID.
        let rc = unsafe {
            GetExtendedTcpTable(
                Some(words.as_mut_ptr().cast()), &mut size, false,
                AF_INET.0.into(), TCP_TABLE_OWNER_PID_LISTENER, 0,
            )
        };
        if rc == 122 && size <= 16 * 1024 * 1024 {
            words.resize((size as usize).div_ceil(4), 0);
            continue;
        }
        ensure!(rc == 0, "нет данных о портах");
        let count = words[0] as usize;
        ensure!(count <= (words.len()-1)*4/mem::size_of::<MIB_TCPROW_OWNER_PID>(), "неполная таблица портов");
        // Длина проверена выше, у строки только поля DWORD.
        return Ok(unsafe { std::slice::from_raw_parts(words[1..].as_ptr().cast(), count) }.to_vec());
    }
    bail!("не удалось получить список портов")
}

fn owner(table: &[MIB_TCPROW_OWNER_PID], ip: [u8; 4], port: u16) -> Option<u32> {
    table.iter().find(|r| {
        r.dwLocalAddr.to_ne_bytes() == ip && u16::from_be(r.dwLocalPort as u16) == port
    }).map(|r| r.dwOwningPid)
}

fn conflicts(st: &Settings) -> Result<Value> {
    let table = listeners()?;
    let local = [127,0,0,1];
    let main = owner(&table, local, st.main_port);
    let ag = owner(&table, local, st.antigravity_port);
    let pac = owner(&table, local, hop_core::pac::PORT_PAC);
    let dns = owner(&table, [127,0,0,2], 53);
    let mut proxies = serde_json::Map::new();
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        let Ok(raw) = std::env::var(key) else { continue };
        let raw = raw.trim();
        let host = raw.split_once("://").map_or(raw, |(_, v)| v).trim_end_matches('/');
        let state = match host.rsplit_once(':') {
            Some(("127.0.0.1" | "localhost", p)) => match p.parse::<u16>() {
                Ok(p) if owner(&table, local, p).is_none() => "local_listener_missing",
                Ok(p) if p == st.main_port || p == st.antigravity_port => "hop_port",
                _ => "other_local_port",
            },
            _ => "other_or_unknown",
        };
        proxies.insert(key.into(), json!(state));
    }
    Ok(json!({
        "main_listening":main.is_some(), "ag_listening":ag.is_some(),
        "same_listener_process":main.is_some() && main == ag,
        "pac_expected":st.system_proxy, "pac_owned":sysproxy::is_applied(),
        "pac_listening":pac.is_some(), "dns_tcp_listener_pid":dns,
        "dns_tcp_other_process":dns.is_some() && dns != main,
        "process_proxy_env":proxies, "no_proxy_set":std::env::var_os("NO_PROXY").is_some(),
    }))
}

fn run_strict(port: u16) -> Result<()> {
    let paths = Paths::resolve().to_core();
    let servers = Servers::load(&paths.servers());
    let server = servers.fallback.context("резервный TCP-сервер не задан")?;
    let link = TcpLink::parse(&server.link).map_err(|_| anyhow::anyhow!("ошибка резервного профиля"))?;
    let interface = netif::physical_default_interface().context("нет физического интерфейса")?;
    let cfg = strict_fallback(&link, port, Some(&interface))?;
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).context("порт занят")?);
    let job = Job::new()?;
    let mut cmd = Command::new(paths.sing_box_exe());
    cmd.args(["run", "-c", "stdin"]).creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    for key in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY"] {
        cmd.env_remove(key);
    }
    let mut child = cmd.spawn()?;
    if let Err(err) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    // До получения stdin дочерний процесс не знает адреса сервера.
    serde_json::to_writer(child.stdin.take().context("нет stdin")?, &cfg)?;
    let start = Instant::now();
    loop {
        ensure!(child.try_wait()?.is_none(), "временный прокси остановлен");
        if owner(&listeners()?, [127,0,0,1], port) == Some(child.id()) { break; }
        ensure!(start.elapsed() < Duration::from_secs(8), "нет слушателя Hop");
        thread::sleep(Duration::from_millis(100));
    }
    writeln!(std::io::stdout(), "{}", json!({"port":port,"pid":child.id(),"route":"fallback_only","process_isolated":false}))?;
    std::io::stdout().flush()?;
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = std::io::stdin().read(&mut [0u8; 1]);
        let _ = tx.send(());
    });
    while start.elapsed() < Duration::from_secs(1800) {
        if rx.recv_timeout(Duration::from_millis(300)).is_ok() { break; }
        ensure!(child.try_wait()?.is_none(), "временный прокси остановлен");
    }
    drop(job);
    child.wait()?;
    Ok(())
}

fn handle(action: &str, port: Option<String>) -> Result<()> {
    let port = port.map(|p| p.parse::<u16>()).transpose()?;
    ensure!(port != Some(0), "некорректный порт");
    if action == "--ag-strict-fallback" {
        return run_strict(port.context("нужен номер временного порта")?);
    }
    let st = Settings::load(&Paths::resolve().to_core().settings());
    let mut report = hop_core::ag_diag::diagnose(port.unwrap_or(st.antigravity_port));
    report["smart_dns"] = json!({
        "enabled": st.smart_dns.enabled,
        "provider": if st.smart_dns.custom_url.is_some() { "custom" } else { "magicdns" },
        "google": st.smart_dns.google,
        "openai": st.smart_dns.openai,
        "claude": st.smart_dns.claude,
    });
    report["windows"] = conflicts(&st).unwrap_or_else(|_| json!({"error":"unavailable"}));
    writeln!(std::io::stdout(), "{report}")?;
    Ok(())
}

pub fn command() -> Option<Result<()>> {
    let mut args = std::env::args_os().skip(1);
    let action = args.next()?.into_string().ok()?;
    match action.as_str() {
        "--ag-strict-fallback" | "--ag-diagnose" => Some(handle(&action, args.next().map(|v| v.to_string_lossy().into_owned()))),
        _ => None,
    }
}
