//! Проверки выходов с замером задержки (мс), выбор выхода («Авто» / явный) и переключение через clash API.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use serde_json::json;

use crate::applog::log;
use crate::core::{can_use_sysproxy, Shared};
use crate::settings::{CheckTargets, ExitSetting};
use crate::singbox_config::{self, Options, PORT_CLASH, SELECTORS};
use crate::state::{ExitCheck, ExitKind, Notice, ProbeResult, Verdict};

const URL_ANTHROPIC: &str = "https://api.anthropic.com/v1/messages";
const URL_OPENAI: &str = "https://api.openai.com/v1/models";
const URL_ANTIGRAVITY: &str = "https://cloudcode-pa.googleapis.com/";

pub enum Msg {
    /// «Проверить сейчас».
    CheckNow,
    /// Серверы или настройки изменились: обнулить счётчики.
    ServerChanged,
    /// sing-box поднялся: выставить селекторы заново и проверить.
    SingboxReady,
    Stop,
}

fn classify(code: u16) -> Verdict {
    match code {
        200 | 400 | 401 | 404 | 405 => Verdict::Allows,
        403 => Verdict::Blocked,
        c => Verdict::Error(c),
    }
}

fn probe(port: u16, url: &str) -> ProbeResult {
    let t0 = Instant::now();
    let run = || -> Result<u16> {
        let proxy = ureq::Proxy::new(&format!("http://127.0.0.1:{port}"))?;
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(Duration::from_secs(10)))
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .into();
        let resp = agent.get(url).call()?;
        Ok(resp.status().as_u16())
    };
    match run() {
        Ok(code) => ProbeResult {
            verdict: classify(code),
            latency_ms: Some(t0.elapsed().as_millis().min(99_999) as u32),
        },
        Err(_) => ProbeResult {
            verdict: Verdict::NoConnection,
            latency_ms: None,
        },
    }
}

fn check_exit(kind: ExitKind, targets: CheckTargets) -> ExitCheck {
    let targets = targets.normalized();
    let port = kind.check_port();
    thread::scope(|s| {
        let a = targets.anthropic.then(|| s.spawn(|| probe(port, URL_ANTHROPIC)));
        let o = targets.openai.then(|| s.spawn(|| probe(port, URL_OPENAI)));
        let g = targets.antigravity.then(|| s.spawn(|| probe(port, URL_ANTIGRAVITY)));
        let fallback = ProbeResult {
            verdict: Verdict::NoConnection,
            latency_ms: None,
        };
        ExitCheck {
            anthropic: a.map(|h| h.join().unwrap_or(fallback)),
            openai: o.map(|h| h.join().unwrap_or(fallback)),
            antigravity: g.map(|h| h.join().unwrap_or(fallback)),
        }
    })
}

fn verdict_text(v: Verdict) -> String {
    match v {
        Verdict::Allows => "пускает".into(),
        Verdict::Blocked => "не пускает (страна)".into(),
        Verdict::Error(c) => format!("ошибка {c}"),
        Verdict::NoConnection => "нет связи".into(),
    }
}

fn check_text(c: &ExitCheck) -> String {
    let mut parts = Vec::new();
    for (name, p) in [
        ("Anthropic", c.anthropic),
        ("OpenAI", c.openai),
        ("Antigravity", c.antigravity),
    ] {
        if let Some(r) = p {
            parts.push(format!("{name}: {}", verdict_text(r.verdict)));
        }
    }
    parts.join(", ")
}

pub fn exit_name(k: ExitKind) -> &'static str {
    match k {
        ExitKind::Own => "TCP (VLESS/Trojan)",
        ExitKind::OwnUdp => "UDP (Hysteria2)",
    }
}

/// Выставить один выход для всех селекторов через Clash API.
fn apply_selection(shared: &Shared, kind: ExitKind) -> Result<()> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(5)))
        .http_status_as_error(false)
        .build()
        .into();
    for group in SELECTORS {
        let resp = agent
            .put(format!("http://127.0.0.1:{PORT_CLASH}/proxies/{group}"))
            .header("Authorization", format!("Bearer {}", shared.secret))
            .content_type("application/json")
            .send(json!({ "name": kind.tag() }).to_string())?;
        let code = resp.status().as_u16();
        if code != 204 && code != 200 {
            bail!("clash API ответил {code} для {group}");
        }
    }
    Ok(())
}

/// Переключить селекторы на выход. Если он уже текущий — ничего не делает.
pub fn switch_to(shared: &Shared, kind: ExitKind) -> Result<()> {
    let _g = shared.switch_lock.lock().unwrap();
    let prev = shared.state.snapshot().current;
    if prev == Some(kind) && !shared.unconfirmed.load(Ordering::SeqCst) {
        return Ok(());
    }
    if let Err(e) = apply_selection(shared, kind) {
        shared.unconfirmed.store(true, Ordering::SeqCst);
        return Err(e);
    }
    shared.unconfirmed.store(false, Ordering::SeqCst);
    if prev == Some(kind) {
        return Ok(());
    }
    shared.state.update(|s| s.current = Some(kind));
    log(format!("выход переключён: {}", exit_name(kind)));
    shared.state.notify(Notice::ExitSwitched(kind));
    Ok(())
}

struct Counters {
    bad: [u32; 2],
    good: [u32; 2],
}

fn idx(k: ExitKind) -> usize {
    match k {
        ExitKind::Own => 0,
        ExitKind::OwnUdp => 1,
    }
}

/// Какой выход должен быть текущим. None — если не задан ни один сервер.
fn decide(
    setting: ExitSetting,
    has_own: bool,
    has_udp: bool,
    current: Option<ExitKind>,
    good_now: &dyn Fn(ExitKind) -> bool,
    c: &Counters,
) -> Option<ExitKind> {
    if !has_own && !has_udp {
        return None;
    }
    let avail: Vec<ExitKind> = match setting {
        ExitSetting::Own if has_own => {
            if has_udp {
                vec![ExitKind::Own, ExitKind::OwnUdp]
            } else {
                vec![ExitKind::Own]
            }
        }
        ExitSetting::OwnUdp if has_udp => {
            if has_own {
                vec![ExitKind::OwnUdp, ExitKind::Own]
            } else {
                vec![ExitKind::OwnUdp]
            }
        }
        _ => {
            let mut v = Vec::with_capacity(2);
            if has_udp {
                v.push(ExitKind::OwnUdp);
            }
            if has_own {
                v.push(ExitKind::Own);
            }
            v
        }
    };

    let cur = current.filter(|k| avail.contains(k)).unwrap_or(avail[0]);
    if c.bad[idx(cur)] >= 2
        && let Some(k) = avail.iter().copied().find(|&k| k != cur && good_now(k))
    {
        return Some(k);
    }
    if let Some(k) = avail
        .iter()
        .copied()
        .take_while(|&k| k != cur)
        .find(|&k| c.good[idx(k)] >= 2)
    {
        return Some(k);
    }
    Some(cur)
}

/// Если сменился физический адаптер — перегенерировать конфиг и перезапустить sing-box.
fn refresh_network(shared: &Shared) {
    let Ok(_serial) = shared.server_lock.try_lock() else {
        return;
    };
    let servers = shared.servers.lock().unwrap().clone();
    let own = crate::core::parse_stored(&servers);
    let udp = crate::core::parse_stored_udp(&servers);
    if own.is_none() && udp.is_none() {
        return;
    }
    let iface = shared.platform.physical_default_interface();
    if *shared.bound_iface.lock().unwrap() == iface {
        return;
    }
    let snap = shared.state.snapshot();
    let (main_port, antigravity_port, domains) = {
        let st = shared.settings.lock().unwrap();
        (st.main_port, st.antigravity_port, st.effective_domains())
    };
    let cfg = match singbox_config::build_for_paths(
        &Options {
            own: own.as_ref(),
            own_udp: udp.as_ref(),
            default_exit: snap.current,
            secret: &shared.secret,
            bind_interface: iface.as_deref(),
            main_port,
            antigravity_port,
            custom_domains: &domains,
        },
        &shared.paths,
    ) {
        Ok(c) => c,
        Err(e) => {
            log(format!("сеть: не удалось собрать конфиг: {e}"));
            return;
        }
    };
    if let Err(e) = singbox_config::write_and_check(&shared.paths, &cfg) {
        log(format!("сеть: новый конфиг не принят: {e}"));
        return;
    }
    *shared.bound_iface.lock().unwrap() = iface.clone();
    crate::core::log_iface(&iface);
    if let Some(sup) = shared.supervisor.get() {
        sup.restart();
    }
}

pub fn spawn(shared: Arc<Shared>) -> (Sender<Msg>, JoinHandle<()>) {
    let (tx, rx) = channel();
    let h = thread::spawn(move || run(&shared, rx));
    (tx, h)
}

fn run(shared: &Shared, rx: Receiver<Msg>) {
    let mut c = Counters { bad: [0; 2], good: [0; 2] };
    let mut last_text: [Option<String>; 2] = [None, None];
    let mut all_bad_cycles = 0u32;
    let mut all_bad_sent = false;

    loop {
        let snap_wait = shared.state.snapshot();
        let wait = if snap_wait.has_any() && snap_wait.singbox.ready {
            Duration::from_secs(shared.settings.lock().unwrap().check_interval_sec.max(5))
        } else {
            Duration::from_secs(1)
        };
        let mut reapply = false;
        match rx.recv_timeout(wait) {
            Err(RecvTimeoutError::Disconnected) | Ok(Msg::Stop) => return,
            Err(RecvTimeoutError::Timeout) | Ok(Msg::CheckNow) => {}
            Ok(Msg::ServerChanged) => {
                c = Counters { bad: [0; 2], good: [0; 2] };
                last_text = [None, None];
                all_bad_cycles = 0;
                all_bad_sent = false;
            }
            Ok(Msg::SingboxReady) => reapply = true,
        }

        let snap0 = shared.state.snapshot();
        if !snap0.has_any() {
            all_bad_cycles = 0;
            all_bad_sent = false;
            continue;
        }

        refresh_network(shared);

        if reapply {
            let _g = shared.switch_lock.lock().unwrap();
            if let Some(cur) = shared.state.snapshot().current {
                let mut ok = false;
                for _ in 0..5 {
                    if apply_selection(shared, cur).is_ok() {
                        ok = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                shared.unconfirmed.store(!ok, Ordering::SeqCst);
                if !ok {
                    log("не удалось выставить выбор выхода через clash API");
                }
            }
        }
        if !shared.state.snapshot().singbox.ready {
            continue;
        }

        {
            let _sp = shared.sysproxy_lock.lock().unwrap();
            if can_use_sysproxy(shared)
                && shared.settings.lock().unwrap().system_proxy
                && (reapply || !shared.platform.sysproxy_is_applied())
            {
                match shared.platform.sysproxy_apply(&shared.paths) {
                    Ok(()) => log(if reapply {
                        "системный прокси: включён"
                    } else {
                        "системный прокси: восстановлен"
                    }),
                    Err(e) => log(format!("системный прокси не применён: {e}")),
                }
            }
        }

        let cfg_gen = shared.config_gen.load(Ordering::SeqCst);
        let snap0 = shared.state.snapshot();
        let has_own = snap0.has_own();
        let has_udp = snap0.has_own_udp();
        let targets = shared.settings.lock().unwrap().check_targets.normalized();
        if !has_own && !has_udp {
            continue;
        }
        let (own, udp) = thread::scope(|s| {
            let w = has_own.then(|| s.spawn(|| check_exit(ExitKind::Own, targets)));
            let u = has_udp.then(|| s.spawn(|| check_exit(ExitKind::OwnUdp, targets)));
            (
                w.map(|h| h.join().unwrap()),
                u.map(|h| h.join().unwrap()),
            )
        });
        let now = chrono::Local::now();
        let mut applied = false;
        shared.state.update(|s| {
            if shared.config_gen.load(Ordering::SeqCst) != cfg_gen {
                return;
            }
            s.own_check = own;
            s.own_udp_check = udp;
            s.checked_at = Some(now);
            applied = true;
        });
        if !applied {
            continue;
        }

        let results: Vec<(ExitKind, ExitCheck)> = own
            .map(|o| (ExitKind::Own, o))
            .into_iter()
            .chain(udp.map(|o| (ExitKind::OwnUdp, o)))
            .collect();
        if results.is_empty() {
            continue;
        }
        for (k, r) in &results {
            let i = idx(*k);
            if r.good() {
                c.good[i] += 1;
                c.bad[i] = 0;
            } else {
                c.bad[i] += 1;
                c.good[i] = 0;
            }
            let text = check_text(r);
            if last_text[i].as_deref() != Some(&text) {
                log(format!("проверка {}: {text}", exit_name(*k)));
                last_text[i] = Some(text);
            }
        }

        if results.iter().all(|(_, r)| !r.good()) {
            all_bad_cycles += 1;
            if all_bad_cycles >= 2 && !all_bad_sent {
                all_bad_sent = true;
                log("все настроенные серверы не годны");
                shared.state.notify(Notice::AllBad);
            }
        } else {
            all_bad_cycles = 0;
            if all_bad_sent {
                all_bad_sent = false;
                log("связь через сервер восстановлена");
                shared.state.notify(Notice::Recovered);
            }
        }

        let snap = shared.state.snapshot();
        let good_now = |k: ExitKind| snap.check_of(k).is_some_and(|r| r.good());
        if let Some(target) =
            decide(snap.setting, snap.has_own(), snap.has_own_udp(), snap.current, &good_now, &c)
            && (snap.current != Some(target) || shared.unconfirmed.load(Ordering::SeqCst))
            && let Err(e) = switch_to(shared, target)
        {
            log(format!("не удалось переключить выход: {e}"));
        }
    }
}

#[cfg(test)]
mod decide_tests {
    use super::*;

    fn cc(own_bad: u32, own_good: u32, udp_bad: u32, udp_good: u32) -> Counters {
        Counters { bad: [own_bad, udp_bad], good: [own_good, udp_good] }
    }

    #[test]
    fn no_servers_returns_none() {
        let all_ok = |_: ExitKind| true;
        assert_eq!(decide(ExitSetting::Auto, false, false, None, &all_ok, &cc(0, 0, 0, 0)), None);
    }

    #[test]
    fn auto_prefers_udp_then_tcp_and_returns() {
        let all_ok = |_: ExitKind| true;
        let tcp_ok = |k: ExitKind| k == ExitKind::Own;
        let none_ok = |_: ExitKind| false;
        let s = ExitSetting::Auto;

        assert_eq!(decide(s, true, true, None, &all_ok, &cc(0, 0, 0, 0)), Some(ExitKind::OwnUdp));
        assert_eq!(decide(s, true, true, Some(ExitKind::OwnUdp), &tcp_ok, &cc(0, 1, 1, 0)), Some(ExitKind::OwnUdp));
        assert_eq!(decide(s, true, true, Some(ExitKind::OwnUdp), &tcp_ok, &cc(0, 1, 2, 0)), Some(ExitKind::Own));
        assert_eq!(decide(s, true, true, Some(ExitKind::OwnUdp), &none_ok, &cc(5, 0, 5, 0)), Some(ExitKind::OwnUdp));
        assert_eq!(decide(s, true, true, Some(ExitKind::Own), &all_ok, &cc(0, 3, 0, 1)), Some(ExitKind::Own));
        assert_eq!(decide(s, true, true, Some(ExitKind::Own), &all_ok, &cc(0, 3, 0, 2)), Some(ExitKind::OwnUdp));
        assert_eq!(decide(s, true, false, None, &all_ok, &cc(0, 0, 0, 0)), Some(ExitKind::Own));
    }

    #[test]
    fn explicit_udp_falls_back_to_primary() {
        let own_ok = |k: ExitKind| k == ExitKind::Own;
        let all_ok = |_: ExitKind| true;
        let s = ExitSetting::OwnUdp;
        assert_eq!(decide(s, true, true, Some(ExitKind::OwnUdp), &own_ok, &cc(0, 2, 2, 0)), Some(ExitKind::Own));
        assert_eq!(decide(s, true, true, Some(ExitKind::Own), &all_ok, &cc(0, 2, 0, 2)), Some(ExitKind::OwnUdp));
    }
}
