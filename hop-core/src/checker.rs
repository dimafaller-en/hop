//! Проверки выходов с замером задержки (мс), выбор выхода («Авто» / явный) и переключение через clash API.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use serde_json::json;

use crate::applog::log;
use crate::core::{Shared, can_use_sysproxy};
use crate::proxy_link::ProxyProto;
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
    /// Сменилась сеть или маршрут: пересчитать интерфейс/сигнатуру и ускорить проверку.
    NetworkChanged,
    /// Система проснулась после сна: проверить сеть и при сбое сбросить сокеты.
    Wake,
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

fn check_exit(port: u16, targets: CheckTargets) -> ExitCheck {
    let targets = targets.normalized();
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
        Verdict::Allows => "HTTP отвечает".into(),
        Verdict::Blocked => "HTTP 403".into(),
        Verdict::Error(c) => format!("HTTP {c}"),
        Verdict::NoConnection => "нет связи".into(),
    }
}

fn check_text(c: &ExitCheck) -> String {
    let mut parts = Vec::new();
    for (name, p) in [
        ("Anthropic", c.anthropic),
        ("OpenAI", c.openai),
    ] {
        if let Some(r) = p {
            parts.push(format!("{name}: {}", verdict_text(r.verdict)));
        }
    }
    if let Some(result) = c.antigravity {
        parts.push(format!(
            "Antigravity: {} (генерация не проверялась)",
            verdict_text(result.verdict)
        ));
    }
    parts.join(", ")
}

pub fn exit_name(k: ExitKind) -> &'static str {
    match k {
        ExitKind::Own => "TCP (VLESS/Trojan)",
        ExitKind::OwnUdp => "UDP (Hysteria2)",
        ExitKind::Fallback => "Резерв (TCP)",
        ExitKind::Proxy => "Прокси (VPN)",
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

#[derive(Default, Clone, Copy)]
struct Counters {
    bad: [u32; 4],
    good: [u32; 4],
}

fn idx(k: ExitKind) -> usize {
    match k {
        ExitKind::Own => 0,
        ExitKind::OwnUdp => 1,
        ExitKind::Proxy => 2,
        ExitKind::Fallback => 3,
    }
}

/// Какой выход должен быть текущим. None — если не задан ни один сервер.
fn decide(
    setting: ExitSetting,
    has_own: bool,
    has_udp: bool,
    has_proxy: bool,
    has_fallback: bool,
    current: Option<ExitKind>,
    good_now: &dyn Fn(ExitKind) -> bool,
    c: &Counters,
) -> Option<ExitKind> {
    if !has_own && !has_udp && !has_proxy {
        return None;
    }
    let order: &[ExitKind] = match setting {
        ExitSetting::Own if has_own => &[ExitKind::Own, ExitKind::OwnUdp, ExitKind::Proxy],
        ExitSetting::OwnUdp if has_udp => &[ExitKind::OwnUdp, ExitKind::Own, ExitKind::Proxy],
        ExitSetting::Proxy if has_proxy => &[ExitKind::Proxy, ExitKind::OwnUdp, ExitKind::Own],
        ExitSetting::Auto if has_fallback => &[
            ExitKind::OwnUdp, ExitKind::Own, ExitKind::Fallback, ExitKind::Proxy,
        ],
        _ => &[ExitKind::OwnUdp, ExitKind::Own, ExitKind::Proxy],
    };
    let has = |k: ExitKind| match k {
        ExitKind::Own => has_own,
        ExitKind::OwnUdp => has_udp,
        ExitKind::Proxy => has_proxy,
        ExitKind::Fallback => has_fallback,
    };
    let avail: Vec<ExitKind> = order.iter().copied().filter(|&k| has(k)).collect();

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

// При пробуждении Windows на несколько секунд теряет маршрут по умолчанию.
// Сохраняем работающий DNS, пока Wi-Fi получает адрес, но ограничиваем ожидание.
#[derive(Default)]
struct InterfaceGrace(Option<Instant>);

impl InterfaceGrace {
    fn waiting(&mut self, missing: bool, now: Instant) -> bool {
        if !missing {
            self.0 = None;
            return false;
        }
        now.duration_since(*self.0.get_or_insert(now)) < Duration::from_secs(6)
    }
}

fn recovery_hosts(all_google: bool, antigravity_magicdns: bool) -> Vec<&'static str> {
    let mut names = singbox_config::ANTIGRAVITY_API.to_vec();
    names.extend_from_slice(singbox_config::GOOGLE_ACCOUNT_HOSTS);
    if all_google || antigravity_magicdns {
        names.push(singbox_config::GOOGLE_USERINFO);
    }
    if antigravity_magicdns {
        names.extend_from_slice(singbox_config::GEMINI_WEB);
    }
    if all_google {
        names.push("play.googleapis.com");
    }
    names
}

/// Если сменился физический адаптер или сигнатура сети — перегенерировать конфиг и перезапустить sing-box.
/// Возвращает `true`, если `sing-box` был перезапущен.
fn refresh_network(shared: &Shared, network: (Option<String>, Option<String>)) -> bool {
    let Ok(_serial) = shared.server_lock.try_lock() else {
        return false;
    };
    let servers = shared.servers.lock().unwrap().clone();
    let own = crate::core::parse_stored(&servers);
    let udp = crate::core::parse_stored_udp(&servers);
    let proxy = crate::core::parse_stored_proxy(&servers);
    if own.is_none() && udp.is_none() && proxy.is_none() {
        return false;
    }
    let (iface, net_sig) = network;
    let iface_changed = *shared.bound_iface.lock().unwrap() != iface;
    let sig_changed = *shared.bound_net_sig.lock().unwrap() != net_sig;
    if !iface_changed && !sig_changed {
        return false;
    }
    let snap = shared.state.snapshot();
    let st = shared.settings.lock().unwrap().clone();
    let domains = st.effective_domains();
    let dns_in = shared.dns_in_up.load(Ordering::SeqCst);
    let dns_redirect = dns_in && shared.sni_up.load(Ordering::SeqCst);
    let ads_opt = if dns_in {
        crate::ads::current(&shared.paths, &st)
    } else {
        None
    };
    let proxy_chk_port = shared.proxy_check_port.load(Ordering::SeqCst);
    let cfg = match singbox_config::build_for_paths(
        &Options {
            own: own.as_ref(),
            own_udp: udp.as_ref(),
            fallback: crate::core::parse_fallback(&servers).as_ref(),
            proxy: proxy.as_ref(),
            proxy_check_port: Some(proxy_chk_port),
            default_exit: snap.current,
            secret: &shared.secret,
            bind_interface: iface.as_deref(),
            main_port: st.main_port,
            antigravity_port: st.antigravity_port,
            custom_domains: &domains,
            proxy_all_google: st.proxy_all_google,
            antigravity_magicdns: st.antigravity_magicdns,
            ads: ads_opt.as_ref().map(|(p, a)| (p.as_str(), a.as_slice())),
            dns_in,
            dns_redirect,
            dns_server: st.dns_server.as_deref(),
            dns_bootstrap: st.dns_bootstrap.as_deref(),
        },
        &shared.paths,
    ) {
        Ok(c) => c,
        Err(e) => {
            log(format!("сеть: не удалось собрать конфиг: {e}"));
            return false;
        }
    };
    if let Err(e) = singbox_config::write_and_check(&shared.paths, &cfg) {
        log(format!("сеть: новый конфиг не принят: {e}"));
        return false;
    }
    *shared.bound_iface.lock().unwrap() = iface.clone();
    *shared.bound_net_sig.lock().unwrap() = net_sig;
    if iface_changed {
        crate::core::log_iface(&iface);
    } else {
        log("сеть: сигнатура маршрута изменилась, конфиг обновлён");
    }
    if snap.singbox.ready
        && let Some(sup) = shared.supervisor.get()
    {
        sup.restart();
        return true;
    }
    false
}

/// Если внешний прокси сохранён с `ProxyProto::Auto`, попробовать определить протокол при доступности порта.
fn maybe_upgrade_auto_proxy(shared: &Shared) {
    let Ok(_serial) = shared.server_lock.try_lock() else {
        return;
    };
    let mut servers = shared.servers.lock().unwrap().clone();
    let Some(mut proxy) = crate::core::parse_stored_proxy(&servers) else {
        return;
    };
    if proxy.proto != ProxyProto::Auto {
        return;
    }
    let Some((proto, _needs_auth)) =
        crate::proxy_link::probe_port_protocol(&proxy.host, proxy.port)
    else {
        return;
    };
    if proto == ProxyProto::Auto {
        return;
    }
    proxy.proto = proto;
    if let Some(ref mut entry) = servers.proxy {
        entry.link = proxy.normalized_link();
    }
    if let Err(e) = servers.save(&shared.paths.servers()) {
        log(format!("прокси: не удалось сохранить определённый протокол: {e}"));
        return;
    }
    *shared.servers.lock().unwrap() = servers;
    if let Err(e) = crate::core::apply_config_locked(shared) {
        log(format!("прокси: не удалось применить определённый протокол: {e}"));
    } else {
        log(format!("прокси: автоопределён протокол {:?}", proto));
    }
}

pub fn spawn(shared: Arc<Shared>) -> (Sender<Msg>, JoinHandle<()>) {
    let (tx, rx) = channel();
    let h = thread::spawn(move || run(&shared, rx));
    (tx, h)
}

fn run(shared: &Shared, rx: Receiver<Msg>) {
    let mut c = Counters::default();
    let mut last_text: [Option<String>; 4] = Default::default();
    let mut all_bad_cycles = 0u32;
    let mut all_bad_sent = false;
    let mut override_wait: Option<Duration> = None;
    let mut fast_confirm_once = false;
    let mut grace = InterfaceGrace::default();
    let mut recovering = false;
    let mut reapply = false;
    let mut wake_pending_restart = false;

    loop {
        let snap_wait = shared.state.snapshot();
        let wait = if snap_wait.has_any() && snap_wait.singbox.ready {
            override_wait.take().unwrap_or_else(|| {
                Duration::from_secs(shared.settings.lock().unwrap().check_interval_sec.max(5))
            })
        } else {
            override_wait = None;
            Duration::from_secs(1)
        };

        let mut saw_server_changed = false;
        let mut saw_net_change = false;
        let mut saw_wake = false;

        let handle_msg = |msg: Msg,
                          reapply: &mut bool,
                          saw_server_changed: &mut bool,
                          saw_net_change: &mut bool,
                          saw_wake: &mut bool|
         -> bool {
            match msg {
                Msg::Stop => return false,
                Msg::CheckNow => {}
                Msg::ServerChanged => *saw_server_changed = true,
                Msg::SingboxReady => *reapply = true,
                Msg::NetworkChanged => *saw_net_change = true,
                Msg::Wake => *saw_wake = true,
            }
            true
        };

        match rx.recv_timeout(wait) {
            Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {}
            Ok(msg) => {
                if !handle_msg(
                    msg,
                    &mut reapply,
                    &mut saw_server_changed,
                    &mut saw_net_change,
                    &mut saw_wake,
                ) {
                    return;
                }
                loop {
                    match rx.try_recv() {
                        Ok(next) => {
                            if !handle_msg(
                                next,
                                &mut reapply,
                                &mut saw_server_changed,
                                &mut saw_net_change,
                                &mut saw_wake,
                            ) {
                                return;
                            }
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => return,
                    }
                }
            }
        }

        if saw_server_changed {
            c = Counters::default();
            last_text = Default::default();
            all_bad_cycles = 0;
            all_bad_sent = false;
            fast_confirm_once = false;
            recovering = false;
            grace = InterfaceGrace::default();
            wake_pending_restart = false;
        }
        if saw_net_change || saw_wake {
            shared.net_gen.fetch_add(1, Ordering::SeqCst);
            c = Counters::default();
            last_text = Default::default();
            all_bad_cycles = 0;
            all_bad_sent = false;
            fast_confirm_once = true;
            recovering = true;
            if saw_wake {
                wake_pending_restart = true;
            }
        }

        let snap0 = shared.state.snapshot();
        if !snap0.has_any() {
            all_bad_cycles = 0;
            all_bad_sent = false;
            recovering = false;
            grace = InterfaceGrace::default();
            reapply = false;
            wake_pending_restart = false;
            continue;
        }

        let network = shared.platform.network_snapshot();
        // Проверяем до перезаписи конфига. Даже плановая проверка может опередить
        // уведомление Windows о смене маршрута.
        let missing = network.0.is_none()
            && (recovering || shared.bound_iface.lock().unwrap().is_some());
        if grace.waiting(missing, Instant::now()) {
            recovering = true;
            override_wait = Some(Duration::from_secs(2));
            continue;
        }
        if refresh_network(shared, network) {
            wake_pending_restart = false;
            // Новые порты и DNS ещё не готовы. Продолжим по SingboxReady.
            reapply = false;
            continue;
        }
        if !shared.state.snapshot().singbox.ready {
            continue;
        }
        if (reapply || wake_pending_restart)
            && shared.dns_in_up.load(Ordering::SeqCst)
            && shared.sni_up.load(Ordering::SeqCst)
        {
            let hosts = recovery_hosts(
                shared.proxy_all_google.load(Ordering::SeqCst),
                shared.antigravity_magicdns.load(Ordering::SeqCst),
            );
            shared.platform.invalidate_dns_entries(&hosts);
        }
        recovering = false;

        if reapply {
            shared.net_gen.fetch_add(1, Ordering::SeqCst);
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

        reapply = false;
        let cfg_gen = shared.config_gen.load(Ordering::SeqCst);
        let net_gen = shared.net_gen.load(Ordering::SeqCst);
        let snap0 = shared.state.snapshot();
        let has_own = snap0.has_own();
        let has_udp = snap0.has_own_udp();
        let has_proxy = snap0.has_proxy();
        let targets = shared.settings.lock().unwrap().check_targets.normalized();
        if !has_own && !has_udp && !has_proxy {
            continue;
        }
        let proxy_chk_port = shared.proxy_check_port.load(Ordering::SeqCst);
        let has_fallback = snap0.setting == ExitSetting::Auto && snap0.fallback_name.is_some();
        let (own, udp, proxy, fallback) = thread::scope(|s| {
            let f = has_fallback.then(|| s.spawn(|| check_exit(ExitKind::Fallback.check_port(), targets)));
            let w = has_own.then(|| s.spawn(|| check_exit(ExitKind::Own.check_port(), targets)));
            let u = has_udp.then(|| s.spawn(|| check_exit(ExitKind::OwnUdp.check_port(), targets)));
            let p = has_proxy.then(|| s.spawn(|| check_exit(proxy_chk_port, targets)));
            (
                w.map(|h| h.join().unwrap()),
                u.map(|h| h.join().unwrap()),
                p.map(|h| h.join().unwrap()),
                f.map(|h| h.join().unwrap()),
            )
        });
        let now = chrono::Local::now();
        let mut applied = false;
        shared.state.update(|s| {
            if shared.config_gen.load(Ordering::SeqCst) != cfg_gen
                || shared.net_gen.load(Ordering::SeqCst) != net_gen
            {
                return;
            }
            s.own_check = own;
            s.own_udp_check = udp;
            s.proxy_check = proxy;
            s.fallback_check = fallback;
            s.checked_at = Some(now);
            applied = true;
        });
        if !applied {
            continue;
        }

        if let Some(p_res) = proxy
            && !p_res.good()
        {
            maybe_upgrade_auto_proxy(shared);
        }

        let results: Vec<(ExitKind, ExitCheck)> = own
            .map(|o| (ExitKind::Own, o))
            .into_iter()
            .chain(udp.map(|o| (ExitKind::OwnUdp, o)))
            .chain(fallback.map(|o| (ExitKind::Fallback, o)))
            .chain(proxy.map(|o| (ExitKind::Proxy, o)))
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

        if wake_pending_restart {
            wake_pending_restart = false;
            if let Some(cur) = snap.current
                && !good_now(cur)
                && let Some(sup) = shared.supervisor.get()
            {
                log("пробуждение: активный выход не отвечает, перезапускаю sing-box");
                sup.restart();
            }
        }

        if fast_confirm_once || has_fallback || (has_own && has_udp) {
            fast_confirm_once = false;
            let configured_count =
                usize::from(has_own) + usize::from(has_udp) + usize::from(has_proxy) + usize::from(has_fallback);
            if configured_count > 1
                && let Some(cur) = snap.current
                && c.bad[idx(cur)] == 1
            {
                override_wait = Some(Duration::from_secs(3));
            }
        }

        if let Some(target) = decide(
            snap.setting,
            snap.has_own(),
            snap.has_own_udp(),
            snap.has_proxy(),
            has_fallback,
            snap.current,
            &good_now,
            &c,
        ) && (snap.current != Some(target) || shared.unconfirmed.load(Ordering::SeqCst))
            && let Err(e) = switch_to(shared, target)
        {
            log(format!("не удалось переключить выход: {e}"));
        }
    }
}

#[cfg(test)]
mod decide_tests {
    use super::*;

    #[test]
    fn transient_wifi_gap_keeps_dns_running_until_route_returns() {
        let start = Instant::now();
        let mut grace = InterfaceGrace::default();
        assert!(grace.waiting(true, start));
        assert!(grace.waiting(true, start + Duration::from_secs(4)));
        assert!(!grace.waiting(false, start + Duration::from_secs(5)));
        assert!(grace.waiting(true, start + Duration::from_secs(7)));
        assert!(!grace.waiting(true, start + Duration::from_secs(13)));
        assert!(!grace.waiting(true, start + Duration::from_secs(14)));
    }

    #[test]
    fn recovery_only_invalidates_routed_antigravity_hosts() {
        let basic = recovery_hosts(false, false);
        for host in [
            "daily-cloudcode-pa.googleapis.com",
            "oauth2.googleapis.com",
            "jetski-webchannel.googleapis.com",
            "aicode.googleapis.com",
        ] {
            assert!(basic.contains(&host));
        }
        for host in ["www.googleapis.com", "play.googleapis.com"] {
            assert!(!basic.contains(&host));
            assert!(recovery_hosts(true, false).contains(&host));
        }
        assert!(recovery_hosts(false, true).contains(&singbox_config::GOOGLE_USERINFO));
        assert!(!recovery_hosts(false, true).contains(&"play.googleapis.com"));
        assert!(!recovery_hosts(true, false).contains(&"mail.google.com"));
    }

    fn cc(
        own_bad: u32,
        own_good: u32,
        udp_bad: u32,
        udp_good: u32,
        proxy_bad: u32,
        proxy_good: u32,
    ) -> Counters {
        Counters {
            bad: [own_bad, udp_bad, proxy_bad, 0],
            good: [own_good, udp_good, proxy_good, 0],
        }
    }

    #[test]
    fn reserve_bypasses_failed_relays_only_in_auto_and_returns_after_two_successes() {
        use ExitKind::*;
        let choose = |setting, current, counts: Counters| {
            decide(setting, true, true, true, true, Some(current),
                   &|k| counts.good[idx(k)] > 0, &counts)
        };
        let mut c = cc(1, 0, 1, 0, 0, 1);
        c.good[idx(Fallback)] = 1;
        assert_eq!(choose(ExitSetting::Auto, OwnUdp, c), Some(OwnUdp));
        c.bad[idx(OwnUdp)] = 2;
        assert_eq!(choose(ExitSetting::Auto, OwnUdp, c), Some(Fallback));
        assert_eq!(choose(ExitSetting::OwnUdp, OwnUdp, c), Some(Proxy));
        c.good[idx(Own)] = 1;
        c.bad[idx(Own)] = 0;
        assert_eq!(choose(ExitSetting::Auto, OwnUdp, c), Some(Own));
        assert_eq!(choose(ExitSetting::Auto, Fallback, c), Some(Fallback));
        c.good[idx(Own)] = 2;
        assert_eq!(choose(ExitSetting::Auto, Fallback, c), Some(Own));
        c.good[idx(Own)] = 0;
        c.good[idx(Fallback)] = 0;
        assert_eq!(choose(ExitSetting::Auto, OwnUdp, c), Some(Proxy));
        c.bad[idx(Fallback)] = 2;
        assert_eq!(choose(ExitSetting::Auto, Fallback, c), Some(Proxy));
    }

    #[test]
    fn no_servers_returns_none() {
        let all_ok = |_: ExitKind| true;
        assert_eq!(
            decide(
                ExitSetting::Auto,
                false,
                false,
                false,
                false,
                None,
                &all_ok,
                &cc(0, 0, 0, 0, 0, 0)
            ),
            None
        );
    }

    #[test]
    fn auto_prefers_udp_then_tcp_then_proxy_and_returns() {
        let all_ok = |_: ExitKind| true;
        let tcp_ok = |k: ExitKind| k == ExitKind::Own;
        let proxy_ok = |k: ExitKind| k == ExitKind::Proxy;
        let none_ok = |_: ExitKind| false;
        let s = ExitSetting::Auto;

        assert_eq!(
            decide(s, true, true, true, false, None, &all_ok, &cc(0, 0, 0, 0, 0, 0)),
            Some(ExitKind::OwnUdp)
        );
        assert_eq!(
            decide(
                s,
                true,
                true,
                true,
                false,
                Some(ExitKind::OwnUdp),
                &tcp_ok,
                &cc(0, 1, 1, 0, 0, 1)
            ),
            Some(ExitKind::OwnUdp)
        );
        assert_eq!(
            decide(
                s,
                true,
                true,
                true,
                false,
                Some(ExitKind::OwnUdp),
                &tcp_ok,
                &cc(0, 1, 2, 0, 0, 1)
            ),
            Some(ExitKind::Own)
        );
        assert_eq!(
            decide(
                s,
                true,
                true,
                true,
                false,
                Some(ExitKind::OwnUdp),
                &proxy_ok,
                &cc(2, 0, 2, 0, 0, 1)
            ),
            Some(ExitKind::Proxy)
        );
        assert_eq!(
            decide(
                s,
                true,
                true,
                true,
                false,
                Some(ExitKind::OwnUdp),
                &none_ok,
                &cc(5, 0, 5, 0, 5, 0)
            ),
            Some(ExitKind::OwnUdp)
        );
        assert_eq!(
            decide(
                s,
                true,
                true,
                true,
                false,
                Some(ExitKind::Own),
                &all_ok,
                &cc(0, 3, 0, 1, 0, 1)
            ),
            Some(ExitKind::Own)
        );
        assert_eq!(
            decide(
                s,
                true,
                true,
                true,
                false,
                Some(ExitKind::Own),
                &all_ok,
                &cc(0, 3, 0, 2, 0, 1)
            ),
            Some(ExitKind::OwnUdp)
        );
        assert_eq!(
            decide(
                s,
                false,
                false,
                true,
                false,
                None,
                &all_ok,
                &cc(0, 0, 0, 0, 0, 0)
            ),
            Some(ExitKind::Proxy)
        );
    }

    #[test]
    fn explicit_udp_and_proxy_fall_back_and_return() {
        let own_ok = |k: ExitKind| k == ExitKind::Own;
        let all_ok = |_: ExitKind| true;
        assert_eq!(
            decide(
                ExitSetting::OwnUdp,
                true,
                true,
                false,
                false,
                Some(ExitKind::OwnUdp),
                &own_ok,
                &cc(0, 2, 2, 0, 0, 0)
            ),
            Some(ExitKind::Own)
        );
        assert_eq!(
            decide(
                ExitSetting::OwnUdp,
                true,
                true,
                false,
                false,
                Some(ExitKind::Own),
                &all_ok,
                &cc(0, 2, 0, 2, 0, 0)
            ),
            Some(ExitKind::OwnUdp)
        );
        assert_eq!(
            decide(
                ExitSetting::Proxy,
                true,
                false,
                true,
                false,
                Some(ExitKind::Proxy),
                &own_ok,
                &cc(0, 1, 0, 0, 2, 0)
            ),
            Some(ExitKind::Own)
        );
        assert_eq!(
            decide(
                ExitSetting::Proxy,
                true,
                true,
                true,
                false,
                Some(ExitKind::Own),
                &all_ok,
                &cc(0, 2, 0, 2, 0, 2)
            ),
            Some(ExitKind::Proxy)
        );
    }
}
