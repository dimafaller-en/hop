//! Собственная группа Google не зависит от выбора выхода для остального трафика.
use std::io::Read;
use std::sync::{Arc, atomic::Ordering, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use ureq::{Agent, Proxy, ProxyProtocol};

use crate::applog::log;
use crate::core::Shared;
use crate::singbox_config::{MAGIC_SELECTOR, PORT_CLASH};
use crate::state::ExitKind;

const UDP: ExitKind = ExitKind::OwnUdp;
const TCP: ExitKind = ExitKind::Own;
const NORMAL: Duration = Duration::from_secs(30);
const CONFIRM: Duration = Duration::from_secs(3);
const DNS_QUERY: &[u8] = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x06aicode\x0agoogleapis\x03com\0\0\x01\0\x01";

fn dns_answer(bytes: &[u8]) -> bool {
    bytes.len() > DNS_QUERY.len()
        && bytes[0..2] == [0, 0] && bytes[2] & 0x82 == 0x80 && bytes[3] & 15 == 0
        && bytes[4..6] == [0, 1] && bytes[6..8] != [0, 0]
        && bytes[12..DNS_QUERY.len()] == DNS_QUERY[12..]
}

// Запрос к настоящему DoH по каждому независимому входу. Не зависит от общего
// прокси, текущего выбора magic-auto и кэша DNS клиента sing-box.
fn probe(kind: ExitKind) -> bool {
    let run = || -> Result<bool> {
        let proxy = Proxy::builder(ProxyProtocol::Http).host("127.0.0.1")
            .port(kind.check_port()).resolve_target(false).build()?;
        let client: Agent = Agent::config_builder()
            .proxy(Some(proxy)).https_only(true).max_redirects(0)
            .timeout_global(Some(Duration::from_secs(6))).build().into();
        let mut r = client.post("https://dns.magicdns.ru/dns-query")
            .header("Accept", "application/dns-message")
            .content_type("application/dns-message").send(DNS_QUERY)?;
        if r.status().as_u16() != 200 { return Ok(false); }
        let mut bytes = Vec::new();
        r.body_mut().as_reader().take(4096).read_to_end(&mut bytes)?;
        Ok(dns_answer(&bytes))
    };
    run().unwrap_or(false)
}

fn controller() -> Agent {
    Agent::config_builder().proxy(None).max_redirects(0)
        .timeout_global(Some(Duration::from_secs(2))).build().into()
}

fn current(client: &Agent, secret: &str) -> Result<ExitKind> {
    let mut r = client.get(format!("http://127.0.0.1:{PORT_CLASH}/proxies/{MAGIC_SELECTOR}"))
        .header("Authorization", format!("Bearer {secret}")).call()?;
    let v: Value = serde_json::from_reader(r.body_mut().as_reader().take(16384))?;
    match v["now"].as_str() {
        Some("own-udp") => Ok(UDP),
        Some("own") => Ok(TCP),
        _ => bail!("неизвестный маршрут Google"),
    }
}

fn select(client: &Agent, secret: &str, kind: ExitKind) -> Result<()> {
    ensure!(matches!(kind, UDP | TCP), "посторонний выход Google");
    client.put(format!("http://127.0.0.1:{PORT_CLASH}/proxies/{MAGIC_SELECTOR}"))
        .header("Authorization", format!("Bearer {secret}"))
        .content_type("application/json").send(json!({"name":kind.tag()}).to_string())?;
    ensure!(current(client, secret)? == kind, "смена маршрута не подтверждена");
    Ok(())
}

#[derive(Default)]
struct Policy {
    active: Option<ExitKind>,
    bad: u8,
    udp_good: u8,
}

impl Policy {
    fn record(&mut self, active: ExitKind, udp: bool, tcp: bool) -> Option<ExitKind> {
        if self.active != Some(active) {
            *self = Self { active: Some(active), ..Self::default() };
        }
        let good = if active == UDP { udp } else { tcp };
        self.bad = if good { 0 } else { self.bad.saturating_add(1) };
        self.udp_good = if udp { self.udp_good.saturating_add(1) } else { 0 };
        if active == UDP && self.bad >= 2 && tcp {
            Some(TCP)
        } else if active == TCP && udp && (self.bad >= 2 || self.udp_good >= 2) {
            Some(UDP)
        } else {
            None
        }
    }

    fn confirm(&self) -> bool {
        self.bad == 1 || (self.active == Some(TCP) && self.udp_good == 1)
    }
}

pub(crate) struct Worker(mpsc::Sender<()>, thread::JoinHandle<()>);

impl Worker {
    pub(crate) fn start(shared: Arc<Shared>) -> Self {
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut next = Instant::now();
            let mut epoch = None;
            let mut policy = Policy::default();
            let mut previous = None;
            let mut api_error = false;
            let client = controller();
            while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(1)) {
                let generation = || (shared.config_gen.load(Ordering::SeqCst), shared.net_gen.load(Ordering::SeqCst));
                let key = generation();
                if !shared.antigravity_magicdns.load(Ordering::SeqCst) || !shared.state.snapshot().singbox.ready {
                    epoch = None;
                    continue;
                }
                if epoch != Some(key) {
                    policy = Policy::default();
                    epoch = Some(key);
                    previous = None;
                } else if Instant::now() < next { continue; }
                let snap = shared.state.snapshot();
                let (udp, tcp) = thread::scope(|s| {
                    let u = s.spawn(|| snap.has_own_udp() && probe(UDP));
                    let t = snap.has_own() && probe(TCP);
                    (u.join().unwrap_or(false), t)
                });
                if rx.try_recv() != Err(mpsc::TryRecvError::Empty) { break; }
                let _guard = shared.server_lock.lock().unwrap();
                if key != generation() || !shared.state.snapshot().singbox.ready
                    || !shared.antigravity_magicdns.load(Ordering::SeqCst) { continue; }
                let result = (|| -> Result<()> {
                    let active = current(&client, &shared.secret)?;
                    if previous != Some((udp, tcp)) {
                        let label = |present: bool, ok: bool| if !present { "не задан" } else if ok { "отвечает" } else { "нет связи" };
                        log(format!("MagicDNS через ретранслятор: UDP {}, TCP {}",
                            label(snap.has_own_udp(), udp), label(snap.has_own(), tcp)));
                        previous = Some((udp, tcp));
                    }
                    if let Some(target) = policy.record(active, udp, tcp) {
                        select(&client, &shared.secret, target)?;
                        log(format!("Google и MagicDNS: {} → {}", active.tag(), target.tag()));
                    }
                    Ok(())
                })();
                if result.is_err() && !api_error { log("MagicDNS: не удалось подтвердить выход через sing-box"); }
                api_error = result.is_err();
                next = Instant::now() + if api_error || policy.confirm() { CONFIRM } else { NORMAL };
            }
        });
        Self(tx, handle)
    }

    pub(crate) fn stop(self) {
        let _ = self.0.send(());
        let _ = self.1.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_recovers_only_after_two_successes() {
        let mut p = Policy::default();
        assert_eq!(p.record(UDP, false, true), None);
        assert!(p.confirm());
        assert_eq!(p.record(UDP, false, true), Some(TCP));
        assert_eq!(p.record(TCP, true, true), None);
        assert!(p.confirm());
        assert_eq!(p.record(TCP, false, true), None);
        assert_eq!(p.record(TCP, true, true), None);
        assert_eq!(p.record(TCP, true, true), Some(UDP));
    }

    #[test]
    fn no_other_exit_if_both_relays_fail() {
        for active in [UDP, TCP] {
            let mut p = Policy::default();
            for _ in 0..4 { assert_eq!(p.record(active, false, false), None); }
            assert_eq!(p.record(active, active == TCP, active == UDP),
                Some(if active == TCP { UDP } else { TCP }));
        }
        assert!(select(&controller(), "", ExitKind::Proxy).is_err());
        assert!(select(&controller(), "", ExitKind::Fallback).is_err());
    }

    #[test]
    fn rejects_non_answers_and_wrong_questions() {
        assert!(!dns_answer(b"OK"));
        let mut answer = DNS_QUERY.to_vec();
        answer.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x0f\0\x04\xc0\0\x02\x01");
        answer[2] |= 128;
        answer[7] = 1;
        assert!(dns_answer(&answer));
        answer[3] = 2;
        assert!(!dns_answer(&answer));
        answer[3] = 0;
        answer[14] = b'x';
        assert!(!dns_answer(&answer));
    }
}
