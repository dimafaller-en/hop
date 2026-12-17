//! История доступности хранится локально. Ключи не содержат URL, имён или паролей.
use super::*;
use crate::core::Shared;
use crate::settings::SmartDns;
use crate::singbox_config::PORT_CLASH;
use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use ureq::{Agent, Proxy};

const URLS: [&str; 3] = [
    "https://api.anthropic.com/v1/messages",
    "https://api.openai.com/v1/models",
    "https://cloudcode-pa.googleapis.com/",
];
const DAY: i64 = 86_400;
const HOUR: i64 = 3_600;
const MAX_SAMPLES: usize = 1440;
type Latency = Option<u32>;

#[derive(Default, Serialize, Deserialize)]
pub(super) struct History {
    selected: [Option<String>; 3],
    samples: BTreeMap<String, [VecDeque<(i64, Latency)>; 3]>,
}

impl History {
    pub(super) fn load(paths: &CorePaths) -> Self {
        fs::read(paths.config().join("subscription-stats.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }

    pub(super) fn current(&self, sub: &Subscription, group: usize) -> Option<usize> {
        let id = self.selected[group].as_ref()?;
        sub.links.iter().position(|link| &key(link) == id)
    }

    fn update(&mut self, sub: &Subscription, now: i64, results: &[(usize, usize, Latency)]) {
        let ids: Vec<_> = sub.links.iter().map(|s| key(s)).collect();
        self.samples.retain(|id, groups| {
            for list in groups {
                list.retain(|(t, _)| (now - DAY..=now).contains(t));
            }
            ids.contains(id)
        });
        for &(index, group, latency) in results {
            let list = &mut self.samples.entry(ids[index].clone()).or_default()[group];
            list.push_back((now, latency));
            while list.len() > MAX_SAMPLES {
                list.pop_front();
            }
        }
    }

    fn stats(&self, id: &str, group: usize, since: i64) -> (usize, usize, u32) {
        let Some(all) = self.samples.get(id) else {
            return (0, 0, 0);
        };
        let (mut total, mut ok, mut sum) = (0, 0, 0u64);
        for &(t, value) in &all[group] {
            if t < since {
                continue;
            }
            total += 1;
            if let Some(ms) = value {
                ok += 1;
                sum += u64::from(ms);
            }
        }
        (ok, total, (sum / ok.max(1) as u64) as u32)
    }

    fn choose(&self, sub: &Subscription, group: usize, now: i64) -> Option<usize> {
        let mode = sub.choices.modes()[group];
        if mode == "off" {
            return None;
        }
        if let Some(fixed) = pin(mode) {
            return Some(fixed);
        }
        if let Some(index) = self.current(sub, group) {
            let id = key(&sub.links[index]);
            if let Some(samples) = self.samples.get(&id) {
                let mut recent = samples[group]
                    .iter()
                    .rev()
                    .filter(|(t, _)| *t >= now - HOUR);
                if let Some((_, last)) = recent.next()
                    && (last.is_some() || recent.next().is_some_and(|(_, v)| v.is_some()))
                {
                    return Some(index);
                }
            }
        }
        // Доступность важнее задержки. Первая неудача не меняет рабочий IP.
        sub.links
            .iter()
            .enumerate()
            .filter_map(|(i, link)| {
                let id = key(link);
                let list = &self.samples.get(&id)?[group];
                let (time, latest) = list.back()?;
                if *time != now || latest.is_none() {
                    return None;
                }
                let (ok, n, ms) = self.stats(&id, group, now - HOUR);
                let (ok24, n24, _) = self.stats(&id, group, now - DAY);
                Some((
                    (n - ok) * 1000 / n.max(1),
                    (n24 - ok24) * 1000 / n24.max(1),
                    ms,
                    i,
                ))
            })
            .min()
            .map(|(_, _, _, i)| i)
    }

    fn report(&self, sub: &Subscription, smart: &SmartDns) -> String {
        if sub.links.is_empty() {
            return "Импортируйте ссылку HTTPS или список серверов доверенного провайдера.".into();
        }
        let now = chrono::Utc::now().timestamp();
        let mut lines = Vec::new();
        for (g, mode) in sub.choices.modes().iter().enumerate() {
            let title = if overridden(smart, g) {
                "Smart DNS имеет приоритет".into()
            } else if *mode == "off" {
                "обычный маршрут Hop".into()
            } else if let Some(i) = pin(mode) {
                format!("вручную, сервер №{}", i + 1)
            } else {
                self.current(sub, g).map_or_else(
                    || "автовыбор, идёт проверка".into(),
                    |i| format!("автовыбор, сервер №{}", i + 1),
                )
            };
            lines.push(format!("{} — {title}", LABELS[g]));
        }
        if !sub.choices.active() {
            lines.push("\nДля проверки выберите подписку хотя бы для одного сервиса.".into());
        } else {
            lines.push("\nУспешные проверки за час и сутки, среднее время за час".into());
            for (i, link) in sub.links.iter().enumerate() {
                lines.push(source::label(link, i + 1));
                let id = key(link);
                for (g, mode) in sub.choices.modes().iter().enumerate() {
                    if *mode == "off" || overridden(smart, g) {
                        continue;
                    }
                    let (ok, n, ms) = self.stats(&id, g, now - HOUR);
                    let (ok24, n24, _) = self.stats(&id, g, now - DAY);
                    let last = self
                        .samples
                        .get(&id)
                        .and_then(|all| all[g].back())
                        .filter(|(t, _)| *t >= now - HOUR);
                    let state = match last {
                        Some((_, Some(_))) => "доступен",
                        Some((_, None)) => "нет связи",
                        _ => "нет свежих данных",
                    };
                    let avg = if ok > 0 {
                        format!("{ms} мс")
                    } else {
                        "—".into()
                    };
                    lines.push(format!(
                        "  {} — {state} · {ok}/{n} · {ok24}/{n24} · {avg}",
                        LABELS[g]
                    ));
                }
            }
        }
        lines.join("\n")
    }
}

fn overridden(smart: &SmartDns, group: usize) -> bool {
    smart.enabled && [smart.claude, smart.openai, smart.google][group]
}

fn test_server(port: u16, password: &str, group: usize) -> Latency {
    let proxy = Proxy::new(&format!("http://hop:{password}@127.0.0.1:{port}")).ok()?;
    let agent: Agent = Agent::config_builder()
        .proxy(Some(proxy))
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .into();
    let t = Instant::now();
    let status = agent.get(URLS[group]).call().ok()?.status().as_u16();
    matches!(status, 200..=299 | 400 | 401 | 404 | 405)
        .then(|| t.elapsed().as_millis().min(99999) as u32)
}

fn apply(shared: &Shared, group: usize, node: usize) -> Result<()> {
    let agent: Agent = Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(2)))
        .build()
        .into();
    let endpoint = format!(
        "http://127.0.0.1:{PORT_CLASH}/proxies/sub-{}",
        GROUPS[group]
    );
    let name = format!("sub-node-{}", node + 1);
    let auth = format!("Bearer {}", shared.secret);
    let selected = || -> Result<bool> {
        let mut response = agent.get(&endpoint).header("Authorization", &auth).call()?;
        let data: Value = serde_json::from_reader(response.body_mut().as_reader().take(32768))?;
        Ok(data["now"] == name)
    };
    if !selected()? {
        agent
            .put(&endpoint)
            .header("Authorization", &auth)
            .content_type("application/json")
            .send(json!({"name":name}).to_string())?;
        ensure!(selected()?, "Выход подписки не подтверждён");
    }
    Ok(())
}

enum Msg {
    Check,
    Stop,
}
pub(crate) struct Worker {
    tx: mpsc::Sender<Msg>,
    task: Mutex<Option<thread::JoinHandle<()>>>,
    history: Arc<Mutex<History>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
}

impl Worker {
    pub(crate) fn start(shared: Arc<Shared>) -> Self {
        let (tx, rx) = mpsc::channel();
        let history = Arc::new(Mutex::new(History::load(&shared.paths)));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let data = history.clone();
        let cancel = stop.clone();
        let task = thread::spawn(move || {
            let mut due = Instant::now();
            let mut generation = None;
            while !cancel.load(Ordering::Relaxed) {
                match rx.recv_timeout(Duration::from_secs(1)) {
                    Err(mpsc::RecvTimeoutError::Disconnected) | Ok(Msg::Stop) => break,
                    Ok(Msg::Check) => {
                        due = Instant::now();
                    }
                    _ => {}
                }
                let state = shared.state.snapshot();
                if !state.subscription_active || !state.singbox.ready {
                    generation = None;
                    continue;
                }
                let epoch = || {
                    (
                        shared.config_gen.load(Ordering::SeqCst),
                        shared.net_gen.load(Ordering::SeqCst),
                    )
                };
                let start = epoch();
                if generation == Some(start) && Instant::now() < due {
                    continue;
                }
                generation = Some(start);
                let valid = || {
                    !cancel.load(Ordering::Relaxed)
                        && start == epoch()
                        && shared.state.snapshot().singbox.ready
                };
                let result = round(&shared, &data, valid);
                if valid() && result.is_err() {
                    shared
                        .state
                        .update(|s| s.subscription_healthy = Some(false));
                }
                due = Instant::now()
                    + Duration::from_secs(if matches!(result, Ok(true)) { 60 } else { 8 });
            }
        });
        Self {
            tx,
            task: Mutex::new(Some(task)),
            history,
            stop,
        }
    }
    pub(crate) fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.tx.send(Msg::Stop);
        if let Some(h) = self.task.lock().unwrap().take() {
            let _ = h.join();
        }
    }
    pub(super) fn check(&self) {
        let _ = self.tx.send(Msg::Check);
    }
    pub(super) fn reset(&self) {
        *self.history.lock().unwrap() = History::default();
    }
    pub(super) fn report(&self, sub: &Subscription, smart: &SmartDns) -> String {
        self.history.lock().unwrap().report(sub, smart)
    }
}

fn round(shared: &Shared, data: &Mutex<History>, valid: impl Fn() -> bool) -> Result<bool> {
    let sub = read(&shared.paths)?;
    let dns = shared.settings.lock().unwrap().smart_dns.clone();
    let cfg: Value = serde_json::from_slice(&fs::read(shared.paths.sing_box_config())?)?;
    let inbounds = cfg["inbounds"].as_array().context("Нет входов")?;
    let mut jobs = Vec::new();
    for i in 0..sub.links.len() {
        let tag = format!("sub-probe-{}", i + 1);
        let entry = inbounds
            .iter()
            .find(|v| v["tag"] == tag)
            .context("Нет входа проверки")?;
        let port = u16::try_from(entry["listen_port"].as_u64().context("Нет порта")?)?;
        for (g, mode) in sub.choices.modes().iter().enumerate() {
            if *mode != "off" && !overridden(&dns, g) {
                jobs.push((i, g, port));
            }
        }
    }
    let password = probe_password(&shared.secret);
    let mut results = Vec::new();
    // Ограничиваем число одновременных проб и проверяем поколение после каждой партии.
    for group in jobs.chunks(6) {
        ensure!(valid(), "Настройки изменились");
        thread::scope(|scope| {
            let password = &password;
            let tasks: Vec<_> = group
                .iter()
                .map(|&(i, g, p)| (i, g, scope.spawn(move || test_server(p, password, g))))
                .collect();
            for (i, g, t) in tasks {
                results.push((i, g, t.join().unwrap_or(None)));
            }
        });
    }
    let _guard = shared.server_lock.lock().unwrap();
    ensure!(valid(), "Настройки изменились");
    let now = chrono::Utc::now().timestamp();
    let mut history = data.lock().unwrap();
    history.update(&sub, now, &results);
    let mut healthy = true;
    for (g, mode) in sub.choices.modes().iter().enumerate() {
        if *mode == "off" || overridden(&dns, g) {
            continue;
        }
        if let Some(i) = history.choose(&sub, g, now) {
            if apply(shared, g, i).is_ok() {
                history.selected[g] = Some(key(&sub.links[i]));
                healthy &= results
                    .iter()
                    .any(|&(node, service, ms)| node == i && service == g && ms.is_some());
                continue;
            }
        }
        healthy = false;
    }
    shared
        .state
        .update(|s| s.subscription_healthy = Some(healthy));
    write_atomic(
        &shared.paths.config().join("subscription-stats.json"),
        &serde_json::to_vec(&*history)?,
    )?;
    Ok(healthy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_healthy_ip_and_changes_only_the_failing_service() {
        let mut history = History::default();
        let mut sub = Subscription {
            links: vec!["first".into(), "second".into()],
            ..Default::default()
        };
        sub.choices.claude = "auto".into();
        sub.choices.codex = "2".into();
        let now = 123456;
        history.update(&sub, now, &[(0, 0, Some(130)), (1, 0, Some(80))]);
        assert_eq!(history.choose(&sub, 0, now), Some(1));
        history.selected[0] = Some(key("first"));
        assert_eq!(history.choose(&sub, 0, now), Some(0));
        for t in [now + 60, now + 120] {
            history.update(&sub, t, &[(0, 0, None), (1, 0, Some(60))]);
            assert_eq!(
                history.choose(&sub, 0, t),
                Some(if t == now + 60 { 0 } else { 1 })
            );
            assert_eq!(history.choose(&sub, 1, t), Some(1));
            assert_eq!(history.choose(&sub, 2, t), None);
        }
        assert_eq!(history.stats(&key("first"), 0, now), (1, 3, 130));
        history.update(&sub, now + DAY + 200, &[]);
        assert_eq!(history.stats(&key("first"), 0, now), (0, 0, 0));
    }
}
