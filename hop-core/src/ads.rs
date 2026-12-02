//! Блокировка рекламы в DNS Hop: список config/ads.srs (sing-geosite category-ads-all).
//!
//! Список скачивается раз в сутки через активный/настроенный выход (1413 или 1411),
//! если sing-box запущен, иначе напрямую.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use crate::applog::log;
use crate::core::Shared;
use crate::paths::CorePaths;
use crate::settings::{Settings, write_atomic};
use crate::state::ExitKind;

const URL: &str =
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs";
const INITIAL_DELAY: Duration = Duration::from_secs(5);
const CHECK_INTERVAL: Duration = Duration::from_secs(3600);
const MAX_AGE: Duration = Duration::from_secs(24 * 3600);
const MAX_SIZE: u64 = 20 * 1024 * 1024;

enum Msg {
    Trigger,
    Stop,
}

pub struct AdsHandle {
    tx: Sender<Msg>,
    stop: Arc<AtomicBool>,
    _thread: Option<JoinHandle<()>>,
}

impl AdsHandle {
    pub fn trigger(&self) {
        let _ = self.tx.send(Msg::Trigger);
    }

    /// Немедленно сигнализирует останов без ожидания активного HTTP-запроса.
    pub fn signal_stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.tx.send(Msg::Stop);
        self._thread.take();
    }
}

/// Для `Options.ads`: абсолютный путь к списку (с `/`) и исключения, если блокировка включена
/// и список читается sing-box (битый файл не подключаем — иначе sing-box не запустится).
pub fn current(paths: &CorePaths, st: &Settings) -> Option<(String, Vec<String>)> {
    if !st.ads_block {
        return None;
    }
    let p = paths.ads_ruleset();
    if !valid(paths, &p) {
        return None;
    }
    let abs = std::path::absolute(&p).unwrap_or(p);
    Some((
        abs.to_string_lossy().replace('\\', "/"),
        st.ads_allow.clone(),
    ))
}

/// sing-box сам разбирает файл: `rule-set match` завершается с ошибкой на битом списке.
pub fn valid(paths: &CorePaths, file: &Path) -> bool {
    if !file.is_file() {
        return false;
    }
    let exe = if paths.sing_box_exe.components().count() > 1 {
        std::path::absolute(&paths.sing_box_exe).unwrap_or_else(|_| paths.sing_box_exe.clone())
    } else {
        paths.sing_box_exe.clone()
    };
    let abs_file = std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf());
    let mut cmd = Command::new(&exe);
    cmd.args(["rule-set", "match", "-f", "binary"])
        .arg(&abs_file)
        .arg("example.com");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(crate::singbox_config::CREATE_NO_WINDOW);
    }
    cmd.output().is_ok_and(|o| o.status.success())
}

/// В рабочем конфиге уже есть список рекламы?
fn in_config(paths: &CorePaths) -> bool {
    std::fs::read_to_string(paths.sing_box_config()).is_ok_and(|t| t.contains("\"tag\": \"ads\""))
}

/// Перекачивать файл, если он отсутствует, старше 24 ч или не проходит проверку `sing-box`.
pub(crate) fn stale_or_invalid(paths: &CorePaths) -> bool {
    let p = paths.ads_ruleset();
    let Ok(m) = std::fs::metadata(&p) else {
        return true;
    };
    let Ok(t) = m.modified() else {
        return true;
    };
    if SystemTime::now()
        .duration_since(t)
        .is_ok_and(|age| age > MAX_AGE)
    {
        return true;
    }
    !valid(paths, &p)
}

fn download(proxy_port: Option<u16>) -> anyhow::Result<Vec<u8>> {
    let mut cfg = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(90)));
    if let Some(port) = proxy_port {
        cfg = cfg.proxy(Some(ureq::Proxy::new(&format!("http://127.0.0.1:{port}"))?));
    } else {
        cfg = cfg.proxy(None);
    }
    let agent: ureq::Agent = cfg.build().into();
    let body = agent
        .get(URL)
        .call()?
        .body_mut()
        .with_config()
        .limit(MAX_SIZE)
        .read_to_vec()?;
    if body.len() < 1024 || !body.starts_with(b"SRS") {
        anyhow::bail!("файл не похож на список sing-box ({} байт)", body.len());
    }
    Ok(body)
}

/// Поток обновления списка: проверка при старте, по `trigger()` и затем раз в час.
pub fn spawn(shared: Arc<Shared>) -> AdsHandle {
    let (tx, rx) = channel();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let h = thread::spawn(move || run(&shared, rx, &stop2));
    AdsHandle {
        tx,
        stop,
        _thread: Some(h),
    }
}

fn run(shared: &Shared, rx: Receiver<Msg>, stop: &AtomicBool) {
    let mut wait = INITIAL_DELAY;
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match rx.recv_timeout(wait) {
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            Ok(Msg::Trigger) | Err(RecvTimeoutError::Timeout) => {}
        }
        loop {
            match rx.try_recv() {
                Ok(Msg::Stop) | Err(TryRecvError::Disconnected) => return,
                Ok(Msg::Trigger) => continue,
                Err(TryRecvError::Empty) => break,
            }
        }
        if stop.load(Ordering::SeqCst) {
            return;
        }

        let dns_in_up = shared.dns_in_up.load(Ordering::SeqCst);
        let enabled = shared.settings.lock().unwrap().ads_block;
        if dns_in_up && enabled && stale_or_invalid(&shared.paths) {
            update(shared);
        }
        if stop.load(Ordering::SeqCst) {
            return;
        }

        // Список есть и читается, а в конфиге его нет — пересобрать конфиг.
        if dns_in_up && enabled && !in_config(&shared.paths) {
            let _serial = shared.server_lock.lock().unwrap();
            let still_enabled = shared.settings.lock().unwrap().ads_block;
            let has_servers = !shared.servers.lock().unwrap().is_empty();
            if still_enabled
                && !stop.load(Ordering::SeqCst)
                && has_servers
                && current(&shared.paths, &shared.settings.lock().unwrap()).is_some()
            {
                match crate::core::apply_config_locked(shared) {
                    Ok(()) => log("реклама: блокировка применена"),
                    Err(e) => log(format!("реклама: конфиг не применён: {e}")),
                }
            }
        }

        wait = CHECK_INTERVAL;
    }
}

fn update(shared: &Shared) {
    let proxy_port = {
        let ready = shared.state.snapshot().singbox.ready;
        let srv = shared.servers.lock().unwrap();
        if ready && srv.own_udp.is_some() {
            Some(ExitKind::OwnUdp.check_port())
        } else if ready && srv.own.is_some() {
            Some(ExitKind::Own.check_port())
        } else if ready && srv.proxy.is_some() {
            Some(shared.proxy_check_port.load(Ordering::SeqCst))
        } else {
            None
        }
    };
    let got = download(proxy_port).or_else(|e| {
        if proxy_port.is_some() {
            log(format!(
                "реклама: через свой сервер не скачалось ({e}), пробую напрямую"
            ));
            download(None)
        } else {
            Err(e)
        }
    });
    let body = match got {
        Ok(b) => b,
        Err(e) => return log(format!("реклама: список не обновлён: {e}")),
    };
    // Сначала во временный файл и проверка sing-box, потом замена рабочего.
    let tmp = shared.paths.ads_ruleset().with_extension("srs.new");
    let res = write_atomic(&tmp, &body).and_then(|_| {
        if !valid(&shared.paths, &tmp) {
            anyhow::bail!("sing-box не принял скачанный список");
        }
        std::fs::rename(&tmp, shared.paths.ads_ruleset())?;
        Ok(())
    });
    match res {
        Ok(()) => log(format!("реклама: список обновлён ({} КБ)", body.len() / 1024)),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            log(format!("реклама: список не обновлён: {e}"));
        }
    }
}
