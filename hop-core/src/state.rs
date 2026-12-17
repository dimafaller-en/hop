//! Общее состояние ядра. Трей и поповер подписываются через `State::subscribe`.

use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender, channel};

use chrono::{DateTime, Local};

use crate::settings::{CheckTargets, ExitSetting};
use crate::updater::UpdateInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitKind {
    Own,
    OwnUdp,
    Fallback,
    Proxy,
}

impl ExitKind {
    /// Тег outbound в sing-box.
    pub fn tag(self) -> &'static str {
        match self {
            ExitKind::Own => "own",
            ExitKind::OwnUdp => "own-udp",
            ExitKind::Fallback => "fallback",
            ExitKind::Proxy => "proxy",
        }
    }
    /// Порт проверки выхода.
    pub fn check_port(self) -> u16 {
        match self {
            ExitKind::Own => 1411,
            ExitKind::OwnUdp => 1413,
            ExitKind::Fallback => 1415,
            ExitKind::Proxy => 1412,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// 200/400/401/404/405
    Allows,
    /// 403
    Blocked,
    /// прочий код
    Error(u16),
    /// сеть или таймаут
    NoConnection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeResult {
    pub verdict: Verdict,
    pub latency_ms: Option<u32>,
}

impl ProbeResult {
    pub fn ok(self) -> bool {
        self.verdict == Verdict::Allows
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExitCheck {
    pub anthropic: Option<ProbeResult>,
    pub openai: Option<ProbeResult>,
    pub antigravity: Option<ProbeResult>,
}

impl ExitCheck {
    /// Выход годен, если отвечают все проверенные сервисы (и проверен хотя бы один).
    pub fn good(&self) -> bool {
        let mut any = false;
        for p in [self.anthropic, self.openai, self.antigravity].into_iter().flatten() {
            any = true;
            if !p.ok() {
                return false;
            }
        }
        any
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcStatus {
    pub ready: bool,
    /// Что сломалось (занят порт, процесс падает…).
    pub error: Option<String>,
}

/// Цвет значка в трее.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Gray,
    Green,
    Yellow,
    Red,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub singbox: ProcStatus,
    pub subscription_active: bool,
    pub subscription_healthy: Option<bool>,
    /// Выбор пользователя (Авто / TCP / UDP).
    pub setting: ExitSetting,
    /// Какие сервисы включены для проверки.
    pub targets: CheckTargets,
    /// Имя TCP-сервера (VLESS / Trojan), если задан.
    pub own_name: Option<String>,
    /// Имя UDP-сервера (Hysteria2), если задан.
    pub own_udp_name: Option<String>,
    pub fallback_name: Option<String>,
    pub fallback_check: Option<ExitCheck>,
    pub proxy_name: Option<String>,
    /// Выход, на который сейчас выставлены селекторы.
    pub current: Option<ExitKind>,
    pub own_check: Option<ExitCheck>,
    pub own_udp_check: Option<ExitCheck>,
    pub proxy_check: Option<ExitCheck>,
    pub checked_at: Option<DateTime<Local>>,
    /// Ошибка конфига sing-box (проверка не прошла и т.п.).
    pub config_error: Option<String>,
    /// Доступное обновление Hop.
    pub available_update: Option<UpdateInfo>,
}

impl Snapshot {
    pub fn new(
        setting: ExitSetting,
        targets: CheckTargets,
        own_name: Option<String>,
        own_udp_name: Option<String>,
    ) -> Snapshot {
        Snapshot {
            singbox: ProcStatus::default(),
            subscription_active: false,
            subscription_healthy: None,
            setting,
            targets,
            own_name,
            own_udp_name,
            fallback_name: None,
            fallback_check: None,
            proxy_name: None,
            current: None,
            own_check: None,
            own_udp_check: None,
            proxy_check: None,
            checked_at: None,
            config_error: None,
            available_update: None,
        }
    }

    pub fn with_proxy_name(mut self, proxy_name: Option<String>) -> Self {
        self.proxy_name = proxy_name;
        self
    }

    pub fn has_own(&self) -> bool {
        self.own_name.is_some()
    }

    pub fn has_own_udp(&self) -> bool {
        self.own_udp_name.is_some()
    }

    pub fn has_proxy(&self) -> bool {
        self.proxy_name.is_some()
    }

    pub fn has_any(&self) -> bool {
        self.has_own() || self.has_own_udp() || self.has_proxy() || self.subscription_active
    }

    pub fn check_of(&self, k: ExitKind) -> Option<ExitCheck> {
        match k {
            ExitKind::Own => self.own_check,
            ExitKind::OwnUdp => self.own_udp_check,
            ExitKind::Fallback => self.fallback_check,
            ExitKind::Proxy => self.proxy_check,
        }
    }

    /// Первая ошибка процессов/конфига для подсказки.
    pub fn error(&self) -> Option<&str> {
        self.config_error.as_deref().or(self.singbox.error.as_deref())
    }

    pub fn running(&self) -> bool {
        self.singbox.ready
    }

    /// Цвет значка.
    pub fn level(&self) -> Level {
        if self.config_error.is_some() {
            return Level::Red;
        }
        if !self.has_any() {
            return Level::Gray;
        }
        if self.singbox.error.is_some() {
            return Level::Red;
        }
        if self.subscription_active && self.running() {
            match self.subscription_healthy {
                Some(false) => return Level::Red,
                Some(true) if self.current.is_none() => return Level::Green,
                None => return Level::Gray,
                _ => {}
            }
        }
        let Some(cur) = self.current else {
            return Level::Gray;
        };
        if !self.running() {
            return Level::Gray;
        }
        match self.check_of(cur) {
            None => Level::Gray,
            Some(c) if !c.good() => Level::Red,
            Some(_) => {
                let preferred = match self.setting {
                    ExitSetting::Auto => {
                        if self.has_own_udp() {
                            ExitKind::OwnUdp
                        } else if self.has_own() {
                            ExitKind::Own
                        } else {
                            ExitKind::Proxy
                        }
                    }
                    ExitSetting::Own => ExitKind::Own,
                    ExitSetting::OwnUdp => ExitKind::OwnUdp,
                    ExitSetting::Proxy => ExitKind::Proxy,
                };
                if cur == preferred {
                    Level::Green
                } else {
                    Level::Yellow
                }
            }
        }
    }
}

/// Одноразовые события для уведомлений.
#[derive(Clone, Debug, PartialEq)]
pub enum Notice {
    /// Hop переключил выход.
    ExitSwitched(ExitKind),
    /// Все настроенные выходы не годны (один раз, до восстановления).
    AllBad,
    /// Восстановление после AllBad.
    Recovered,
    /// `sing-box check` не пропустил новый конфиг; старый остаётся.
    ConfigRejected(String),
    /// Доступна новая версия Hop.
    UpdateAvailable(UpdateInfo),
}

#[derive(Clone, Debug)]
pub enum Event {
    Changed(Snapshot),
    Notice(Notice),
}

pub struct State {
    snap: Mutex<Snapshot>,
    subs: Mutex<Vec<Sender<Event>>>,
}

impl State {
    pub fn new(snap: Snapshot) -> State {
        State {
            snap: Mutex::new(snap),
            subs: Mutex::new(Vec::new()),
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snap.lock().unwrap().clone()
    }

    /// Канал событий. Каждый вызов даёт свой приёмник.
    pub fn subscribe(&self) -> Receiver<Event> {
        let (tx, rx) = channel();
        let s = self.snap.lock().unwrap();
        let _ = tx.send(Event::Changed(s.clone()));
        self.subs.lock().unwrap().push(tx);
        drop(s);
        rx
    }

    pub fn update(&self, f: impl FnOnce(&mut Snapshot)) {
        let mut s = self.snap.lock().unwrap();
        let before = s.clone();
        f(&mut s);
        if *s == before {
            return;
        }
        self.send(Event::Changed(s.clone()));
    }

    pub fn notify(&self, n: Notice) {
        self.send(Event::Notice(n));
    }

    fn send(&self, ev: Event) {
        self.subs
            .lock()
            .unwrap()
            .retain(|tx| tx.send(ev.clone()).is_ok());
    }
}
