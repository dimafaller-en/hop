//! Фасад ядра: управление серверами, настройками, PAC и процессами.

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use anyhow::{Result, bail};

use crate::applog::{self, log};
use crate::checker::{self, Msg};
use crate::hy2::{self, Hy2Link};
use crate::netif;
use crate::pac;
use crate::paths::Paths;
use crate::settings::{
    CheckTargets, DomainPresets, ExitSetting, OwnServer, Servers, Settings, validate_ports,
};
use crate::singbox_config::{self, Options, PORT_CLASH};
use crate::state::{Event, ExitKind, Notice, Snapshot, State};
use crate::supervisor::Supervisor;
use crate::sysproxy;
use crate::trojan::TcpLink;

/// Данные формы «Настройки Hop».
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserConfig {
    pub own_link: String,
    pub udp_link: String,
    pub presets: DomainPresets,
    pub custom_domains: Vec<String>,
    pub check_targets: CheckTargets,
    pub main_port: u16,
    pub antigravity_port: u16,
}

/// Общие данные для потоков ядра.
pub struct Shared {
    pub paths: Paths,
    pub state: Arc<State>,
    /// Секрет clash API (на этот запуск).
    pub secret: String,
    pub settings: Mutex<Settings>,
    pub servers: Mutex<Servers>,
    pub switch_lock: Mutex<()>,
    /// Сериализует запись конфигов/серверов и перегенерацию sing-box.json.
    pub server_lock: Mutex<()>,
    /// Сериализует операции с WinINET и флагом system_proxy.
    pub sysproxy_lock: Mutex<()>,
    /// Выбор селекторов не подтверждён (PUT упал частично): надо выставить заново.
    pub unconfirmed: AtomicBool,
    /// Физический адаптер, с которым сгенерирован текущий конфиг.
    pub bound_iface: Mutex<Option<String>>,
    /// PAC-сервер поднялся.
    pub pac_up: AtomicBool,
    /// Актуальное содержимое /proxy.pac.
    pub pac_body: Arc<Mutex<String>>,
    /// Перезапуск sing-box (ставится после старта supervisor).
    pub restart: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// Монотонный номер конфигурации: проверки со старым номером отбрасываются.
    pub config_gen: AtomicU64,
}

/// Строка журнала о выбранном адаптере.
pub fn log_iface(iface: &Option<String>) {
    match iface {
        Some(n) => log(format!("сеть: сервер через {n}")),
        None => log("сеть: физический адаптер не найден, подключение без привязки"),
    }
}

pub struct Core {
    shared: Arc<Shared>,
    supervisor: Supervisor,
    tx: Sender<Msg>,
    checker: Mutex<Option<JoinHandle<()>>>,
}

pub(crate) fn parse_stored(servers: &Servers) -> Option<TcpLink> {
    servers.own.as_ref().and_then(|s| match TcpLink::parse(&s.link) {
        Ok(l) => Some(l),
        Err(e) => {
            log(format!("сохранённый TCP-сервер не разобран: {e}"));
            None
        }
    })
}

pub(crate) fn parse_stored_udp(servers: &Servers) -> Option<Hy2Link> {
    servers.own_udp.as_ref().and_then(|s| match hy2::parse(&s.link) {
        Ok(l) => Some(l),
        Err(e) => {
            log(format!("сохранённый UDP-сервер не разобран: {e}"));
            None
        }
    })
}

fn stored_name(s: &Option<OwnServer>, fallback: String) -> String {
    s.as_ref().map(|s| s.name.clone()).unwrap_or(fallback)
}

fn pick_default_exit(setting: ExitSetting, has_own: bool, has_udp: bool) -> Option<ExitKind> {
    match setting {
        ExitSetting::Own if has_own => Some(ExitKind::Own),
        ExitSetting::OwnUdp if has_udp => Some(ExitKind::OwnUdp),
        _ if has_udp => Some(ExitKind::OwnUdp),
        _ if has_own => Some(ExitKind::Own),
        _ => None,
    }
}

fn supervisor_ports(main_port: u16, antigravity_port: u16) -> Vec<u16> {
    vec![main_port, antigravity_port, PORT_CLASH]
}

impl Core {
    /// Запуск: проверка бинарников, журнал, настройки, конфиг sing-box, процессы, проверки.
    pub fn start(paths: Paths) -> Result<Core> {
        if !paths.sing_box_exe().is_file() {
            bail!(
                "Не найден файл bin\\sing-box.exe ({}).\nРаспакуйте архив Hop полностью, вместе с папкой bin.",
                paths.sing_box_exe().display()
            );
        }
        fs::create_dir_all(paths.logs())?;
        fs::create_dir_all(paths.config())?;
        applog::init(&paths.app_log());
        log(format!(
            "старт Hop, бинарники {}, данные {}",
            paths.app_dir.display(),
            paths.data_dir.display()
        ));

        let settings = Settings::load(&paths.settings());
        let servers = Servers::load(&paths.servers());
        let own = parse_stored(&servers);
        let own_name = own.as_ref().map(|l| stored_name(&servers.own, l.display_name()));
        let own_udp = parse_stored_udp(&servers);
        let own_udp_name = own_udp
            .as_ref()
            .map(|l| stored_name(&servers.own_udp, l.display_name()));
        let has_any = own.is_some() || own_udp.is_some();
        let default_exit = pick_default_exit(settings.exit, own.is_some(), own_udp.is_some());

        let secret = singbox_config::random_secret();
        let state = Arc::new(State::new(Snapshot::new(
            settings.exit,
            settings.check_targets,
            own_name,
            own_udp_name,
        )));
        state.update(|s| s.current = default_exit);

        let iface = if has_any {
            let i = netif::physical_default_interface();
            log_iface(&i);
            i
        } else {
            None
        };

        let domains = settings.effective_domains();
        let mut blocked = !has_any;
        if has_any {
            let cfg = singbox_config::build(&Options {
                own: own.as_ref(),
                own_udp: own_udp.as_ref(),
                default_exit,
                secret: &secret,
                bind_interface: iface.as_deref(),
                main_port: settings.main_port,
                antigravity_port: settings.antigravity_port,
                custom_domains: &domains,
            });
            if let Err(e) = singbox_config::write_and_check(&paths, &cfg) {
                blocked = true;
                log(format!("конфиг sing-box не принят, sing-box не запускаю: {e}"));
                state.update(|s| s.config_error = Some(e.to_string()));
                state.notify(Notice::ConfigRejected(e.to_string()));
            }
        } else {
            log("серверы ещё не добавлены — жду настройки пользователя");
        }

        let pac_body = Arc::new(Mutex::new(pac::pac_text(settings.main_port, &domains)));
        let ports = supervisor_ports(settings.main_port, settings.antigravity_port);
        let shared = Arc::new(Shared {
            paths: paths.clone(),
            state: state.clone(),
            secret,
            settings: Mutex::new(settings),
            servers: Mutex::new(servers),
            switch_lock: Mutex::new(()),
            server_lock: Mutex::new(()),
            sysproxy_lock: Mutex::new(()),
            unconfirmed: AtomicBool::new(false),
            bound_iface: Mutex::new(iface),
            pac_up: AtomicBool::new(false),
            pac_body: pac_body.clone(),
            restart: Mutex::new(None),
            config_gen: AtomicU64::new(1),
        });

        if pac::start(pac_body) {
            shared.pac_up.store(true, Ordering::SeqCst);
        }

        let (tx, handle) = checker::spawn(shared.clone());
        let tx2 = Mutex::new(tx.clone());
        let supervisor = Supervisor::start(
            paths,
            state,
            blocked,
            ports,
            Box::new(move || {
                let _ = tx2.lock().unwrap().send(Msg::SingboxReady);
            }),
        )?;
        *shared.restart.lock().unwrap() = Some(supervisor.restart_fn());
        Ok(Core {
            shared,
            supervisor,
            tx,
            checker: Mutex::new(Some(handle)),
        })
    }

    pub fn paths(&self) -> &Paths {
        &self.shared.paths
    }

    pub fn state(&self) -> &Arc<State> {
        &self.shared.state
    }

    pub fn snapshot(&self) -> Snapshot {
        self.shared.state.snapshot()
    }

    pub fn subscribe(&self) -> Receiver<Event> {
        self.shared.state.subscribe()
    }

    /// Текущие значения для окна «Настройки Hop».
    pub fn current_config(&self) -> UserConfig {
        let srv = self.shared.servers.lock().unwrap().clone();
        let st = self.shared.settings.lock().unwrap().clone();
        UserConfig {
            own_link: srv.own.map(|s| s.link).unwrap_or_default(),
            udp_link: srv.own_udp.map(|s| s.link).unwrap_or_default(),
            presets: st.presets,
            custom_domains: st.custom_domains,
            check_targets: st.check_targets,
            main_port: st.main_port,
            antigravity_port: st.antigravity_port,
        }
    }

    /// Сохранить настройки из окна «Настройки Hop»: серверы, пресеты, свои домены, цели проверки и порты.
    pub fn save_config(&self, input: UserConfig) -> Result<()> {
        let _serial = self.shared.server_lock.lock().unwrap();
        validate_ports(input.main_port, input.antigravity_port)?;
        if !input.check_targets.any() {
            bail!("Выберите хотя бы один сервис для проверки (Anthropic, OpenAI или Antigravity)");
        }

        let own_trimmed = input.own_link.trim();
        let udp_trimmed = input.udp_link.trim();
        let own_parsed = if own_trimmed.is_empty() {
            None
        } else {
            Some(TcpLink::parse(own_trimmed)?)
        };
        let udp_parsed = if udp_trimmed.is_empty() {
            None
        } else {
            Some(hy2::parse(udp_trimmed)?)
        };

        let old_servers = self.shared.servers.lock().unwrap().clone();
        let (old_main_port, cur_exit) = {
            let st = self.shared.settings.lock().unwrap();
            (st.main_port, st.exit)
        };

        let new_servers = Servers {
            own: own_parsed.as_ref().map(|p| {
                let name = old_servers
                    .own
                    .as_ref()
                    .filter(|old| old.link.trim() == own_trimmed)
                    .map(|old| old.name.clone())
                    .unwrap_or_else(|| p.display_name());
                OwnServer { link: own_trimmed.to_string(), name }
            }),
            own_udp: udp_parsed.as_ref().map(|p| {
                let name = old_servers
                    .own_udp
                    .as_ref()
                    .filter(|old| old.link.trim() == udp_trimmed)
                    .map(|old| old.name.clone())
                    .unwrap_or_else(|| p.display_name());
                OwnServer { link: udp_trimmed.to_string(), name }
            }),
        };

        let next_exit = match cur_exit {
            ExitSetting::Own if own_parsed.is_none() => ExitSetting::Auto,
            ExitSetting::OwnUdp if udp_parsed.is_none() => ExitSetting::Auto,
            other => other,
        };

        let effective_domains = {
            let mut probe_st = Settings::default();
            probe_st.presets = input.presets;
            probe_st.custom_domains = input.custom_domains.clone();
            probe_st.effective_domains()
        };

        if new_servers.is_empty() {
            self.shared.config_gen.fetch_add(1, Ordering::SeqCst);
            new_servers.save(&self.shared.paths.servers())?;
            {
                let mut st = self.shared.settings.lock().unwrap();
                st.main_port = input.main_port;
                st.antigravity_port = input.antigravity_port;
                st.presets = input.presets;
                st.custom_domains = input.custom_domains;
                st.check_targets = input.check_targets;
                st.exit = ExitSetting::Auto;
                st.save(&self.shared.paths.settings())?;
            }
            *self.shared.servers.lock().unwrap() = new_servers;
            *self.shared.pac_body.lock().unwrap() =
                pac::pac_text(input.main_port, &effective_domains);
            self.supervisor
                .set_ports(supervisor_ports(input.main_port, input.antigravity_port));
            self.supervisor.pause_singbox();
            let _ = fs::remove_file(self.shared.paths.sing_box_config());
            {
                let _sp = self.shared.sysproxy_lock.lock().unwrap();
                if self.shared.pac_up.load(Ordering::SeqCst) && sysproxy::is_applied() {
                    if let Err(e) = sysproxy::restore(&self.shared.paths, old_main_port) {
                        log(format!("системный прокси не возвращён: {e}"));
                    } else {
                        log("системный прокси: выключен (нет настроенных серверов)");
                    }
                }
            }
            self.shared.state.update(|s| {
                s.setting = ExitSetting::Auto;
                s.targets = input.check_targets;
                s.own_name = None;
                s.own_udp_name = None;
                s.own_check = None;
                s.own_udp_check = None;
                s.checked_at = None;
                s.current = None;
                s.config_error = None;
            });
            log("все серверы удалены");
            let _ = self.tx.send(Msg::ServerChanged);
            return Ok(());
        }

        let default_exit = pick_default_exit(next_exit, own_parsed.is_some(), udp_parsed.is_some());
        let iface = netif::physical_default_interface();
        let cfg = singbox_config::build(&Options {
            own: own_parsed.as_ref(),
            own_udp: udp_parsed.as_ref(),
            default_exit,
            secret: &self.shared.secret,
            bind_interface: iface.as_deref(),
            main_port: input.main_port,
            antigravity_port: input.antigravity_port,
            custom_domains: &effective_domains,
        });
        let old_sb = fs::read(self.shared.paths.sing_box_config()).ok();
        let restore_sb = |old: &Option<Vec<u8>>| {
            let p = self.shared.paths.sing_box_config();
            match old {
                Some(bytes) => {
                    let _ = fs::write(&p, bytes);
                }
                None => {
                    let _ = fs::remove_file(&p);
                }
            }
        };
        singbox_config::write_and_check(&self.shared.paths, &cfg)?;

        if let Err(e) = new_servers.save(&self.shared.paths.servers()) {
            let _ = old_servers.save(&self.shared.paths.servers());
            restore_sb(&old_sb);
            return Err(e);
        }
        let saved_exit = {
            let mut st = self.shared.settings.lock().unwrap();
            let prev = st.clone();
            st.main_port = input.main_port;
            st.antigravity_port = input.antigravity_port;
            st.presets = input.presets;
            st.custom_domains = input.custom_domains;
            st.check_targets = input.check_targets;
            if next_exit != cur_exit && st.exit == cur_exit {
                st.exit = next_exit;
            }
            if let Err(e) = st.save(&self.shared.paths.settings()) {
                *st = prev;
                let _ = old_servers.save(&self.shared.paths.servers());
                restore_sb(&old_sb);
                return Err(e);
            }
            st.exit
        };

        self.shared.config_gen.fetch_add(1, Ordering::SeqCst);
        *self.shared.servers.lock().unwrap() = new_servers.clone();
        *self.shared.pac_body.lock().unwrap() =
            pac::pac_text(input.main_port, &effective_domains);
        {
            let mut cur = self.shared.bound_iface.lock().unwrap();
            if *cur != iface {
                log_iface(&iface);
            }
            *cur = iface;
        }
        self.supervisor
            .set_ports(supervisor_ports(input.main_port, input.antigravity_port));
        self.supervisor.restart_singbox();

        let own_name = new_servers.own.map(|s| s.name);
        let udp_name = new_servers.own_udp.map(|s| s.name);
        self.shared.state.update(|s| {
            s.setting = saved_exit;
            s.targets = input.check_targets;
            s.own_name = own_name;
            s.own_udp_name = udp_name;
            s.own_check = None;
            s.own_udp_check = None;
            s.current = default_exit;
            s.config_error = None;
        });
        log(format!(
            "настройки сохранены (порт {}, Antigravity {}, доменов: {})",
            input.main_port,
            input.antigravity_port,
            effective_domains.len()
        ));
        let _ = self.tx.send(Msg::ServerChanged);
        Ok(())
    }

    /// «Выход»: Авто / TCP / UDP.
    pub fn set_exit(&self, setting: ExitSetting) -> Result<()> {
        let _serial = self.shared.server_lock.lock().unwrap();
        let snap = self.shared.state.snapshot();
        let (has_own, has_udp) = (snap.has_own(), snap.has_own_udp());
        let target = match setting {
            ExitSetting::Own if !has_own => bail!("TCP-сервер не задан"),
            ExitSetting::Own => Some(ExitKind::Own),
            ExitSetting::OwnUdp if !has_udp => bail!("UDP-сервер не задан"),
            ExitSetting::OwnUdp => Some(ExitKind::OwnUdp),
            ExitSetting::Auto => pick_default_exit(ExitSetting::Auto, has_own, has_udp),
        };
        {
            let mut st = self.shared.settings.lock().unwrap();
            st.exit = setting;
            st.save(&self.shared.paths.settings())?;
        }
        self.shared.state.update(|s| s.setting = setting);
        log(format!("выбор выхода: {setting:?}"));
        if let Some(t) = target {
            if self.shared.state.snapshot().singbox.ready {
                if let Err(e) = checker::switch_to(&self.shared, t) {
                    log(format!("не удалось переключить выход: {e}"));
                }
                self.check_now();
            } else {
                self.shared.state.update(|s| s.current = Some(t));
            }
        }
        Ok(())
    }

    /// «Проверить сейчас».
    pub fn check_now(&self) {
        let _ = self.tx.send(Msg::CheckNow);
    }

    pub fn system_proxy_enabled(&self) -> bool {
        self.shared.settings.lock().unwrap().system_proxy
    }

    /// Галочка «Системный прокси для ИИ»: apply/restore и запись в settings.json.
    pub fn set_system_proxy(&self, on: bool) -> Result<()> {
        let _sp = self.shared.sysproxy_lock.lock().unwrap();
        let main_port = self.shared.settings.lock().unwrap().main_port;
        let snap = self.shared.state.snapshot();
        if on {
            if !self.shared.pac_up.load(Ordering::SeqCst) {
                bail!("PAC-сервер не запущен (порт 1403 занят)");
            }
            if snap.has_any() && snap.singbox.ready {
                sysproxy::apply(&self.shared.paths)?;
                log("системный прокси: включён");
            } else {
                log("системный прокси: включится после запуска сервера");
            }
        } else {
            if sysproxy::is_applied() {
                sysproxy::restore(&self.shared.paths, main_port)?;
            }
            log("системный прокси: выключен, прежняя настройка возвращена");
        }
        let mut st = self.shared.settings.lock().unwrap();
        st.system_proxy = on;
        st.save(&self.shared.paths.settings())?;
        Ok(())
    }

    /// «Выйти»: сначала остановить проверки и sing-box, затем вернуть системный прокси.
    pub fn shutdown(&self) {
        let _ = self.tx.send(Msg::Stop);
        if let Some(h) = self.checker.lock().unwrap().take() {
            let _ = h.join();
        }
        let _serial = self.shared.server_lock.lock().unwrap();
        self.supervisor.stop();
        let _sp = self.shared.sysproxy_lock.lock().unwrap();
        let main_port = self.shared.settings.lock().unwrap().main_port;
        if self.shared.pac_up.load(Ordering::SeqCst) && sysproxy::is_applied() {
            match sysproxy::restore(&self.shared.paths, main_port) {
                Ok(()) => log("системный прокси: выключен, прежняя настройка возвращена"),
                Err(e) => log(format!("системный прокси не возвращён: {e}")),
            }
        }
        log("остановлено");
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        if self.checker.lock().unwrap().is_some() {
            self.shutdown();
        }
    }
}
