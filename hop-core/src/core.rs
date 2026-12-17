//! Фасад ядра: управление серверами, настройками, PAC и процессами.

use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;

use anyhow::{Result, bail};

use crate::ads::{self, AdsHandle};
use crate::applog::{self, log};
use crate::checker::{self, Msg};
use crate::diag;
use crate::hy2::{self, Hy2Link};
use crate::pac::{self, PacServer};
use crate::paths::CorePaths;
use crate::profile::{HopProfile, ImportOutcome};
use crate::proxy_link::{DetectedProxy, ProxyLink};
use crate::settings::{
    CheckTargets, DomainPresets, ExitSetting, OwnServer, Servers, Settings, SmartDns,
    ensure_private_hop_dir, normalize_domains, validate_ports,
};
use crate::singbox_config::{self, LOCAL_IP, Options, PORT_CLASH};
use crate::sni::{self, SniServer};
use crate::state::{Event, ExitKind, Notice, Snapshot, State};
use crate::trojan::TcpLink;
use crate::updater;

/// Управление процессом `sing-box` со стороны платформенного слоя.
pub trait SingBoxController: Send + Sync {
    fn set_ports(&self, ports: Vec<u16>);
    fn restart(&self);
    fn pause(&self);
    fn stop(&self);
}

/// Платформенные операции, передаваемые в ядро (`Core::start`).
pub trait Platform: Send + Sync + 'static {
    fn app_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }
    fn os_version(&self) -> String {
        format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
    }
    fn physical_default_interface(&self) -> Option<String> { None }
    fn network_signature(&self) -> Option<String> { self.physical_default_interface() }
    fn network_snapshot(&self) -> (Option<String>, Option<String>) {
        (self.physical_default_interface(), self.network_signature())
    }
    /// После восстановления локального DNS удалить адреса, полученные у запасного DNS.
    fn invalidate_dns_entries(&self, _hosts: &[&str]) {}
    fn supports_sysproxy(&self) -> bool { false }
    fn sysproxy_is_applied(&self) -> bool { false }
    fn sysproxy_apply(&self, _paths: &CorePaths) -> Result<()> { Ok(()) }
    fn sysproxy_restore(&self, _paths: &CorePaths, _main_port: u16) -> Result<()> { Ok(()) }
    fn needs_pac_server(&self) -> bool { true }
    fn supports_dns_sni(&self) -> bool { false }
    fn start_supervisor(
        &self,
        paths: CorePaths,
        state: Arc<State>,
        blocked: bool,
        ports: Vec<u16>,
        on_ready: Box<dyn Fn() + Send + Sync>,
    ) -> Result<Arc<dyn SingBoxController>>;
}

/// Данные формы «Настройки Hop».
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserConfig {
    pub own_link: String,
    pub udp_link: String,
    pub proxy_link: String,
    pub presets: DomainPresets,
    pub proxy_all_google: bool,
    pub smart_dns: SmartDns,
    pub custom_domains: Vec<String>,
    pub ads_allow: Vec<String>,
    pub check_targets: CheckTargets,
    pub main_port: u16,
    pub antigravity_port: u16,
}

/// Общие данные для потоков ядра.
pub struct Shared {
    pub paths: CorePaths,
    pub platform: Arc<dyn Platform>,
    pub state: Arc<State>,
    /// Секрет clash API (на этот запуск).
    pub secret: String,
    pub settings: Mutex<Settings>,
    pub servers: Mutex<Servers>,
    pub switch_lock: Mutex<()>,
    /// Сериализует запись конфигов/серверов и перегенерацию sing-box.json.
    pub server_lock: Mutex<()>,
    /// Сериализует операции с системным прокси и флагом system_proxy.
    pub sysproxy_lock: Mutex<()>,
    /// Выбор селекторов не подтверждён (PUT упал частично): надо выставить заново.
    pub unconfirmed: AtomicBool,
    /// Физический адаптер, с которым сгенерирован текущий конфиг.
    pub bound_iface: Mutex<Option<String>>,
    /// Сигнатура активной сети (для отслеживания смены подсети/маршрута).
    pub bound_net_sig: Mutex<Option<String>>,
    /// Локальный порт проверки внешнего прокси (`chk-proxy`).
    pub proxy_check_port: AtomicU16,
    /// PAC-сервер поднялся.
    pub pac_up: AtomicBool,
    /// Актуальное содержимое /proxy.pac.
    pub pac_body: Arc<Mutex<String>>,
    /// Локальный DNS-сервер (127.0.0.2:53) включён в конфиге.
    pub dns_in_up: AtomicBool,
    /// SNI-пересыльщик (127.0.0.2:443) запущен.
    pub sni_up: AtomicBool,
    /// Актуальный список доменов для SNI-пересыльщика.
    pub custom_domains: Arc<Mutex<Vec<String>>>,
    pub proxy_all_google: Arc<AtomicBool>,
    pub smart_google: Arc<AtomicBool>,
    /// Актуальный основной порт для SNI-пересыльщика.
    pub sni_main_port: Arc<AtomicU16>,
    /// Актуальный порт Antigravity для SNI-пересыльщика.
    pub sni_antigravity_port: Arc<AtomicU16>,
    /// Контроллер процесса sing-box (ставится после старта supervisor).
    pub supervisor: OnceLock<Arc<dyn SingBoxController>>,
    /// Монотонный номер конфигурации: проверки со старым номером отбрасываются.
    pub config_gen: AtomicU64,
    /// Монотонный номер смены сети/пробуждения: отбрасывает устаревшие пробы.
    pub net_gen: AtomicU64,
}

impl Shared {
    fn update_sni_routing(
        &self,
        domains: &[String],
        proxy_all_google: bool,
        smart_google: bool,
        main_port: u16,
        antigravity_port: u16,
    ) {
        // SNI читает режим и порты под той же блокировкой.
        let mut custom_domains = self.custom_domains.lock().unwrap();
        *custom_domains = domains.to_vec();
        self.proxy_all_google.store(proxy_all_google, Ordering::SeqCst);
        self.smart_google.store(smart_google, Ordering::SeqCst);
        self.sni_main_port.store(main_port, Ordering::SeqCst);
        self.sni_antigravity_port.store(antigravity_port, Ordering::SeqCst);
    }
}

pub(crate) fn can_use_sysproxy(shared: &Shared) -> bool {
    shared.platform.supports_sysproxy()
        && (!shared.platform.needs_pac_server() || shared.pac_up.load(Ordering::SeqCst))
}

/// Строка журнала о выбранном адаптере.
pub fn log_iface(iface: &Option<String>) {
    match iface {
        Some(n) => log(format!("сеть: сервер через {n}")),
        None => log("сеть: физический адаптер не найден, подключение без привязки"),
    }
}

pub struct Core {
    pub(crate) shared: Arc<Shared>,
    supervisor: Arc<dyn SingBoxController>,
    pac: Mutex<Option<PacServer>>,
    sni: Mutex<Option<SniServer>>,
    tx: Sender<Msg>,
    checker: Mutex<Option<JoinHandle<()>>>,
    magic: Mutex<Option<crate::magic::Worker>>,
    pub(crate) subscription_worker: crate::subscription::Worker,
    updater: Mutex<Option<updater::UpdaterHandle>>,
    ads: Mutex<Option<AdsHandle>>,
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

pub(crate) fn parse_fallback(servers: &Servers) -> Option<TcpLink> {
    let entry = servers.fallback.as_ref()?;
    if servers.own.is_none() && servers.own_udp.is_none() {
        return None;
    }
    TcpLink::parse(&entry.link).map_err(|_| log("неверная ссылка резервного сервера")).ok()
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

pub(crate) fn parse_stored_proxy(servers: &Servers) -> Option<ProxyLink> {
    servers.proxy.as_ref().and_then(|s| match ProxyLink::parse(&s.link) {
        Ok(l) => Some(l),
        Err(e) => {
            log(format!("сохранённый прокси не разобран: {e}"));
            None
        }
    })
}

fn stored_name(s: &Option<OwnServer>, fallback: String) -> String {
    s.as_ref().map(|s| s.name.clone()).unwrap_or(fallback)
}

fn pick_default_exit(
    setting: ExitSetting,
    has_own: bool,
    has_udp: bool,
    has_proxy: bool,
) -> Option<ExitKind> {
    match setting {
        ExitSetting::Own if has_own => Some(ExitKind::Own),
        ExitSetting::OwnUdp if has_udp => Some(ExitKind::OwnUdp),
        ExitSetting::Proxy if has_proxy => Some(ExitKind::Proxy),
        _ if has_udp => Some(ExitKind::OwnUdp),
        _ if has_own => Some(ExitKind::Own),
        _ if has_proxy => Some(ExitKind::Proxy),
        _ => None,
    }
}

fn pick_proxy_check_port() -> u16 {
    let preferred = ExitKind::Proxy.check_port();
    if TcpListener::bind(("127.0.0.1", preferred)).is_ok() {
        return preferred;
    }
    if let Ok(listener) = TcpListener::bind(("127.0.0.1", 0))
        && let Ok(addr) = listener.local_addr()
    {
        let port = addr.port();
        log(format!(
            "порт проверки прокси {preferred} занят, использую свободный {port}"
        ));
        return port;
    }
    preferred
}

fn supervisor_ports(main_port: u16, antigravity_port: u16) -> Vec<u16> {
    vec![main_port, antigravity_port, PORT_CLASH]
}

fn probe_dns_port() -> bool {
    let udp_ok = UdpSocket::bind((LOCAL_IP, 53)).is_ok();
    let tcp_ok = TcpListener::bind((LOCAL_IP, 53)).is_ok();
    if !(udp_ok && tcp_ok) {
        log(format!(
            "подмена DNS: {LOCAL_IP}:53 занят или недоступен (udp={udp_ok}, tcp={tcp_ok})"
        ));
        false
    } else {
        true
    }
}

/// Пересобрать и применить `sing-box.json` по текущим `settings`/`servers`. Вызывать под `server_lock`.
pub(crate) fn apply_config_locked(shared: &Shared) -> Result<()> {
    let servers = shared.servers.lock().unwrap().clone();
    let own = parse_stored(&servers);
    let udp = parse_stored_udp(&servers);
    let proxy = parse_stored_proxy(&servers);
    if own.is_none() && udp.is_none() && proxy.is_none() && !shared.state.snapshot().subscription_active {
        return Ok(());
    }
    let iface = shared.bound_iface.lock().unwrap().clone();
    let snap = shared.state.snapshot();
    let st = shared.settings.lock().unwrap().clone();
    let domains = st.effective_domains();
    let dns_in = shared.dns_in_up.load(Ordering::SeqCst);
    let dns_redirect = dns_in && shared.sni_up.load(Ordering::SeqCst);
    let ads = if dns_in {
        ads::current(&shared.paths, &st)
    } else {
        None
    };
    let proxy_chk_port = shared.proxy_check_port.load(Ordering::SeqCst);
    let cfg = singbox_config::build_for_paths(
        &Options {
            own: own.as_ref(),
            own_udp: udp.as_ref(),
            fallback: parse_fallback(&servers).as_ref(),
            proxy: proxy.as_ref(),
            proxy_check_port: Some(proxy_chk_port),
            default_exit: snap.current,
            secret: &shared.secret,
            bind_interface: iface.as_deref(),
            main_port: st.main_port,
            antigravity_port: st.antigravity_port,
            custom_domains: &domains,
            proxy_all_google: st.proxy_all_google,
            smart_dns: &st.smart_dns,
            ads: ads.as_ref().map(|(p, a)| (p.as_str(), a.as_slice())),
            dns_in,
            dns_redirect,
            dns_server: st.dns_server.as_deref(),
            dns_bootstrap: st.dns_bootstrap.as_deref(),
        },
        &shared.paths,
    )?;
    singbox_config::write_and_check(&shared.paths, &cfg)?;
    shared.config_gen.fetch_add(1, Ordering::SeqCst);
    if let Some(sup) = shared.supervisor.get() {
        sup.restart();
    }
    Ok(())
}

impl Core {
    /// Запуск: проверка бинарника, журнал, настройки, конфиг sing-box, процессы, проверки.
    pub fn start(paths: CorePaths, platform: Arc<dyn Platform>) -> Result<Core> {
        if paths.sing_box_exe.components().count() > 1 && !paths.sing_box_exe.is_file() {
            bail!(
                "Не найден бинарник sing-box ({}).",
                paths.sing_box_exe.display()
            );
        }
        fs::create_dir_all(&paths.data_dir)?;
        ensure_private_hop_dir(&paths.logs())?;
        ensure_private_hop_dir(&paths.config())?;
        applog::init(&paths.app_log());
        log(format!(
            "старт Hop, бинарник {}, данные {}",
            paths.sing_box_exe.display(),
            paths.data_dir.display()
        ));

        let settings = Settings::load(&paths.settings());
        let servers = Servers::load(&paths.servers());
        let own = parse_stored(&servers);
        let own_name = own.as_ref().map(|l| stored_name(&servers.own, l.display_name()));
        let fallback = parse_fallback(&servers);
        let own_udp = parse_stored_udp(&servers);
        let own_udp_name = own_udp
            .as_ref()
            .map(|l| stored_name(&servers.own_udp, l.display_name()));
        let proxy = parse_stored_proxy(&servers);
        let proxy_name = proxy
            .as_ref()
            .map(|p| stored_name(&servers.proxy, p.display_name()));
        let subscription_active = crate::subscription::active(&paths).unwrap_or(true);
        let has_any = own.is_some() || own_udp.is_some() || proxy.is_some() || subscription_active;
        let default_exit = pick_default_exit(
            settings.exit,
            own.is_some(),
            own_udp.is_some(),
            proxy.is_some(),
        );

        let secret = singbox_config::random_secret();
        let state = Arc::new(State::new(
            Snapshot::new(
                settings.exit,
                settings.check_targets,
                own_name,
                own_udp_name,
            )
            .with_proxy_name(proxy_name),
        ));
        state.update(|s| {
            s.subscription_active = subscription_active;
            s.current = default_exit;
            s.fallback_name = fallback.as_ref().map(|l| stored_name(&servers.fallback, l.display_name()));
        });

        let (iface, net_sig) = if has_any {
            let (i, sig) = platform.network_snapshot();
            log_iface(&i);
            (i, sig)
        } else {
            (None, None)
        };
        let proxy_chk_port = pick_proxy_check_port();

        let domains = settings.effective_domains();
        let custom_domains = Arc::new(Mutex::new(domains.clone()));
        let proxy_all_google = Arc::new(AtomicBool::new(settings.proxy_all_google));
        let smart_google = Arc::new(AtomicBool::new(settings.smart_dns.active_google()));
        let sni_main_port = Arc::new(AtomicU16::new(settings.main_port));
        let sni_antigravity_port = Arc::new(AtomicU16::new(settings.antigravity_port));
        let (dns_in_up, sni_srv, sni_up) = if platform.supports_dns_sni() {
            let dns_ok = probe_dns_port();
            let srv = sni::start_with_ports(
                sni_main_port.clone(),
                sni_antigravity_port.clone(),
                custom_domains.clone(),
                proxy_all_google.clone(),
                smart_google.clone(),
            );
            let sni_ok = srv.is_some();
            (dns_ok, srv, sni_ok)
        } else {
            (false, None, false)
        };
        let dns_redirect = dns_in_up && sni_up;
        let ads_opt = if dns_in_up {
            ads::current(&paths, &settings)
        } else {
            None
        };

        let mut blocked = !has_any;
        if has_any || settings.smart_dns.enabled {
            let cfg_res = singbox_config::build_for_paths(
                &Options {
                    own: own.as_ref(),
                    own_udp: own_udp.as_ref(),
                    fallback: fallback.as_ref(),
                    proxy: proxy.as_ref(),
                    proxy_check_port: Some(proxy_chk_port),
                    default_exit,
                    secret: &secret,
                    bind_interface: iface.as_deref(),
                    main_port: settings.main_port,
                    antigravity_port: settings.antigravity_port,
                    custom_domains: &domains,
                    proxy_all_google: settings.proxy_all_google,
                    smart_dns: &settings.smart_dns,
                    ads: ads_opt.as_ref().map(|(p, a)| (p.as_str(), a.as_slice())),
                    dns_in: dns_in_up,
                    dns_redirect,
                    dns_server: settings.dns_server.as_deref(),
                    dns_bootstrap: settings.dns_bootstrap.as_deref(),
                },
                &paths,
            )
            .and_then(|cfg| singbox_config::write_and_check(&paths, &cfg));
            if let Err(e) = cfg_res {
                blocked = true;
                log(format!("конфиг sing-box не принят, sing-box не запускаю: {e}"));
                state.update(|s| s.config_error = Some(e.to_string()));
                state.notify(Notice::ConfigRejected(e.to_string()));
            }
        } else {
            log("серверы ещё не добавлены — жду настройки пользователя");
        }

        let pac_body = Arc::new(Mutex::new(pac::pac_text_with_smart_dns(
            settings.main_port,
            settings.antigravity_port,
            &domains,
            settings.proxy_all_google,
            &settings.smart_dns,
        )));
        let ports = supervisor_ports(settings.main_port, settings.antigravity_port);
        let shared = Arc::new(Shared {
            paths: paths.clone(),
            platform: platform.clone(),
            state: state.clone(),
            secret,
            settings: Mutex::new(settings),
            servers: Mutex::new(servers),
            switch_lock: Mutex::new(()),
            server_lock: Mutex::new(()),
            sysproxy_lock: Mutex::new(()),
            unconfirmed: AtomicBool::new(false),
            bound_iface: Mutex::new(iface),
            bound_net_sig: Mutex::new(net_sig),
            proxy_check_port: AtomicU16::new(proxy_chk_port),
            pac_up: AtomicBool::new(false),
            pac_body: pac_body.clone(),
            dns_in_up: AtomicBool::new(dns_in_up),
            sni_up: AtomicBool::new(sni_up),
            custom_domains,
            sni_main_port,
            sni_antigravity_port,
            proxy_all_google,
            smart_google,
            supervisor: OnceLock::new(),
            config_gen: AtomicU64::new(1),
            net_gen: AtomicU64::new(1),
        });

        let pac = if platform.needs_pac_server() {
            pac::start(pac_body)
        } else {
            None
        };
        if pac.is_some() {
            shared.pac_up.store(true, Ordering::SeqCst);
        }

        let (tx, handle) = checker::spawn(shared.clone());
        let tx2 = Mutex::new(tx.clone());
        let supervisor = match platform.start_supervisor(
            paths,
            state,
            blocked,
            ports,
            Box::new(move || {
                let _ = tx2.lock().unwrap().send(Msg::SingboxReady);
            }),
        ) {
            Ok(s) => s,
            Err(e) => {
                let _ = tx.send(Msg::Stop);
                let _ = handle.join();
                if let Some(s) = sni_srv {
                    s.stop();
                }
                shared.sni_up.store(false, Ordering::SeqCst);
                if let Some(p) = pac {
                    p.stop();
                }
                shared.pac_up.store(false, Ordering::SeqCst);
                return Err(e);
            }
        };
        let _ = shared.supervisor.set(supervisor.clone());
        let updater_handle = updater::spawn(shared.clone());
        let ads_handle = ads::spawn(shared.clone());
        let magic = crate::magic::Worker::start(shared.clone());
        Ok(Core {
            subscription_worker: crate::subscription::Worker::start(shared.clone()),
            shared,
            magic: Mutex::new(Some(magic)),
            supervisor,
            pac: Mutex::new(pac),
            sni: Mutex::new(sni_srv),
            tx,
            checker: Mutex::new(Some(handle)),
            updater: Mutex::new(Some(updater_handle)),
            ads: Mutex::new(Some(ads_handle)),
        })
    }

    pub fn paths(&self) -> &CorePaths {
        &self.shared.paths
    }

    pub fn diagnostic_proxy_ports(&self) -> (u16, u16) {
        let st = self.shared.settings.lock().unwrap();
        (st.main_port, st.antigravity_port)
    }

    pub fn ai_live_routes(&self) -> Option<String> {
        if !self.shared.state.snapshot().singbox.ready { return None; }
        crate::ag_diag::live_routes(&self.shared.secret)
    }

    pub fn magic_probe_port(&self) -> Option<u16> {
        let st = self.shared.settings.lock().unwrap();
        (st.smart_dns.active_google() && st.check_targets.antigravity).then_some(st.antigravity_port)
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
            proxy_link: srv.proxy.map(|s| s.link).unwrap_or_default(),
            presets: st.presets,
            proxy_all_google: st.proxy_all_google,
            smart_dns: st.smart_dns,
            custom_domains: st.custom_domains,
            ads_allow: st.ads_allow,
            check_targets: st.check_targets,
            main_port: st.main_port,
            antigravity_port: st.antigravity_port,
        }
    }

    /// Сохранить настройки из окна «Настройки Hop»: серверы, пресеты, свои домены, цели проверки и порты.
    pub fn save_config(&self, input: UserConfig) -> Result<()> {
        self.save_config_with_profile(input, None)
    }

    fn save_config_with_profile(&self, input: UserConfig, imported: Option<&Settings>) -> Result<()> {
        let _serial = self.shared.server_lock.lock().unwrap();
        self.save_locked(input, imported)
    }

    pub(crate) fn save_locked(&self, input: UserConfig, imported: Option<&Settings>) -> Result<()> {
        // Do not apply unrelated DNS options before the Smart DNS route and
        // the selected servers have passed validation.
        let apply_import = |st: &mut Settings| {
            if let Some(settings) = imported {
                st.dns_server.clone_from(&settings.dns_server);
                st.dns_bootstrap.clone_from(&settings.dns_bootstrap);
                if settings.check_interval_sec > 0 {
                    st.check_interval_sec = settings.check_interval_sec;
                }
            }
        };
        validate_ports(input.main_port, input.antigravity_port)?;
        if !input.check_targets.any() {
            bail!("Выберите хотя бы один сервис для проверки (Anthropic, OpenAI или Antigravity)");
        }
        let normalized_ads_allow = normalize_domains(&input.ads_allow)?;

        let own_trimmed = input.own_link.trim();
        let udp_trimmed = input.udp_link.trim();
        let proxy_trimmed = input.proxy_link.trim();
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
        let unchanged_proxy = old_servers.proxy.as_ref().filter(|old| {
            !proxy_trimmed.is_empty() && old.link.trim() == proxy_trimmed
        });
        let proxy_chk_port = self.shared.proxy_check_port.load(Ordering::SeqCst);
        let proxy_parsed = if proxy_trimmed.is_empty() {
            None
        } else {
            let p = if unchanged_proxy.is_some() {
                ProxyLink::parse(proxy_trimmed)?
            } else {
                ProxyLink::parse_and_probe(proxy_trimmed)?
            };
            if p.conflicts_with_hop_ports(input.main_port, input.antigravity_port, &[proxy_chk_port]) {
                bail!(
                    "Внешний прокси не может указывать на локальный порт Hop ({})",
                    p.port
                );
            }
            Some(p)
        };

        let (old_main_port, cur_exit) = {
            let st = self.shared.settings.lock().unwrap();
            (st.main_port, st.exit)
        };

        let mut new_servers = Servers {
            fallback: None,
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
            proxy: unchanged_proxy.cloned().or_else(|| {
                proxy_parsed.as_ref().map(|p| {
                    let link = p.normalized_link();
                    let name = old_servers
                        .proxy
                        .as_ref()
                        .filter(|old| old.link.trim() == link)
                        .map(|old| old.name.clone())
                        .unwrap_or_else(|| p.display_name());
                    OwnServer { link, name }
                })
            }),
        };

        if old_servers.own == new_servers.own && old_servers.own_udp == new_servers.own_udp {
            new_servers.fallback = old_servers.fallback.clone();
        }
        let fallback = parse_fallback(&new_servers);
        singbox_config::validate_smart_dns_relays(&input.smart_dns, own_parsed.as_ref(), udp_parsed.as_ref())?;
        let next_exit = match cur_exit {
            ExitSetting::Own if own_parsed.is_none() => ExitSetting::Auto,
            ExitSetting::OwnUdp if udp_parsed.is_none() => ExitSetting::Auto,
            ExitSetting::Proxy if proxy_parsed.is_none() => ExitSetting::Auto,
            other => other,
        };

        let effective_domains = {
            let mut probe_st = Settings::default();
            probe_st.presets = input.presets;
            probe_st.custom_domains = input.custom_domains.clone();
            probe_st.effective_domains()
        };

        let subscription_active = crate::subscription::active(&self.shared.paths)?;
        if new_servers.is_empty() && !subscription_active {
            self.shared.config_gen.fetch_add(1, Ordering::SeqCst);
            new_servers.save(&self.shared.paths.servers())?;
            {
                let mut st = self.shared.settings.lock().unwrap();
                apply_import(&mut st);
                st.main_port = input.main_port;
                st.antigravity_port = input.antigravity_port;
                st.presets = input.presets;
                st.proxy_all_google = input.proxy_all_google;
                st.smart_dns = input.smart_dns.clone();
                st.custom_domains = input.custom_domains;
                st.ads_allow = normalized_ads_allow;
                st.check_targets = input.check_targets;
                st.exit = ExitSetting::Auto;
                st.save(&self.shared.paths.settings())?;
            }
            *self.shared.servers.lock().unwrap() = new_servers;
            self.shared.update_sni_routing(
                &effective_domains,
                input.proxy_all_google,
                input.smart_dns.active_google(),
                input.main_port,
                input.antigravity_port,
            );
            *self.shared.pac_body.lock().unwrap() = pac::pac_text_with_smart_dns(
                input.main_port,
                input.antigravity_port,
                &effective_domains,
                input.proxy_all_google,
                &input.smart_dns,
            );
            self.supervisor
                .set_ports(supervisor_ports(input.main_port, input.antigravity_port));
            self.supervisor.pause();
            let _ = fs::remove_file(self.shared.paths.sing_box_config());
            {
                let _sp = self.shared.sysproxy_lock.lock().unwrap();
                if can_use_sysproxy(&self.shared) && self.shared.platform.sysproxy_is_applied() {
                    if let Err(e) = self
                        .shared
                        .platform
                        .sysproxy_restore(&self.shared.paths, old_main_port)
                    {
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
                s.fallback_name = None;
                s.fallback_check = None;
                s.proxy_name = None;
                s.own_check = None;
                s.own_udp_check = None;
                s.proxy_check = None;
                s.checked_at = None;
                s.current = None;
                s.subscription_active = false;
                s.subscription_healthy = None;
                s.config_error = None;
            });
            log("все серверы удалены");
            let _ = self.tx.send(Msg::ServerChanged);
            return Ok(());
        }

        let default_exit = pick_default_exit(
            next_exit,
            own_parsed.is_some(),
            udp_parsed.is_some(),
            proxy_parsed.is_some(),
        );
        let (iface, net_sig) = self.shared.platform.network_snapshot();
        let (ads_opt, dns_in, dns_redirect, dns_server, dns_bootstrap) = {
            let mut st = self.shared.settings.lock().unwrap().clone();
            apply_import(&mut st);
            st.ads_allow = normalized_ads_allow.clone();
            let dns_in = self.shared.dns_in_up.load(Ordering::SeqCst);
            let dns_redirect = dns_in && self.shared.sni_up.load(Ordering::SeqCst);
            let ads = if dns_in {
                ads::current(&self.shared.paths, &st)
            } else {
                None
            };
            (ads, dns_in, dns_redirect, st.dns_server, st.dns_bootstrap)
        };
        let cfg = singbox_config::build_for_paths(
            &Options {
                own: own_parsed.as_ref(),
                own_udp: udp_parsed.as_ref(),
                fallback: fallback.as_ref(),
                proxy: proxy_parsed.as_ref(),
                proxy_check_port: Some(proxy_chk_port),
                default_exit,
                secret: &self.shared.secret,
                bind_interface: iface.as_deref(),
                main_port: input.main_port,
                antigravity_port: input.antigravity_port,
                custom_domains: &effective_domains,
                proxy_all_google: input.proxy_all_google,
                smart_dns: &input.smart_dns,
                ads: ads_opt.as_ref().map(|(p, a)| (p.as_str(), a.as_slice())),
                dns_in,
                dns_redirect,
                dns_server: dns_server.as_deref(),
                dns_bootstrap: dns_bootstrap.as_deref(),
            },
            &self.shared.paths,
        )?;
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
            apply_import(&mut st);
            st.main_port = input.main_port;
            st.antigravity_port = input.antigravity_port;
            st.presets = input.presets;
            st.proxy_all_google = input.proxy_all_google;
            st.smart_dns = input.smart_dns.clone();
            st.custom_domains = input.custom_domains;
            st.ads_allow = normalized_ads_allow;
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
        self.shared.update_sni_routing(
            &effective_domains,
            input.proxy_all_google,
            input.smart_dns.active_google(),
            input.main_port,
            input.antigravity_port,
        );
        *self.shared.pac_body.lock().unwrap() = pac::pac_text_with_smart_dns(
            input.main_port,
            input.antigravity_port,
            &effective_domains,
            input.proxy_all_google,
            &input.smart_dns,
        );
        {
            let mut cur = self.shared.bound_iface.lock().unwrap();
            if *cur != iface {
                log_iface(&iface);
            }
            *cur = iface;
        }
        *self.shared.bound_net_sig.lock().unwrap() = net_sig;
        self.supervisor
            .set_ports(supervisor_ports(input.main_port, input.antigravity_port));
        self.supervisor.restart();

        let own_name = new_servers.own.map(|s| s.name);
        let udp_name = new_servers.own_udp.map(|s| s.name);
        let proxy_name = new_servers.proxy.map(|s| s.name);
        self.shared.state.update(|s| {
            s.setting = saved_exit;
            s.targets = input.check_targets;
            s.own_name = own_name;
            s.own_udp_name = udp_name;
            s.fallback_name = fallback.as_ref()
                .map(|l| stored_name(&new_servers.fallback, l.display_name()));
            s.fallback_check = None;
            s.proxy_name = proxy_name;
            s.own_check = None;
            s.own_udp_check = None;
            s.proxy_check = None;
            s.subscription_active = subscription_active;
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

    /// Сформировать профиль `.hop` из текущих настроек (и серверов, если `include_servers == true`).
    pub fn export_profile(&self, include_servers: bool) -> HopProfile {
        let st = self.shared.settings.lock().unwrap().clone();
        let srv = if include_servers {
            Some(self.shared.servers.lock().unwrap().clone())
        } else {
            None
        };
        HopProfile::new(st, srv)
    }

    /// Экспортировать настройки (и при необходимости серверы) в файл `.hop`.
    pub fn export_profile_to(&self, path: &std::path::Path, include_servers: bool) -> Result<()> {
        let profile = self.export_profile(include_servers);
        profile.write_to_file(path)?;
        log(format!(
            "профиль экспортирован в {} (серверы: {})",
            path.display(),
            if include_servers { "да" } else { "нет" }
        ));
        Ok(())
    }

    /// Импортировать профиль `.hop` из строки JSON и применить настройки.
    pub fn import_profile_str(&self, raw: &str) -> Result<ImportOutcome> {
        let profile = HopProfile::from_json_str(raw)?;
        let current = self.current_config();
        let servers_imported = profile.servers.is_some();
        let (own_link, udp_link, proxy_link) = match &profile.servers {
            Some(s) => (
                s.own.as_ref().map(|x| x.link.clone()).unwrap_or_default(),
                s.own_udp
                    .as_ref()
                    .map(|x| x.link.clone())
                    .unwrap_or_default(),
                s.proxy.as_ref().map(|x| x.link.clone()).unwrap_or_default(),
            ),
            None => (current.own_link, current.udp_link, current.proxy_link),
        };
        let has_any_server =
            !own_link.trim().is_empty() || !udp_link.trim().is_empty() || !proxy_link.trim().is_empty();

        let cfg = UserConfig {
            own_link,
            udp_link,
            proxy_link,
            presets: profile.settings.presets,
            proxy_all_google: profile.settings.proxy_all_google,
            smart_dns: profile.settings.smart_dns.clone(),
            custom_domains: profile.settings.custom_domains.clone(),
            ads_allow: profile.settings.ads_allow.clone(),
            check_targets: profile.settings.check_targets,
            main_port: profile.settings.main_port,
            antigravity_port: profile.settings.antigravity_port,
        };
        self.save_config_with_profile(cfg, Some(&profile.settings))?;

        if profile.settings.ads_block != self.ads_block_enabled() {
            let _ = self.set_ads_block(profile.settings.ads_block);
        }
        if self.shared.platform.supports_sysproxy()
            && profile.settings.system_proxy != self.system_proxy_enabled()
        {
            let _ = self.set_system_proxy(profile.settings.system_proxy);
        }
        if has_any_server {
            let _ = self.set_exit(profile.settings.exit);
        }

        Ok(ImportOutcome {
            servers_imported,
            has_any_server,
        })
    }

    /// Импортировать профиль `.hop` из файла.
    pub fn import_profile_from(&self, path: &std::path::Path) -> Result<ImportOutcome> {
        let profile = HopProfile::read_from_file(path)?;
        let json = profile.to_json_pretty()?;
        let outcome = self.import_profile_str(&json)?;
        log(format!(
            "профиль импортирован из {} (серверы: {})",
            path.display(),
            if outcome.servers_imported { "да" } else { "нет" }
        ));
        Ok(outcome)
    }

    /// «Выход»: Авто / TCP / UDP / Прокси.
    pub fn set_exit(&self, setting: ExitSetting) -> Result<()> {
        let _serial = self.shared.server_lock.lock().unwrap();
        let snap = self.shared.state.snapshot();
        let (has_own, has_udp, has_proxy) = (snap.has_own(), snap.has_own_udp(), snap.has_proxy());
        let target = match setting {
            ExitSetting::Own if !has_own => bail!("TCP-сервер не задан"),
            ExitSetting::Own => Some(ExitKind::Own),
            ExitSetting::OwnUdp if !has_udp => bail!("UDP-сервер не задан"),
            ExitSetting::OwnUdp => Some(ExitKind::OwnUdp),
            ExitSetting::Proxy if !has_proxy => bail!("Сторонний прокси не задан"),
            ExitSetting::Proxy => Some(ExitKind::Proxy),
            ExitSetting::Auto => pick_default_exit(ExitSetting::Auto, has_own, has_udp, has_proxy),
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

    /// Уведомить ядро о смене сетевого подключения / маршрута.
    pub fn notify_network_change(&self) {
        self.shared.net_gen.fetch_add(1, Ordering::SeqCst);
        let _ = self.tx.send(Msg::NetworkChanged);
    }

    /// Уведомить ядро о пробуждении системы после сна / гибернации.
    pub fn notify_wake(&self) {
        self.shared.net_gen.fetch_add(1, Ordering::SeqCst);
        let _ = self.tx.send(Msg::Wake);
    }

    /// Найти запущенные на `127.0.0.1` сторонние прокси, исключая порты самого Hop.
    pub fn detect_local_proxies(&self) -> Vec<DetectedProxy> {
        let st = self.shared.settings.lock().unwrap();
        let proxy_chk = self.shared.proxy_check_port.load(Ordering::SeqCst);
        let excluded = [
            st.main_port,
            st.antigravity_port,
            PORT_CLASH,
            pac::PORT_PAC,
            ExitKind::Own.check_port(),
            ExitKind::OwnUdp.check_port(),
            ExitKind::Fallback.check_port(),
            ExitKind::Proxy.check_port(),
            proxy_chk,
        ];
        crate::proxy_link::detect_local_proxies(&excluded)
    }

    /// Запросить проверку обновлений прямо сейчас.
    pub fn check_updates_now(&self) {
        if let Some(u) = self.updater.lock().unwrap().as_ref() {
            u.check_now();
        }
    }

    /// Сформировать обезличенный диагностический отчёт.
    pub fn diagnostics_report(&self) -> String {
        diag::build_report(&self.shared)
    }

    pub fn system_proxy_enabled(&self) -> bool {
        self.shared.settings.lock().unwrap().system_proxy
    }

    pub fn ads_block_enabled(&self) -> bool {
        self.shared.settings.lock().unwrap().ads_block
    }

    /// Включить или выключить блокировку рекламы через DNS Hop.
    pub fn set_ads_block(&self, on: bool) -> Result<()> {
        let _serial = self.shared.server_lock.lock().unwrap();
        let has_servers = self.shared.state.snapshot().has_any();
        let st_snapshot = {
            let mut st = self.shared.settings.lock().unwrap();
            st.ads_block = on;
            st.save(&self.shared.paths.settings())?;
            st.clone()
        };
        if !self.shared.dns_in_up.load(Ordering::SeqCst) {
            if on {
                log("реклама: включена в настройках, но DNS Hop (127.0.0.2:53) недоступен");
            } else {
                log("реклама: блокировка выключена");
            }
            return Ok(());
        }
        let need_download = on && ads::current(&self.shared.paths, &st_snapshot).is_none();
        if need_download {
            log("реклама: блокировка включена, скачиваю список…");
            if let Some(a) = self.ads.lock().unwrap().as_ref() {
                a.trigger();
            }
            return Ok(());
        }
        if has_servers {
            apply_config_locked(&self.shared)?;
        }
        log(if on {
            "реклама: блокировка включена"
        } else {
            "реклама: блокировка выключена"
        });
        Ok(())
    }

    /// Галочка «Системный прокси для ИИ»: apply/restore и запись в settings.json.
    pub fn set_system_proxy(&self, on: bool) -> Result<()> {
        if on && !self.shared.platform.supports_sysproxy() {
            bail!("Системный прокси не поддерживается на этой платформе");
        }
        let _sp = self.shared.sysproxy_lock.lock().unwrap();
        let main_port = self.shared.settings.lock().unwrap().main_port;
        let snap = self.shared.state.snapshot();
        if on {
            if self.shared.platform.needs_pac_server() && !self.shared.pac_up.load(Ordering::SeqCst) {
                bail!("PAC-сервер не запущен (порт 1403 занят)");
            }
            if snap.has_any() && snap.singbox.ready {
                self.shared.platform.sysproxy_apply(&self.shared.paths)?;
                log("системный прокси: включён");
            } else {
                log("системный прокси: включится после запуска сервера");
            }
        } else if self.shared.platform.supports_sysproxy() {
            if self.shared.platform.sysproxy_is_applied() {
                self.shared
                    .platform
                    .sysproxy_restore(&self.shared.paths, main_port)?;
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
        self.subscription_worker.stop();
        if let Some(mut a) = self.ads.lock().unwrap().take() {
            a.signal_stop();
        }
        if let Some(mut u) = self.updater.lock().unwrap().take() {
            u.signal_stop();
        }
        let _ = self.tx.send(Msg::Stop);
        if let Some(magic) = self.magic.lock().unwrap().take() {
            magic.stop();
        }
        if let Some(h) = self.checker.lock().unwrap().take() {
            let _ = h.join();
        }
        let _serial = self.shared.server_lock.lock().unwrap();
        self.supervisor.stop();
        let _sp = self.shared.sysproxy_lock.lock().unwrap();
        let main_port = self.shared.settings.lock().unwrap().main_port;
        if can_use_sysproxy(&self.shared) && self.shared.platform.sysproxy_is_applied() {
            match self
                .shared
                .platform
                .sysproxy_restore(&self.shared.paths, main_port)
            {
                Ok(()) => log("системный прокси: выключен, прежняя настройка возвращена"),
                Err(e) => log(format!("системный прокси не возвращён: {e}")),
            }
        }
        if let Some(s) = self.sni.lock().unwrap().take() {
            s.stop();
        }
        self.shared.sni_up.store(false, Ordering::SeqCst);
        if let Some(p) = self.pac.lock().unwrap().take() {
            p.stop();
        }
        self.shared.pac_up.store(false, Ordering::SeqCst);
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::state::Level;

    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "hop-core-test-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[derive(Default)]
    struct MockController {
        ports: Mutex<Vec<Vec<u16>>>,
        restart_calls: AtomicUsize,
        pause_calls: AtomicUsize,
        stop_calls: AtomicUsize,
    }

    impl SingBoxController for MockController {
        fn set_ports(&self, ports: Vec<u16>) {
            self.ports.lock().unwrap().push(ports);
        }

        fn restart(&self) {
            self.restart_calls.fetch_add(1, Ordering::SeqCst);
        }

        fn pause(&self) {
            self.pause_calls.fetch_add(1, Ordering::SeqCst);
        }

        fn stop(&self) {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct MockPlatform {
        controller: Arc<MockController>,
        fail_supervisor: bool,
        start_blocked: Mutex<Option<bool>>,
        start_ports: Mutex<Option<Vec<u16>>>,
        sysproxy_calls: AtomicUsize,
    }

    impl MockPlatform {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                controller: Arc::new(MockController::default()),
                fail_supervisor: false,
                start_blocked: Mutex::new(None),
                start_ports: Mutex::new(None),
                sysproxy_calls: AtomicUsize::new(0),
            })
        }

        fn failing() -> Arc<Self> {
            Arc::new(Self {
                controller: Arc::new(MockController::default()),
                fail_supervisor: true,
                start_blocked: Mutex::new(None),
                start_ports: Mutex::new(None),
                sysproxy_calls: AtomicUsize::new(0),
            })
        }
    }

    impl Platform for MockPlatform {
        fn supports_sysproxy(&self) -> bool {
            false
        }

        fn sysproxy_is_applied(&self) -> bool {
            self.sysproxy_calls.fetch_add(1, Ordering::SeqCst);
            false
        }

        fn sysproxy_apply(&self, _paths: &CorePaths) -> Result<()> {
            self.sysproxy_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn sysproxy_restore(&self, _paths: &CorePaths, _main_port: u16) -> Result<()> {
            self.sysproxy_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn needs_pac_server(&self) -> bool {
            false
        }

        fn start_supervisor(
            &self,
            _paths: CorePaths,
            _state: Arc<State>,
            blocked: bool,
            ports: Vec<u16>,
            _on_ready: Box<dyn Fn() + Send + Sync>,
        ) -> Result<Arc<dyn SingBoxController>> {
            if self.fail_supervisor {
                bail!("mock supervisor failed");
            }
            *self.start_blocked.lock().unwrap() = Some(blocked);
            *self.start_ports.lock().unwrap() = Some(ports);
            Ok(self.controller.clone())
        }
    }

    #[test]
    fn start_without_servers_and_shutdown() {
        let dir = temp_dir("empty");
        let paths = CorePaths::with_data_and_bin(&dir, "nonexistent-sing-box-bin");
        let platform = MockPlatform::new();

        let core = Core::start(paths, platform.clone()).unwrap();
        let snap = core.snapshot();
        assert!(!snap.has_any());
        assert_eq!(snap.current, None);
        assert_eq!(snap.config_error, None);
        assert_eq!(snap.level(), Level::Gray);
        assert_eq!(*platform.start_blocked.lock().unwrap(), Some(true));
        assert_eq!(*platform.start_ports.lock().unwrap(), Some(vec![1400, 1414, PORT_CLASH]));

        core.shutdown();
        assert_eq!(platform.controller.stop_calls.load(Ordering::SeqCst), 1);
        assert_eq!(platform.sysproxy_calls.load(Ordering::SeqCst), 0);
        drop(core);
        assert_eq!(platform.controller.stop_calls.load(Ordering::SeqCst), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_checks_multi_component_sing_box_exe_and_supervisor_error() {
        let dir = temp_dir("missing-bin");
        let missing = CorePaths::from_home(&dir);
        let err = Core::start(missing, MockPlatform::new())
            .err()
            .expect("expected missing binary error");
        assert!(err.to_string().contains("sing-box"));

        let paths = CorePaths::with_data_and_bin(&dir, "nonexistent-sing-box-bin");
        let err = Core::start(paths, MockPlatform::failing())
            .err()
            .expect("expected supervisor error");
        assert!(err.to_string().contains("mock supervisor failed"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_config_validates_and_clears_servers() {
        let dir = temp_dir("save-config");
        let paths = CorePaths::with_data_and_bin(&dir, "nonexistent-sing-box-bin");
        let platform = MockPlatform::new();
        let core = Core::start(paths.clone(), platform.clone()).unwrap();

        let mut bad_port = core.current_config();
        bad_port.main_port = 80;
        assert!(core.save_config(bad_port).is_err());

        let mut dup_port = core.current_config();
        dup_port.main_port = 1500;
        dup_port.antigravity_port = 1500;
        assert!(core.save_config(dup_port).is_err());

        let mut no_targets = core.current_config();
        no_targets.check_targets = CheckTargets {
            anthropic: false,
            openai: false,
            antigravity: false,
        };
        assert!(core.save_config(no_targets).is_err());

        let mut bad_link = core.current_config();
        bad_link.own_link = "http://invalid".into();
        assert!(core.save_config(bad_link).is_err());

        let mut bad_allow = core.current_config();
        bad_allow.ads_allow = vec!["not a domain".into()];
        assert!(core.save_config(bad_allow).is_err());

        fs::write(paths.sing_box_config(), b"{}").unwrap();
        let mut clear = core.current_config();
        clear.own_link.clear();
        clear.udp_link.clear();
        clear.main_port = 1500;
        clear.antigravity_port = 1514;
        clear.presets.gemini = true;
        clear.proxy_all_google = true;
        clear.custom_domains = vec!["example.org".into()];
        clear.ads_allow = vec!["https://Metrika.Yandex.ru/".into()];
        clear.check_targets = CheckTargets {
            anthropic: true,
            openai: false,
            antigravity: true,
        };
        core.save_config(clear).unwrap();

        assert!(!paths.sing_box_config().exists());
        assert_eq!(platform.controller.pause_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            platform.controller.ports.lock().unwrap().last().cloned(),
            Some(vec![1500, 1514, PORT_CLASH])
        );
        let cur = core.current_config();
        assert_eq!(cur.main_port, 1500);
        assert_eq!(cur.antigravity_port, 1514);
        assert_eq!(core.shared.sni_antigravity_port.load(Ordering::SeqCst), 1514);
        assert!(cur.presets.gemini);
        assert!(cur.proxy_all_google);
        assert!(Settings::load(&paths.settings()).proxy_all_google);
        assert_eq!(cur.custom_domains, vec!["example.org".to_string()]);
        assert_eq!(cur.ads_allow, vec!["metrika.yandex.ru".to_string()]);
        assert_eq!(
            cur.check_targets,
            CheckTargets { anthropic: true, openai: false, antigravity: true }
        );
        assert_eq!(platform.sysproxy_calls.load(Ordering::SeqCst), 0);

        core.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn magicdns_without_relays_is_rejected_without_writes_and_can_be_disabled() {
        let dir = temp_dir("magicdns");
        let paths = CorePaths::with_data_and_bin(&dir, "nonexistent-sing-box-bin");
        let settings = Settings::default();
        settings.save(&paths.settings()).unwrap();
        let previous_settings = fs::read(paths.settings()).unwrap();
        let platform = MockPlatform::new();
        let core = Core::start(paths.clone(), platform.clone()).unwrap();
        let mut input = core.current_config();
        input.smart_dns.enabled = true;
        let err = core.save_config(input).unwrap_err();
        assert!(err.to_string().contains("свой сервер UDP или TCP"));
        assert_eq!(fs::read(paths.settings()).unwrap(), previous_settings);
        assert!(!paths.servers().exists());
        assert!(!paths.sing_box_config().exists());
        assert!(!core.current_config().smart_dns.enabled);
        let mut bad = core.export_profile(false);
        bad.settings.smart_dns.enabled = true;
        bad.settings.dns_server = Some("unexpected.example".into());
        bad.settings.check_interval_sec = 3600;
        assert!(core.import_profile_str(&bad.to_json_pretty().unwrap()).is_err());
        assert_eq!(fs::read(paths.settings()).unwrap(), previous_settings);
        assert_eq!(core.shared.settings.lock().unwrap().dns_server, None);
        assert_eq!(platform.controller.restart_calls.load(Ordering::SeqCst), 0);
        core.shutdown();
        drop(core);

        Settings { smart_dns: SmartDns { enabled: true, ..Default::default() }, ..settings }
            .save(&paths.settings())
            .unwrap();
        let core = Core::start(paths.clone(), platform.clone()).unwrap();
        assert_eq!(*platform.start_blocked.lock().unwrap(), Some(true));
        let mut input = core.current_config();
        assert!(input.smart_dns.enabled);
        input.smart_dns.enabled = false;
        core.save_config(input).unwrap();
        assert!(!Settings::load(&paths.settings()).smart_dns.enabled);
        assert!(!core.shared.smart_google.load(Ordering::SeqCst));
        assert!(core.snapshot().config_error.is_none());
        core.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_exit_and_unsupported_sysproxy() {
        let dir = temp_dir("exit-sysproxy");
        let paths = CorePaths::with_data_and_bin(&dir, "nonexistent-sing-box-bin");
        let platform = MockPlatform::new();

        let core = Core::start(paths.clone(), platform.clone()).unwrap();
        assert!(core.set_exit(ExitSetting::Own).is_err());
        assert!(core.set_exit(ExitSetting::OwnUdp).is_err());
        core.set_exit(ExitSetting::Auto).unwrap();

        assert!(core.set_system_proxy(true).is_err());
        core.set_system_proxy(false).unwrap();
        assert!(!core.system_proxy_enabled());
        assert_eq!(platform.sysproxy_calls.load(Ordering::SeqCst), 0);
        core.shutdown();
        drop(core);

        // С сохранённым сервером (и отсутствующим sing-box) Core стартует в blocked, но set_exit работает.
        let servers = Servers {
            own: Some(OwnServer {
                link: "trojan://pw@example.com:443?sni=example.com#srv".into(),
                name: "srv".into(),
            }),
            own_udp: None,
            proxy: None,
            fallback: None,
        };
        servers.save(&paths.servers()).unwrap();

        let platform2 = MockPlatform::new();
        let core2 = Core::start(paths, platform2.clone()).unwrap();
        assert!(core2.snapshot().has_own());
        assert!(core2.snapshot().config_error.is_some());
        core2.set_exit(ExitSetting::Own).unwrap();
        assert_eq!(core2.snapshot().setting, ExitSetting::Own);
        assert_eq!(core2.snapshot().current, Some(ExitKind::Own));
        assert!(core2.set_exit(ExitSetting::OwnUdp).is_err());

        core2.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
