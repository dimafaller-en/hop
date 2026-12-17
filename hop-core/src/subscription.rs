//! User-managed subscription. It never enters Smart DNS or the generic exit pool.
mod monitor;
mod source;

use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Core, CorePaths, settings::write_atomic, singbox_config::Options};

pub(crate) use monitor::Worker;
const GROUPS: [&str; 3] = ["claude", "codex", "antigravity"];
const LABELS: [&str; 3] = ["Claude", "OpenAI", "Antigravity"];
const MAX_SERVERS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choices {
    pub claude: String,
    pub codex: String,
    pub antigravity: String,
}

impl Default for Choices {
    fn default() -> Self {
        Self {
            claude: "off".into(),
            codex: "off".into(),
            antigravity: "off".into(),
        }
    }
}

impl Choices {
    fn modes(&self) -> [&str; 3] {
        [&self.claude, &self.codex, &self.antigravity]
    }

    fn active(&self) -> bool {
        self.modes().iter().any(|&m| m != "off")
    }

    fn validate(&self, count: usize) -> Result<()> {
        for mode in self.modes() {
            if mode == "off" {
                continue;
            }
            ensure!(count > 0, "Сначала импортируйте подписку");
            ensure!(
                mode == "auto" || pin(mode).is_some_and(|n| n < count),
                "Выберите «Авто», обычный маршрут Hop или номер сервера из списка"
            );
        }
        Ok(())
    }
}

fn pin(mode: &str) -> Option<usize> {
    let n = mode.parse::<usize>().ok()?;
    if n.to_string() != mode {
        return None;
    }
    n.checked_sub(1)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub choices: Choices,
    pub servers: Vec<String>,
    pub report: String,
    pub can_refresh: bool,
}

// Private data only, never part of Debug, logs or .hop exports.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Subscription {
    url: Option<String>,
    links: Vec<String>,
    choices: Choices,
}

fn path(paths: &CorePaths) -> PathBuf {
    paths.config().join("subscription.json")
}

fn read(paths: &CorePaths) -> Result<Subscription> {
    let raw = match fs::read(path(paths)) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Subscription::default()),
        result => result.context("Не удалось прочитать подписку Hop")?,
    };
    let sub: Subscription = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("Не удалось прочитать подписку. Импортируйте её заново."))?;
    ensure!(
        sub.links.len() <= MAX_SERVERS,
        "В подписке больше 64 серверов"
    );
    sub.choices.validate(sub.links.len())?;
    Ok(sub)
}

pub(crate) fn redactions(paths: &CorePaths) -> (Vec<String>, Vec<String>) {
    let Ok(sub) = read(paths) else { return Default::default() };
    let mut exact = Vec::new();
    let mut hosts = Vec::new();
    if let Some(url) = sub.url {
        exact.push(url);
    }
    for uri in sub.links {
        if let Ok(out) = source::outbound(&uri) {
            if let Some(host) = out["server"].as_str() {
                hosts.push(host.to_owned());
            }
            for name in ["uuid", "password", "username"] {
                if let Some(value) = out[name].as_str().filter(|value| value.len() >= 4) {
                    exact.push(value.to_owned());
                }
            }
        }
        exact.push(uri);
    }
    (exact, hosts)
}

pub fn active(paths: &CorePaths) -> Result<bool> {
    Ok(read(paths)?.choices.active())
}

fn fingerprint(s: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, s.as_bytes()).as_ref()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn key(link: &str) -> String {
    fingerprint(link.split('#').next().unwrap_or(link))
}

fn probe_password(secret: &str) -> String {
    fingerprint(&format!("subscription-probes:{secret}"))
}

// A refresh can reorder the list. A manual selection must never silently point
// at another server. If a pinned node vanished, keep the last usable list.
fn remap(old: &Subscription, links: &[String]) -> Result<Choices> {
    let mut choices = old.choices.clone();
    for mode in [
        &mut choices.claude,
        &mut choices.codex,
        &mut choices.antigravity,
    ] {
        if let Some(i) = pin(mode) {
            let id = key(&old.links[i]);
            let next = links.iter().position(|link| key(link) == id)
                .context("Выбранного вручную сервера больше нет. Для обновления выберите «Авто» или обычный Hop.")?;
            *mode = (next + 1).to_string();
        }
    }
    Ok(choices)
}

impl Core {
    pub fn subscription_status(&self) -> Status {
        let _guard = self.shared.server_lock.lock().unwrap();
        let Ok(sub) = read(&self.shared.paths) else {
            return Status {
                report: "Не удалось прочитать подписку. Удалите её или импортируйте заново.".into(),
                ..Default::default()
            };
        };
        let settings = self.shared.settings.lock().unwrap().smart_dns.clone();
        let report = self.subscription_worker.report(&sub, &settings);
        Status {
            servers: sub
                .links
                .iter()
                .enumerate()
                .map(|(i, link)| source::label(link, i + 1))
                .collect(),
            choices: sub.choices,
            report,
            can_refresh: sub.url.is_some(),
        }
    }

    pub fn import_subscription(&self, source: &str) -> Result<usize> {
        self.replace_source(source, None)
    }

    pub fn refresh_subscription(&self) -> Result<usize> {
        let previous = read(&self.shared.paths)?;
        let url = previous.url.as_deref().context(
            "Подписка импортирована из текста. Для обновления импортируйте новый список.",
        )?;
        self.replace_source(url, Some(&previous))
    }

    fn replace_source(&self, input: &str, expected: Option<&Subscription>) -> Result<usize> {
        let (url, links) = source::import(input)?;
        ensure!(
            !links.is_empty() && links.len() <= MAX_SERVERS,
            "Нужна подписка с 1–64 подходящими серверами"
        );
        let count = links.len();
        self.update_subscription(|old| {
            ensure!(
                expected.is_none_or(|x| x == old),
                "Подписка изменилась во время обновления. Повторите попытку."
            );
            // Different providers require a fresh, explicit routing choice.
            let choices = if expected.is_some() || (url.is_some() && old.url == url) {
                remap(old, &links)?
            } else {
                Choices::default()
            };
            Ok(Subscription {
                url,
                links,
                choices,
            })
        })?;
        Ok(count)
    }

    pub fn set_subscription(&self, choices: Choices) -> Result<()> {
        self.update_subscription(|old| {
            Ok(Subscription {
                choices,
                ..old.clone()
            })
        })
    }

    pub fn clear_subscription(&self) -> Result<()> {
        // Clearing a corrupt local file must remain possible.
        if read(&self.shared.paths).is_err() {
            let _guard = self.shared.server_lock.lock().unwrap();
            let file = path(&self.shared.paths);
            if read(&self.shared.paths).is_err() {
                let previous = fs::read(&file)?;
                write_atomic(&file, &serde_json::to_vec(&Subscription::default())?)?;
                if let Err(error) = self.save_locked(self.current_config(), None) {
                    write_atomic(&file, &previous)?;
                    return Err(error);
                }
                self.subscription_worker.reset();
                let _ = fs::remove_file(self.shared.paths.config().join("subscription-stats.json"));
                return Ok(());
            }
        }
        self.update_subscription(|_| Ok(Subscription::default()))
    }

    pub fn check_subscription(&self) {
        self.subscription_worker.check();
    }

    fn update_subscription(
        &self,
        change: impl FnOnce(&Subscription) -> Result<Subscription>,
    ) -> Result<()> {
        let _guard = self.shared.server_lock.lock().unwrap();
        let paths = &self.shared.paths;
        let previous = read(paths)?;
        let candidate = change(&previous)?;
        candidate.choices.validate(candidate.links.len())?;
        if candidate == previous {
            self.check_subscription();
            return Ok(());
        }
        let file = path(paths);
        write_atomic(&file, &serde_json::to_vec(&candidate)?)?;
        if (previous.choices.active() || candidate.choices.active())
            && let Err(err) = self.save_locked(self.current_config(), None)
        {
            write_atomic(&file, &serde_json::to_vec(&previous)?)
                .context("Не удалось вернуть прежнюю подписку")?;
            return Err(err);
        }
        if candidate.links.is_empty() {
            let _ = fs::remove_file(paths.config().join("subscription-stats.json"));
            self.subscription_worker.reset();
        }
        self.shared.config_gen.fetch_add(1, Ordering::SeqCst);
        self.shared.state.update(|s| {
            s.subscription_active = candidate.choices.active();
            s.subscription_healthy = None;
        });
        self.check_subscription();
        Ok(())
    }
}

pub(crate) fn configure(cfg: &mut Value, paths: &CorePaths, opts: &Options) -> Result<()> {
    let sub = read(paths)?;
    if !sub.choices.active() {
        return Ok(());
    }
    let standalone = opts.own.is_none() && opts.own_udp.is_none() && opts.proxy.is_none();
    if standalone && sub.choices.modes().contains(&"off") {
        bail!(
            "Без других серверов Hop выберите подписку для всех трёх сервисов или отключите её для всех"
        );
    }
    let tags: Vec<_> = (1..=sub.links.len())
        .map(|i| format!("sub-node-{i}"))
        .collect();
    let occupied: Vec<u64> = cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["listen_port"].as_u64())
        .collect();
    let mut reserved = Vec::new();
    let mut probes = Vec::new();
    let password = probe_password(opts.secret);
    for (i, link) in sub.links.iter().enumerate() {
        let mut server = source::outbound(link)
            .map_err(|_| anyhow::anyhow!("Проверьте сервер №{} в подписке", i + 1))?;
        server["tag"] = json!(tags[i]);
        if let Some(iface) = opts.bind_interface {
            server["bind_interface"] = json!(iface);
        }
        cfg["outbounds"].as_array_mut().unwrap().push(server);
        let inbound = format!("sub-probe-{}", i + 1);
        let port = loop {
            let socket = TcpListener::bind(("127.0.0.1", 0))
                .context("Не удалось выделить порт для проверки подписки")?;
            let port = socket.local_addr()?.port();
            reserved.push(socket);
            if !occupied.contains(&u64::from(port)) {
                break port;
            }
        };
        cfg["inbounds"].as_array_mut().unwrap().push(json!({
            "type":"mixed", "tag":inbound, "listen":"127.0.0.1", "listen_port":port,
            "users":[{"username":"hop","password":password}]
        }));
        probes.push(json!({"inbound":inbound, "outbound":tags[i]}));
    }
    let history = monitor::History::load(paths);
    for (index, mode) in sub.choices.modes().into_iter().enumerate() {
        if mode == "off" {
            continue;
        }
        let selected = pin(mode)
            .or_else(|| history.current(&sub, index))
            .unwrap_or(0);
        let tag = format!("sub-{}", GROUPS[index]);
        cfg["outbounds"].as_array_mut().unwrap().push(json!({
            "type":"selector", "tag": tag, "outbounds":tags,
            "default":tags[selected], "interrupt_exist_connections":false
        }));
        for rule in cfg["route"]["rules"].as_array_mut().unwrap() {
            if rule["outbound"] == GROUPS[index]
                || (standalone && index == 1 && rule["outbound"] == "custom")
            {
                rule["outbound"] = json!(tag);
            }
        }
    }
    cfg["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .splice(0..0, probes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_routes_are_isolated_from_smart_dns_and_manual_exits() {
        use crate::settings::SmartDns;
        use crate::singbox_config::build_for_paths;
        let dir = std::env::temp_dir().join(format!("hop-pool-{}", std::process::id()));
        let paths = CorePaths::from_home(&dir);
        fs::create_dir_all(paths.config()).unwrap();
        let own =
            crate::trojan::TcpLink::parse("trojan://test@relay.example.com:443?sni=example.org")
                .unwrap();
        let smart = SmartDns {
            enabled: true,
            ..Default::default()
        };
        let mut opt = Options {
            own: Some(&own),
            own_udp: None,
            fallback: None,
            proxy: None,
            proxy_check_port: None,
            default_exit: None,
            secret: "test",
            bind_interface: None,
            main_port: 1400,
            antigravity_port: 1414,
            custom_domains: &[],
            proxy_all_google: true,
            smart_dns: &smart,
            ads: None,
            dns_in: false,
            dns_redirect: false,
            dns_server: None,
            dns_bootstrap: None,
        };
        let sub = Subscription {
            url: None,
            links: vec![
                "http://one.example.com:3128".into(),
                "socks5://two.example.com:4040".into(),
            ],
            choices: Choices {
                claude: "auto".into(),
                codex: "2".into(),
                antigravity: "off".into(),
            },
        };
        write_atomic(&path(&paths), &serde_json::to_vec(&sub).unwrap()).unwrap();
        let config = build_for_paths(&opt, &paths).unwrap();
        let out = config["outbounds"].as_array().unwrap();
        let find = |tag: &str| out.iter().find(|o| o["tag"] == tag).unwrap();
        assert_eq!(find("magic-auto")["outbounds"], json!(["own"]));
        assert_eq!(find("sub-codex")["default"], "sub-node-2");
        assert_eq!(
            find("sub-claude")["outbounds"],
            json!(["sub-node-1", "sub-node-2"])
        );
        assert!(out.iter().all(|o| o["tag"] != "sub-antigravity"));
        let probes: Vec<_> = config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v["tag"].as_str().unwrap().starts_with("sub-probe-"))
            .collect();
        assert_eq!(probes.len(), 2);
        assert_ne!(probes[0]["listen_port"], probes[1]["listen_port"]);
        assert!(probes.iter().all(|v| {
            v["listen"] == "127.0.0.1"
                && v["users"][0]["password"]
                    .as_str()
                    .is_some_and(|p| p.len() == 32)
        }));
        opt.own = None;
        let disabled = SmartDns::default();
        opt.smart_dns = &disabled;
        assert!(build_for_paths(&opt, &paths).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn subscription_cannot_override_protected_google_or_antigravity_ip() {
        use crate::settings::{SmartDns, write_atomic};
        use crate::singbox_config::{build_for_paths, MAGIC_SELECTOR};
        let dir = std::env::temp_dir().join(format!("hop-google-sub-{}", std::process::id()));
        let paths = CorePaths::from_home(&dir);
        let sub = Subscription {
            links: vec!["http://one.example.com:3128".into()],
            choices: Choices { antigravity: "auto".into(), ..Default::default() },
            ..Default::default()
        };
        write_atomic(&path(&paths), &serde_json::to_vec(&sub).unwrap()).unwrap();
        let tcp = crate::trojan::TcpLink::parse("trojan://test@relay.example.com:443?sni=example.org").unwrap();
        let proxy = crate::proxy_link::ProxyLink::parse("socks5://127.0.0.1:19080").unwrap();
        for enabled in [false, true] {
            for proxy_all_google in [false, true] {
                let smart_dns = SmartDns { enabled, ..Default::default() };
                let opt = Options {
                    own: Some(&tcp), own_udp: None, fallback: Some(&tcp), proxy: Some(&proxy),
                    proxy_check_port: None, default_exit: Some(crate::state::ExitKind::Proxy),
                    secret: "test", bind_interface: None, main_port: 1500, antigravity_port: 1514,
                    custom_domains: &[], proxy_all_google, smart_dns: &smart_dns, ads: None,
                    dns_in: false, dns_redirect: false, dns_server: None, dns_bootstrap: None,
                };
                let cfg = build_for_paths(&opt, &paths).unwrap();
                let rules = cfg["route"]["rules"].as_array().unwrap();
                let ip = rules.iter().find(|r| r["rules"][0]["inbound"] == "antigravity-client"
                    && r["rules"][1].get("ip_cidr").is_some()).unwrap();
                assert_eq!(ip["outbound"], if enabled { MAGIC_SELECTOR } else { "sub-antigravity" });
                let guarded = rules.iter().position(|r| r["rule_set"] == "smart-dns-google");
                assert_eq!(guarded.is_some(), enabled);
                if let Some(index) = guarded {
                    assert_eq!(rules[index]["outbound"], MAGIC_SELECTOR);
                    assert!(rules[..index].iter().all(|r| r["outbound"] != "sub-antigravity"));
                    let protected = cfg["outbounds"].as_array().unwrap().iter()
                        .find(|r| r["tag"] == MAGIC_SELECTOR).unwrap();
                    assert_eq!(protected["outbounds"], json!(["own"]));
                    assert_eq!(protected["default"], "own");
                }
            }
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn validate_preferences_and_keep_server_identity_across_refresh() {
        let mut sub = Subscription {
            links: vec!["a#one".into(), "b".into()],
            ..Default::default()
        };
        sub.choices.claude = "1".into();
        sub.choices.codex = "auto".into();
        assert_eq!(
            remap(&sub, &["b".into(), "a#renamed".into()])
                .unwrap()
                .claude,
            "2"
        );
        assert!(remap(&sub, &["b".into()]).is_err());
        for bad in ["3", "0", "01", "direct", ""] {
            sub.choices.claude = bad.into();
            assert!(sub.choices.validate(2).is_err());
        }
    }
}
