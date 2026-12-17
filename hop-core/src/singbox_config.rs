//! Генерация config/sing-box.json.

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::LazyLock;

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::hy2::Hy2Link;
use crate::paths::CorePaths;
use crate::proxy_link::ProxyLink;
use crate::settings::{SmartDns, validate_smart_dns, write_atomic};
use crate::state::ExitKind;
use crate::trojan::TcpLink;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const DEFAULT_MAIN_PORT: u16 = 1400;
pub const PORT_CLASH: u16 = 1402;
pub const DEFAULT_ANTIGRAVITY_PORT: u16 = 1414;
/// Адрес DNS-подмены: DNS на :53 (sing-box) и пересыльщик на :443 (`sni.rs`).
pub const LOCAL_IP: &str = "127.0.0.2";
/// Шифрованный DNS для всех остальных имён (DoH Яндекса) и его начальный адрес.
pub const DOH_SERVER: &str = "common.dot.dns.yandex.net";
pub const DOH_BOOT: &str = "77.88.8.8";

pub const ANTHROPIC: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "clau.de",
    "claude.site",
];
pub const OPENAI: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
];
// Домены сайта, API и медиа из политики YouTube в Hop для Android.
pub const YOUTUBE_HOSTS: &[&str] = &[
    "wide-youtube.l.google.com",
    "youtube-ui.l.google.com",
    "youtube.clients6.google.com",
    "youtube.googleapis.com",
    "youtube.l.google.com",
    "youtube.mtls.googleapis.com",
    "youtubeanalytics.googleapis.com",
    "youtubeembeddedplayer.googleapis.com",
    "youtubei.clients6.google.com",
    "youtubei.googleapis.com",
    "youtubei.mtls.googleapis.com",
    "youtubereporting.googleapis.com",
    "yt3.ggpht.cn",
    "yt3.ggpht.com",
    "yt3.googleusercontent.com",
    "yt4.ggpht.com",
];
pub const YOUTUBE_SUFFIXES: &[&str] = &[
    "googlevideo.com",
    "withyoutube.com",
    "youtu.be",
    "youtube",
    "youtube-nocookie.com",
    "youtube.ae",
    "youtube.al",
    "youtube.am",
    "youtube.at",
    "youtube.az",
    "youtube.ba",
    "youtube.be",
    "youtube.bg",
    "youtube.bh",
    "youtube.bo",
    "youtube.by",
    "youtube.ca",
    "youtube.cat",
    "youtube.ch",
    "youtube.cl",
    "youtube.co",
    "youtube.co.ae",
    "youtube.co.at",
    "youtube.co.cr",
    "youtube.co.hu",
    "youtube.co.id",
    "youtube.co.il",
    "youtube.co.in",
    "youtube.co.jp",
    "youtube.co.ke",
    "youtube.co.kr",
    "youtube.co.ma",
    "youtube.co.nz",
    "youtube.co.th",
    "youtube.co.tz",
    "youtube.co.ug",
    "youtube.co.uk",
    "youtube.co.ve",
    "youtube.co.za",
    "youtube.co.zw",
    "youtube.com",
    "youtube.com.ar",
    "youtube.com.au",
    "youtube.com.az",
    "youtube.com.bd",
    "youtube.com.bh",
    "youtube.com.bo",
    "youtube.com.br",
    "youtube.com.by",
    "youtube.com.co",
    "youtube.com.do",
    "youtube.com.ec",
    "youtube.com.ee",
    "youtube.com.eg",
    "youtube.com.es",
    "youtube.com.gh",
    "youtube.com.gr",
    "youtube.com.gt",
    "youtube.com.hk",
    "youtube.com.hn",
    "youtube.com.hr",
    "youtube.com.jm",
    "youtube.com.jo",
    "youtube.com.kw",
    "youtube.com.lb",
    "youtube.com.lv",
    "youtube.com.ly",
    "youtube.com.mk",
    "youtube.com.mt",
    "youtube.com.mx",
    "youtube.com.my",
    "youtube.com.ng",
    "youtube.com.ni",
    "youtube.com.om",
    "youtube.com.pa",
    "youtube.com.pe",
    "youtube.com.ph",
    "youtube.com.pk",
    "youtube.com.pt",
    "youtube.com.py",
    "youtube.com.qa",
    "youtube.com.ro",
    "youtube.com.sa",
    "youtube.com.sg",
    "youtube.com.sv",
    "youtube.com.tn",
    "youtube.com.tr",
    "youtube.com.tw",
    "youtube.com.ua",
    "youtube.com.uy",
    "youtube.com.ve",
    "youtube.cr",
    "youtube.cz",
    "youtube.de",
    "youtube.dk",
    "youtube.ee",
    "youtube.es",
    "youtube.fi",
    "youtube.fr",
    "youtube.ge",
    "youtube.gr",
    "youtube.gt",
    "youtube.hk",
    "youtube.hr",
    "youtube.hu",
    "youtube.ie",
    "youtube.in",
    "youtube.iq",
    "youtube.is",
    "youtube.it",
    "youtube.jo",
    "youtube.jp",
    "youtube.kr",
    "youtube.kz",
    "youtube.la",
    "youtube.lk",
    "youtube.lt",
    "youtube.lu",
    "youtube.lv",
    "youtube.ly",
    "youtube.ma",
    "youtube.md",
    "youtube.me",
    "youtube.mk",
    "youtube.mn",
    "youtube.mx",
    "youtube.my",
    "youtube.ng",
    "youtube.ni",
    "youtube.nl",
    "youtube.no",
    "youtube.pa",
    "youtube.pe",
    "youtube.ph",
    "youtube.pk",
    "youtube.pl",
    "youtube.pr",
    "youtube.pt",
    "youtube.qa",
    "youtube.ro",
    "youtube.rs",
    "youtube.ru",
    "youtube.sa",
    "youtube.se",
    "youtube.sg",
    "youtube.si",
    "youtube.sk",
    "youtube.sn",
    "youtube.soy",
    "youtube.sv",
    "youtube.tn",
    "youtube.tv",
    "youtube.ua",
    "youtube.ug",
    "youtube.uy",
    "youtube.vn",
    "youtubeeducation.com",
    "youtubefanfest.com",
    "youtubegaming.com",
    "youtubego.co.id",
    "youtubego.co.in",
    "youtubego.com",
    "youtubego.com.br",
    "youtubego.id",
    "youtubego.in",
    "youtubekids.com",
    "youtubemobilesupport.com",
    "yt.be",
    "ytimg.com",
];

pub const YOUTUBE_LOGIN_HOST: &str = "accounts.youtube.com";

pub fn is_youtube(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    host != YOUTUBE_LOGIN_HOST
        && (YOUTUBE_HOSTS.contains(&host.as_str())
            || YOUTUBE_SUFFIXES.iter().any(|suffix| matches_suffix(&host, suffix)))
}

fn matches_suffix(host: &str, suffix: &str) -> bool {
    host == suffix || host.strip_suffix(suffix).is_some_and(|prefix| prefix.ends_with('.'))
}

pub const ANTIGRAVITY_SUFFIXES: &[&str] = &[
    "antigravity.google",
    "antigravity.google.com",
    "googleapis.com",
];
/// Поддомены `*.googleapis.com`, которые не относятся к ИИ/авторизации и могут
/// давать большой или массовый фоновый трафик — пускаем их в `direct`, минуя прокси и подмену DNS.
pub const ANTIGRAVITY_DIRECT_GOOGLEAPIS: &[&str] = &[
    "android.googleapis.com",
    "clientservices.googleapis.com",
    "content-autofill.googleapis.com",
    "content.googleapis.com",
    "docs.googleapis.com",
    "drive.googleapis.com",
    "fcm.googleapis.com",
    "firebaseinstallations.googleapis.com",
    "firebaseremoteconfig.googleapis.com",
    "fonts.googleapis.com",
    "maps.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "photoslibrary.googleapis.com",
    "places.googleapis.com",
    "play.googleapis.com",
    "routes.googleapis.com",
    "safebrowsing.googleapis.com",
    "sheets.googleapis.com",
    "slides.googleapis.com",
    "storage.googleapis.com",
    "translate.googleapis.com",
    "translation.googleapis.com",
    "update.googleapis.com",
    "upload.googleapis.com",
    "www.googleapis.com",
    "youtube.googleapis.com",
    "youtubei.googleapis.com",
];
pub const ANTIGRAVITY_API: &[&str] = &[
    "aicode.googleapis.com",
    "autopush-cloudcode-pa.sandbox.googleapis.com",
    "businessaicode.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "generativelanguage.googleapis.com",
    "jetski-webchannel.googleapis.com",
];
// Для явного IP с распознанным SNI нужно вернуть имя перед resolve.
// Запросы с именем обрабатывает полный список Google, включая новые поддомены.
pub(crate) const GEMINI_WEB: &[&str] = &[
    "gemini.google.com",
    "geminiweb-pa.clients6.google.com",
    "geminiweb-pa.googleapis.com",
    "bard.google.com",
    "policies.google.com",
    "one.google.com",
    "aistudio.google.com",
];
pub(crate) const GOOGLE_USERINFO: &str = "www.googleapis.com";
// Хосты входа в аккаунт Google и обмена токенами.
pub(crate) const GOOGLE_ACCOUNT_HOSTS: &[&str] = &[
    "accounts.google.com",
    "myaccount.google.com",
    "auth.cloud.google",
    "oauth2.googleapis.com",
    "oauth2.mtls.googleapis.com",
    "openidconnect.googleapis.com",
    YOUTUBE_LOGIN_HOST,
    "accounts.blogger.com",
];
// Эти суффиксы действуют только на входе Antigravity. В PAC остаются правила выше.
const ANTIGRAVITY_GOOGLE_SUFFIXES: &[&str] = &[
    "1e100.net",
    "android.com",
    "chrome.com",
    "chromium.org",
    "deps.dev",
    "doubleclick.net",
    "firebasedatabase.app",
    "firebaseio.com",
    "g.co",
    "gcr.io",
    "ggpht.com",
    "gmail.com",
    "goog",
    "google",
    "google-analytics.com",
    "google.com",
    "google.dev",
    "googleadservices.com",
    "googleapis.com",
    "googleblog.com",
    "googlecloud.com",
    "googlehosted.com",
    "googlemail.com",
    "googleplex.com",
    "googlesource.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "gvt6.com",
    "pkg.dev",
    "recaptcha.net",
    "withgoogle.com",
    "youtu.be",
    "youtube-nocookie.com",
    "youtube.com",
    "ytimg.com",
];
// Региональные поисковые домены из https://www.google.com/supported_domains.
const GOOGLE_REGIONAL_SUFFIXES: &str = "\
    ad ae al am as at az ba be bf bg bi bj bs bt by ca cat cd cf cg ch ci cl cm cn co.ao
    co.bw co.ck co.cr co.id co.il co.in co.jp co.ke co.kr co.ls co.ma co.mz co.nz co.th
    co.tz co.ug co.uk co.uz co.ve co.vi co.za co.zm co.zw com.af com.ag com.ar com.au
    com.bd com.bh com.bn com.bo com.br com.bz com.co com.cu com.cy com.do com.ec com.eg
    com.et com.fj com.gh com.gi com.gt com.hk com.jm com.kh com.kw com.lb com.ly com.mm
    com.mt com.mx com.my com.na com.ng com.ni com.np com.om com.pa com.pe com.pg com.ph
    com.pk com.pr com.py com.qa com.sa com.sb com.sg com.sl com.sv com.tj com.tr com.tw
    com.ua com.uy com.vc com.vn cv cz de dj dk dm dz ee es fi fm fr ga ge gg gl gm gr gy
    hn hr ht hu ie im iq is it je jo kg ki kz la li lk lt lu lv md me mg mk ml mn mu mv mw
    ne nl no nr nu pl pn ps pt ro rs ru rw sc se sh si sk sm sn so sr st td tg tl tm tn to
    tt vu ws";

// Адреса обновлений, MCP документации Gemini API и Google Safe Browsing.
const ANTIGRAVITY_GOOGLE_DOMAINS: &[&str] = &[
    "antigravity-auto-updater-insider-974169037036.us-central1.run.app",
    "antigravity-cli-auto-updater-974169037036.us-central1.run.app",
    "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
    "antigravity-ide-auto-updater-974169037036.us-central1.run.app",
    "gemini-api-docs-mcp.dev",
    "ohttp-relay-safebrowsing-chrome.google.fastly-edge.com",
];
pub const SELECTORS: &[&str] = &["claude", "codex", "antigravity", "custom"];

// Выделенные узлы для SMTP, IMAP, POP, FCM, NTP, STUN и DoT могут использовать порты,
// которые SNI-пересыльщик не принимает. В явном прокси для них действует общий маршрут Google.
// https://support.google.com/a/answer/176600
// https://support.google.com/a/answer/16004259
// https://firebase.google.com/docs/cloud-messaging/network-configuration
// https://developers.google.com/time/faq
const GOOGLE_DNS_BYPASS_HOSTS: &[&str] = &[
    "alt1-mtalk.google.com",
    "alt2-mtalk.google.com",
    "alt3-mtalk.google.com",
    "alt4-mtalk.google.com",
    "alt5-mtalk.google.com",
    "alt6-mtalk.google.com",
    "alt7-mtalk.google.com",
    "alt8-mtalk.google.com",
    "aspmx2.googlemail.com",
    "aspmx3.googlemail.com",
    "aspmx4.googlemail.com",
    "aspmx5.googlemail.com",
    "dns.google",
    "imap.gmail.com",
    "imap.googlemail.com",
    "mtalk-dev.google.com",
    "mtalk-staging.google.com",
    "mtalk.google.com",
    "mtalk4.google.com",
    "pop.gmail.com",
    "pop.googlemail.com",
    "smtp-relay.gmail.com",
    "smtp-relay.googlemail.com",
    "smtp.gmail.com",
    "smtp.google.com",
    "smtp.googlemail.com",
    "stun.l.google.com",
    "stun1.l.google.com",
    "stun2.l.google.com",
    "stun3.l.google.com",
    "stun4.l.google.com",
    "time.google.com",
    "time1.google.com",
    "time2.google.com",
    "time3.google.com",
    "time4.google.com",
];
// Покрывает основной и резервные MX, включая alt1.aspmx.l.google.com.
const GOOGLE_DNS_BYPASS_SUFFIXES: &[&str] = &["aspmx.l.google.com", "gmail-smtp-in.l.google.com"];

pub(crate) fn google_dns_bypass(host: &str) -> bool {
    GOOGLE_DNS_BYPASS_HOSTS.contains(&host)
        || GOOGLE_DNS_BYPASS_SUFFIXES
            .iter()
            .any(|suffix| matches_suffix(host, suffix))
}

pub(crate) struct GoogleDomains {
    pub(crate) exact: BTreeSet<&'static str>,
    pub(crate) suffixes: BTreeSet<&'static str>,
}

impl GoogleDomains {
    pub(crate) fn matches(&self, host: &str) -> bool {
        self.exact.contains(host)
            || std::iter::successors(Some(host), |&name| {
                name.split_once('.').map(|(_, rest)| rest)
            })
                .any(|name| self.suffixes.contains(name))
    }
}

pub(crate) fn google_domains() -> &'static GoogleDomains {
    static DOMAINS: LazyLock<GoogleDomains> = LazyLock::new(|| {
        let mut exact: BTreeSet<_> = ANTIGRAVITY_GOOGLE_DOMAINS.iter().copied().collect();
        let mut suffixes: BTreeSet<_> = ANTIGRAVITY_GOOGLE_SUFFIXES.iter().copied().collect();
        for line in include_str!("google_domains.txt").lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(host) = line.strip_prefix("full:") {
                exact.insert(host);
            } else {
                suffixes.insert(line);
            }
        }
        GoogleDomains { exact, suffixes }
    });
    &DOMAINS
}

pub struct Options<'a> {
    pub own: Option<&'a TcpLink>,
    /// UDP-сервер: Hysteria2.
    pub own_udp: Option<&'a Hy2Link>,
    pub fallback: Option<&'a TcpLink>,
    /// Внешний прокси (HTTP / HTTPS / SOCKS).
    pub proxy: Option<&'a ProxyLink>,
    /// Порт проверки внешнего прокси (None -> ExitKind::Proxy.check_port()).
    pub proxy_check_port: Option<u16>,
    /// Выход, выставленный в селекторах по умолчанию.
    pub default_exit: Option<ExitKind>,
    pub secret: &'a str,
    /// Физический адаптер для outbound-подключений к серверу (обход чужого TUN-VPN).
    pub bind_interface: Option<&'a str>,
    pub main_port: u16,
    pub antigravity_port: u16,
    /// Дополнительные пользовательские домены (суффиксы).
    pub custom_domains: &'a [String],
    /// Направлять все известные домены Google через селектор Antigravity.
    pub proxy_all_google: bool,
    pub smart_dns: &'a SmartDns,
    /// Блокировка рекламы: путь к списку (.srs) и исключения. None — выключена.
    pub ads: Option<(&'a str, &'a [String])>,
    /// Включать локальный DNS-сервер (127.0.0.2:53) и DoH-резолвер.
    pub dns_in: bool,
    /// Включать подмену DNS на 127.0.0.2 (false, если 127.0.0.2:443 занят).
    pub dns_redirect: bool,
    /// Пользовательский DoH-сервер (None/пусто -> DOH_SERVER).
    pub dns_server: Option<&'a str>,
    /// Bootstrap IP для DoH (None/пусто -> DOH_BOOT).
    pub dns_bootstrap: Option<&'a str>,
}

/// Сервер в частной сети Tailscale (100.64.0.0/10 или *.ts.net): не привязываем к физическому адаптеру.
fn via_tailscale(host: &str) -> bool {
    if host.ends_with(".ts.net") {
        return true;
    }
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            let o = ip.octets();
            o[0] == 100 && (64..=127).contains(&o[1])
        }
        Err(_) => false,
    }
}

fn mixed(tag: &str, port: u16) -> Value {
    json!({ "type": "mixed", "tag": tag, "listen": "127.0.0.1", "listen_port": port })
}

// Один набор точных имён для PAC, общего входа и прозрачного маршрута DNS/SNI.
pub(crate) fn antigravity_exact_hosts() -> &'static BTreeSet<String> {
    static HOSTS: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
        ANTIGRAVITY_API
            .iter()
            .chain(GOOGLE_ACCOUNT_HOSTS)
            .copied()
            .map(str::to_owned)
            .chain(GOOGLE_REGIONAL_SUFFIXES.split_whitespace().map(|tld| format!("accounts.google.{tld}")))
            .collect()
    });
    &HOSTS
}

fn antigravity_google_suffixes() -> Vec<String> {
    let suffixes = ANTIGRAVITY_GOOGLE_SUFFIXES
        .iter()
        .map(|&suffix| suffix.to_owned())
        .chain(GOOGLE_REGIONAL_SUFFIXES.split_whitespace().map(|tld| format!("google.{tld}")));
    include_absolute_dns_names(suffixes)
}

fn antigravity_google_domains() -> Vec<String> {
    let domains = ANTIGRAVITY_GOOGLE_DOMAINS.iter().chain(GOOGLE_ACCOUNT_HOSTS).copied();
    include_absolute_dns_names(domains.map(str::to_owned))
}

// HTTP CONNECT может передать полное DNS-имя с точкой в конце.
fn include_absolute_dns_names(names: impl Iterator<Item = String>) -> Vec<String> {
    names.flat_map(|name| [format!("{name}."), name]).collect()
}

fn google_ad_filters(google: Value, allow: &[String]) -> Vec<Value> {
    let mut filters = vec![google, json!({ "rule_set": "ads" })];
    if !allow.is_empty() {
        filters.push(json!({ "domain_suffix": allow, "invert": true }));
    }
    filters
}

/// Отдельный временный HTTP-вход, без селекторов, DNS клиента и прямого выхода.
/// Имя цели передаётся серверу. Даже для соединения с самим сервером DNS не нужен.
pub fn strict_fallback(link: &TcpLink, port: u16, interface: Option<&str>) -> Result<Value> {
    let ip = link.host().parse::<std::net::IpAddr>().ok();
    let mut upstream = link.to_outbound();
    if !matches!(ip, Some(ip) if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        || via_tailscale(link.host())
        || upstream["tls"]["enabled"] != true
        || upstream["tls"]["insecure"] == true
        || port < 1024
    {
        bail!("для строгого маршрута нужны IP сервера, проверяемый TLS и свободный порт");
    }
    upstream["tag"] = json!("ag-pinned");
    if let Some(name) = interface {
        upstream["bind_interface"] = json!(name);
    }
    Ok(json!({
        "log": {"disabled": true},
        "inbounds": [{"type":"http","tag":"ag-only","listen":"127.0.0.1","listen_port":port}],
        "outbounds": [upstream],
        "route": {"final":"ag-pinned"}
    }))
}

pub(crate) const MAGIC_SELECTOR: &str = "magic-auto";

const SMART_DNS_SERVER: &str = "smart-dns";
const SMART_DNS_TARGETS: &str = "smart-dns-targets";
const SMART_DNS_GOOGLE: &str = "smart-dns-google";
const ANY_IP: &[&str] = &["0.0.0.0/0", "::/0"];

fn host_match(domains: impl Iterator<Item = String>, suffixes: &[&str]) -> Value {
    json!({
        "domain": include_absolute_dns_names(domains),
        "domain_suffix": include_absolute_dns_names(suffixes.iter().copied().map(str::to_owned))
    })
}

fn google_match() -> Value {
    let google = google_domains();
    json!({
        "domain": include_absolute_dns_names(google.exact.iter().copied().map(str::to_owned)),
        "domain_suffix": include_absolute_dns_names(google.suffixes.iter().copied().map(str::to_owned))
    })
}

fn inline_rule_set(tag: &str, rules: Vec<Value>) -> Value {
    json!({ "type": "inline", "tag": tag, "rules": rules })
}

fn add_smart_dns_rule_sets(rule_sets: &mut Vec<Value>, smart: &SmartDns, google: &Value) {
    let mut targets = Vec::new();
    if smart.active_google() {
        let mut youtube = host_match(YOUTUBE_HOSTS.iter().copied().map(str::to_owned), YOUTUBE_SUFFIXES);
        youtube["invert"] = json!(true);
        let rules = vec![
            json!({ "domain": [YOUTUBE_LOGIN_HOST, format!("{YOUTUBE_LOGIN_HOST}.")] }),
            json!({ "type": "logical", "mode": "and", "rules": [google, youtube] }),
        ];
        // Inline rule-sets cannot refer to other rule-sets.
        rule_sets.push(inline_rule_set(SMART_DNS_GOOGLE, rules.clone()));
        targets.extend(rules);
    }
    for (selected, suffixes) in [(smart.openai, OPENAI), (smart.claude, ANTHROPIC)] {
        if selected {
            targets.push(host_match(std::iter::empty(), suffixes));
        }
    }
    rule_sets.push(inline_rule_set(SMART_DNS_TARGETS, targets));
}

fn add_smart_dns_routes(rules: &mut Vec<Value>, smart: &SmartDns) {
    let mut known_hosts = BTreeSet::new();
    if smart.active_google() {
        known_hosts.extend(antigravity_exact_hosts().iter().map(String::as_str));
        known_hosts.extend(google_domains().exact.iter().copied());
        known_hosts.extend(GEMINI_WEB.iter().copied());
        known_hosts.extend(["www.google.com", "mail.google.com", GOOGLE_USERINFO]);
        known_hosts.retain(|host| !is_youtube(host));
    }
    if smart.openai {
        known_hosts.extend(OPENAI.iter().copied());
        known_hosts.extend(["api.openai.com", "auth.openai.com", "platform.openai.com", "www.chatgpt.com"]);
    }
    if smart.claude {
        known_hosts.extend(ANTHROPIC.iter().copied());
        known_hosts.extend(["api.anthropic.com", "console.anthropic.com", "a-cdn.claude.ai", "www.claude.ai"]);
    }
    // resolve в sing-box работает с адресом назначения. Для CONNECT по IP с
    // известным SNI сначала восстанавливаем имя, сохраняя исходный TLS клиента.
    for host in known_hosts {
        rules.push(json!({
            "type": "logical", "mode": "and",
            "rules": [{"domain": [host, format!("{host}.")]}, {"port": 443, "ip_cidr": ANY_IP}],
            "action": "route-options", "override_address": host
        }));
    }
    // Для остальных IP с распознанным именем выбранного сервиса resolve
    // пропустил бы DNS и молча использовал исходный IP.
    rules.push(json!({
        "type": "logical", "mode": "and",
        "rules": [{"rule_set": SMART_DNS_TARGETS}, {"port": 443, "ip_cidr": ANY_IP}],
        "action": "reject"
    }));
    rules.push(json!({
        "type": "logical", "mode": "and",
        "rules": [{"rule_set": SMART_DNS_TARGETS}, {"port": 443}],
        "action": "resolve", "server": SMART_DNS_SERVER, "strategy": "ipv4_only",
        "timeout": "6s", "disable_optimistic_cache": true
    }));
    // Ошибка resolve прерывает соединение до выбора обычного выхода.
    rules.push(json!({
        "type": "logical", "mode": "and",
        "rules": [{"rule_set": SMART_DNS_TARGETS}, {"port": 443}],
        "outbound": MAGIC_SELECTOR
    }));
}

fn smart_dns_server(endpoint: &url::Url) -> Value {
    let host = endpoint.host_str().expect("validated Smart DNS endpoint");
    let host = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host);
    json!({
        "type": "https", "tag": SMART_DNS_SERVER, "server": host,
        "server_port": endpoint.port_or_known_default().expect("validated HTTPS endpoint"),
        "path": endpoint.path(), "detour": MAGIC_SELECTOR,
        "tls": {"enabled": true, "server_name": host}
    })
}

pub fn build(o: &Options) -> Value {
    let endpoint = o.smart_dns.enabled.then(|| {
        o.smart_dns.endpoint().expect("validated Smart DNS endpoint")
    });
    build_config(o, endpoint.as_ref())
}

fn build_config(o: &Options, smart_endpoint: Option<&url::Url>) -> Value {
    let smart = o.smart_dns;
    let mut inbounds = vec![
        mixed("main", o.main_port),
        mixed("antigravity-client", o.antigravity_port),
    ];
    if o.dns_in {
        inbounds.push(json!({ "type": "direct", "tag": "dns-in", "listen": LOCAL_IP, "listen_port": 53 }));
    }
    let mut outbounds = vec![];
    let mut group: Vec<&str> = vec![];
    let mut rules = if smart.enabled {
        // Для CONNECT по имени на HTTPS берём само имя назначения. Для IP
        // распознаём SNI, чтобы исключения YouTube действовали и в этом случае.
        vec![json!({
            "type": "logical", "mode": "or",
            "rules": [{"port": 443, "invert": true}, {"ip_cidr": ANY_IP}],
            "action": "sniff"
        })]
    } else {
        vec![json!({ "action": "sniff" })]
    };
    if o.dns_in {
        rules.push(json!({ "inbound": "dns-in", "action": "hijack-dns" }));
    }

    for (link, kind, inbound) in [
        (o.own, ExitKind::Own, "chk-own"),
        (o.fallback, ExitKind::Fallback, "chk-fallback"),
    ] {
        let Some(own) = link else { continue };
        inbounds.push(mixed(inbound, kind.check_port()));
        let mut ob = own.to_outbound();
        ob["tag"] = json!(kind.tag());
        if let Some(name) = o.bind_interface.filter(|_| !via_tailscale(own.host())) {
            ob["bind_interface"] = json!(name);
        }
        if o.dns_in && own.host().ends_with(".ts.net") {
            ob["domain_resolver"] = json!("ts-dns");
        }
        outbounds.push(ob);
        group.push(kind.tag());
        rules.push(json!({ "inbound": inbound, "outbound": kind.tag() }));
    }
    if let Some(udp) = o.own_udp {
        inbounds.push(mixed("chk-own-udp", ExitKind::OwnUdp.check_port()));
        let mut ob = udp.to_outbound();
        if let Some(name) = o.bind_interface.filter(|_| !via_tailscale(&udp.host)) {
            ob["bind_interface"] = json!(name);
        }
        if o.dns_in && udp.host.ends_with(".ts.net") {
            ob["domain_resolver"] = json!("ts-dns");
        }
        outbounds.push(ob);
        group.push(ExitKind::OwnUdp.tag());
        rules.push(json!({ "inbound": "chk-own-udp", "outbound": ExitKind::OwnUdp.tag() }));
    }
    if let Some(proxy) = o.proxy {
        let p_port = o.proxy_check_port.unwrap_or_else(|| ExitKind::Proxy.check_port());
        inbounds.push(mixed("chk-proxy", p_port));
        let mut ob = proxy.to_outbound(ExitKind::Proxy.tag());
        if let Some(name) = o
            .bind_interface
            .filter(|_| !proxy.is_loopback_or_local() && !via_tailscale(&proxy.host))
        {
            ob["bind_interface"] = json!(name);
        }
        if o.dns_in && proxy.host.ends_with(".ts.net") {
            ob["domain_resolver"] = json!("ts-dns");
        }
        outbounds.push(ob);
        group.push(ExitKind::Proxy.tag());
        rules.push(json!({ "inbound": "chk-proxy", "outbound": ExitKind::Proxy.tag() }));
    }

    if group.is_empty() {
        group.push("direct");
    }

    let default_tag = match o.default_exit {
        Some(ExitKind::Fallback) if o.fallback.is_some() => ExitKind::Fallback.tag(),
        Some(ExitKind::Own) if o.own.is_some() => ExitKind::Own.tag(),
        Some(ExitKind::OwnUdp) if o.own_udp.is_some() => ExitKind::OwnUdp.tag(),
        Some(ExitKind::Proxy) if o.proxy.is_some() => ExitKind::Proxy.tag(),
        _ => group[0],
    };

    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    for name in SELECTORS {
        outbounds.push(json!({
            "type": "selector",
            "tag": name,
            "outbounds": group,
            "default": default_tag,
            "interrupt_exist_connections": false,
        }));
    }

    if smart.enabled {
        // В отдельной группе не может оказаться сторонний прокси или прямой выход,
        // даже при ручном выборе прокси для остальных приложений.
        let relays: Vec<&str> = [ExitKind::OwnUdp, ExitKind::Own].into_iter()
            .map(ExitKind::tag).filter(|tag| group.contains(tag)).collect();
        outbounds.push(json!({
            "type": "selector", "tag": MAGIC_SELECTOR,
            "outbounds": relays, "default": relays.first(),
            "interrupt_exist_connections": true
        }));
    }

    let google = (o.proxy_all_google || smart.active_google()).then(google_match);
    if let Some((_, allow)) = o.ads
        && let Some(google) = &google
    {
        // HTTP CONNECT и SOCKS могут передать имя без запроса к DNS Hop.
        let matched = if o.proxy_all_google { google.clone() } else { json!({"rule_set": SMART_DNS_GOOGLE}) };
        rules.push(json!({
            "type": "logical",
            "mode": "and",
            "rules": google_ad_filters(matched, allow),
            "action": "reject",
        }));
    }
    if smart.enabled {
        add_smart_dns_routes(&mut rules, smart);
    }
    // На 443 сначала нужен resolve. На остальных портах оставляем тот же
    // защищённый выход без подмены адреса. Правило стоит до общих маршрутов
    // Google и подписки и исключает YouTube, кроме входа в аккаунт.
    if smart.active_google() {
        rules.push(json!({ "rule_set": SMART_DNS_GOOGLE, "outbound": MAGIC_SELECTOR }));
    }
    if o.proxy_all_google {
        let mut matched = google.clone().expect("all Google enabled");
        matched["outbound"] = json!("antigravity");
        rules.push(matched);
    } else {
        rules.push(json!({
            "domain_suffix": include_absolute_dns_names(
                ANTIGRAVITY_DIRECT_GOOGLEAPIS.iter().copied().map(str::to_owned),
            ),
            "outbound": "direct",
        }));
        rules.push(json!({
            "inbound": "antigravity-client",
            "domain": antigravity_google_domains(),
            "domain_suffix": antigravity_google_suffixes(),
            "outbound": "antigravity",
        }));
    }
    // На выделенном входе Antigravity защищаем и публичный IP без имени.
    // Если sniff уже распознал имя (например, YouTube), сохраняем прежний
    // маршрут для него. LAN и соединения на основном входе не затрагиваем.
    let ag_public_ip = json!({
        "type":"logical", "mode":"and",
        "rules":[
            {"inbound":"antigravity-client"},
            {"ip_cidr":ANY_IP},
            {"ip_is_private":true,"invert":true}
        ],
        "outbound":"antigravity"
    });
    if smart.active_google() {
        let mut unnamed = ag_public_ip.clone();
        unnamed["rules"].as_array_mut().unwrap().push(json!({
            "domain_regex": ".+", "invert": true
        }));
        unnamed["outbound"] = json!(MAGIC_SELECTOR);
        rules.push(unnamed);
    }
    rules.push(ag_public_ip);
    rules.push(json!({ "inbound": "antigravity-client", "outbound": "direct" }));
    rules.push(json!({ "domain_suffix": ANTHROPIC, "outbound": "claude" }));
    rules.push(json!({ "domain_suffix": OPENAI, "outbound": "codex" }));
    let exact_hosts = include_absolute_dns_names(antigravity_exact_hosts().iter().cloned());
    rules.push(json!({
        "domain": exact_hosts,
        "domain_suffix": include_absolute_dns_names(ANTIGRAVITY_SUFFIXES.iter().copied().map(str::to_owned)),
        "outbound": "antigravity",
    }));
    if !o.custom_domains.is_empty() {
        rules.push(json!({ "domain_suffix": o.custom_domains, "outbound": "custom" }));
    }

    let mut rule_sets: Vec<Value> = o
        .ads
        .filter(|_| o.dns_in || google.is_some())
        .map(|(path, _)| json!({ "type": "local", "tag": "ads", "format": "binary", "path": path }))
        .into_iter()
        .collect();
    if smart.enabled {
        add_smart_dns_rule_sets(&mut rule_sets, smart, google.as_ref().unwrap_or(&Value::Null));
    }
    let (mut dns_val, resolver_tag) = if o.dns_in {
        let ts_hosts: Vec<&str> = o
            .own
            .map(|l| l.host())
            .into_iter()
            .chain(o.fallback.map(|f| f.host()))
            .chain(o.own_udp.map(|u| u.host.as_str()))
            .chain(o.proxy.map(|p| p.host.as_str()))
            .filter(|h| h.ends_with(".ts.net"))
            .collect();
        (dns(o, &exact_hosts, &ts_hosts), "doh")
    } else {
        (
            json!({
                "servers": [
                    { "type": "local", "tag": "local" }
                ],
                "final": "local"
            }),
            "local",
        )
    };

    if let Some(endpoint) = smart_endpoint {
        dns_val["servers"].as_array_mut().unwrap().push(smart_dns_server(endpoint));
    }
    json!({
        "log": { "level": "info", "output": "logs/sing-box.log", "timestamp": true },
        "dns": dns_val,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rule_set": rule_sets,
            "rules": rules,
            "final": "direct",
            "find_process": true,
            "default_domain_resolver": resolver_tag,
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{PORT_CLASH}"),
                "secret": o.secret,
            }
        }
    })
}

fn append_dns_redirect(rules: &mut Vec<Value>, mut matched: Value, suppressed_types: &[&str]) {
    matched["action"] = json!("predefined");
    let mut address = matched.clone();
    address["query_type"] = json!("A");
    address["answer"] = json!([format!("*. 30 IN A {LOCAL_IP}")]);
    rules.push(address);

    if !suppressed_types.is_empty() {
        matched["query_type"] = json!(suppressed_types);
    }
    rules.push(matched);
}

fn smart_dns_lookup() -> Value {
    json!({
        "type": "logical", "mode": "and",
        "rules": [
            {"rule_set": SMART_DNS_TARGETS},
            {
                "domain": GOOGLE_DNS_BYPASS_HOSTS,
                "domain_suffix": GOOGLE_DNS_BYPASS_SUFFIXES,
                "invert": true
            }
        ],
        "server": SMART_DNS_SERVER, "timeout": "6s", "disable_optimistic_cache": true
    })
}

/// Системный резолвер при `dns_in` не используется: если DNS системы указывает на Hop,
/// получилась бы петля. Подмена ведёт на IPv4 и скрывает записи HTTPS/SVCB с ECH.
fn dns(o: &Options, exact_hosts: &[String], ts_hosts: &[&str]) -> Value {
    let smart = o.smart_dns;
    let ads = o.ads.map(|(_, allow)| allow);
    let mut rules = Vec::new();
    if !ts_hosts.is_empty() {
        rules.push(json!({ "domain": ts_hosts, "server": "ts-dns" }));
    }
    if o.dns_redirect {
        let suppressed = &["AAAA", "HTTPS", "SVCB"];
        if o.proxy_all_google || smart.active_google() {
            let google = google_domains();
            let matched = json!({ "domain": google.exact, "domain_suffix": google.suffixes });
            if let Some(allow) = ads {
                let ad_domains = if o.proxy_all_google {
                    matched.clone()
                } else {
                    json!({"rule_set": SMART_DNS_GOOGLE})
                };
                // Исключение антирекламы пропускает Google к подмене DNS и маршруту Hop.
                rules.push(json!({
                    "type": "logical", "mode": "and",
                    "rules": google_ad_filters(ad_domains, allow),
                    "action": "predefined", "rcode": "NXDOMAIN"
                }));
            }
            rules.push(json!({
                "domain": GOOGLE_DNS_BYPASS_HOSTS,
                "domain_suffix": GOOGLE_DNS_BYPASS_SUFFIXES,
                "server": "doh",
            }));
            if o.proxy_all_google {
                append_dns_redirect(&mut rules, matched, suppressed);
            }
        }
        if smart.enabled {
            append_dns_redirect(&mut rules, json!({"rule_set": SMART_DNS_TARGETS}), suppressed);
            rules.push(smart_dns_lookup());
        }
        rules.push(json!({
            "domain_suffix": ANTIGRAVITY_DIRECT_GOOGLEAPIS,
            "server": "doh",
        }));
        let suffixes: Vec<&str> = ANTHROPIC
            .iter()
            .chain(OPENAI)
            .chain(ANTIGRAVITY_SUFFIXES)
            .copied()
            .chain(o.custom_domains.iter().map(String::as_str))
            .collect();
        append_dns_redirect(&mut rules, json!({"domain": exact_hosts, "domain_suffix": suffixes}), &[]);
    }
    if let Some(allow) = ads {
        if !allow.is_empty() && (o.dns_redirect || !smart.enabled) {
            rules.push(json!({ "domain_suffix": allow, "server": "doh" }));
        }
        if !allow.is_empty() && !o.dns_redirect && smart.enabled {
            rules.push(json!({
                "type": "logical", "mode": "and",
                "rules": [{"rule_set": "ads"}, {"domain_suffix": allow, "invert": true}],
                "action": "predefined", "rcode": "NXDOMAIN"
            }));
        } else {
            rules.push(json!({ "rule_set": "ads", "action": "predefined", "rcode": "NXDOMAIN" }));
        }
    }
    if !o.dns_redirect && smart.enabled {
        rules.push(smart_dns_lookup());
    }
    let server = o.dns_server
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DOH_SERVER);
    let boot = o.dns_bootstrap
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DOH_BOOT);
    let mut servers = vec![
        json!({ "type": "https", "tag": "doh", "server": server, "domain_resolver": "boot" }),
        json!({ "type": "udp", "tag": "boot", "server": boot }),
    ];
    if !ts_hosts.is_empty() {
        servers.push(json!({ "type": "udp", "tag": "ts-dns", "server": "100.100.100.100" }));
    }
    json!({
        "servers": servers,
        "rules": rules,
        "final": "doh",
    })
}

/// Случайный секрет clash API: hex, 32 символа.
pub fn random_secret() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("getrandom");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn validate_smart_dns_relays(
    dns: &SmartDns,
    own: Option<&TcpLink>,
    udp: Option<&Hy2Link>,
) -> Result<()> {
    validate_smart_dns(dns, own.is_some() || udp.is_some())?;
    if dns.enabled && (own.is_some_and(|link| {
        let outbound = link.to_outbound();
        outbound["tls"]["enabled"] != true || outbound["tls"]["insecure"] == true
    }) || udp.is_some_and(|link| link.pubkeys.is_empty()))
    {
        bail!("Для Smart DNS нужна проверка TLS на своих серверах UDP и TCP.");
    }
    Ok(())
}

/// Построить конфиг и подставить путь к журналу `paths.sing_box_log()`,
/// если `logs_dir` отличается от стандартного `<data_dir>/logs`.
pub fn build_for_paths(o: &Options, paths: &CorePaths) -> Result<Value> {
    validate_smart_dns_relays(o.smart_dns, o.own, o.own_udp)?;
    if o.fallback.is_some() && [o.main_port, o.antigravity_port, o.proxy_check_port.unwrap_or(1412)]
        .contains(&ExitKind::Fallback.check_port())
    {
        anyhow::bail!("Порт 1415 нужен для проверки резервного сервера");
    }
    if o.fallback.is_some() && o.proxy.is_some_and(|p| {
        p.conflicts_with_hop_ports(o.main_port, o.antigravity_port, &[ExitKind::Fallback.check_port()])
    }) {
        bail!("Адрес прокси совпадает со служебным портом Hop");
    }
    let endpoint = o.smart_dns.enabled.then(|| o.smart_dns.endpoint()).transpose()?;
    let mut cfg = build_config(o, endpoint.as_ref());
    crate::subscription::configure(&mut cfg, paths, o)?;
    if paths.logs_dir != paths.data_dir.join("logs") {
        let log_path = std::path::absolute(paths.sing_box_log())?;
        let Some(log_str) = log_path.to_str() else {
            bail!(
                "путь к журналу содержит некорректные символы UTF-8: {}",
                log_path.display()
            );
        };
        cfg["log"]["output"] = json!(log_str);
    }
    Ok(cfg)
}

/// Записать новый файл, проверить `sing-box check`, при успехе заменить рабочий конфиг.
/// При ошибке старый конфиг остаётся.
pub fn write_and_check(paths: &CorePaths, cfg: &Value) -> Result<()> {
    let new = paths.sing_box_config_new();
    write_atomic(&new, serde_json::to_string_pretty(cfg)?.as_bytes())?;
    std::fs::create_dir_all(&paths.data_dir)?;
    let data_dir = std::path::absolute(&paths.data_dir)?;
    let new_abs = std::path::absolute(&new)?;
    let exe = if paths.sing_box_exe.components().count() > 1 {
        std::path::absolute(&paths.sing_box_exe)?
    } else {
        paths.sing_box_exe.clone()
    };
    let mut cmd = Command::new(&exe);
    cmd.arg("check")
        .arg("-c")
        .arg(&new_abs)
        .current_dir(&data_dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output();
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_file(&new);
            bail!("не удалось запустить sing-box check: {e}");
        }
    };
    if !out.status.success() {
        let _ = std::fs::remove_file(&new);
        if cfg["inbounds"].as_array().is_some_and(|list| list.iter().any(|v|
            v["tag"].as_str().is_some_and(|tag| tag.starts_with("sub-probe-")))) {
            bail!("sing-box не принял настройки. Проверьте параметры серверов и подписку.");
        }
        let mut msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if msg.is_empty() {
            msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
        }
        let msg: String = msg.chars().take(300).collect();
        bail!("sing-box check: {msg}");
    }
    if let Err(e) = std::fs::rename(&new, paths.sing_box_config()) {
        let _ = std::fs::remove_file(&new);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> TcpLink {
        TcpLink::parse(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&pbk=K&sid=a1&sni=www.microsoft.com&flow=xtls-rprx-vision#srv",
        )
        .unwrap()
    }

    fn find<'a>(v: &'a Value, key: &str, tag: &str) -> Option<&'a Value> {
        v[key].as_array()?.iter().find(|x| x["tag"] == tag)
    }

    fn base_opts<'a>() -> Options<'a> {
        static DISABLED: LazyLock<SmartDns> = LazyLock::new(SmartDns::default);
        Options {
            own: None,
            own_udp: None,
            fallback: None,
            proxy: None,
            proxy_check_port: None,
            default_exit: None,
            secret: "s",
            bind_interface: None,
            main_port: DEFAULT_MAIN_PORT,
            antigravity_port: DEFAULT_ANTIGRAVITY_PORT,
            custom_domains: &[],
            proxy_all_google: false,
            smart_dns: &DISABLED,
            ads: None,
            dns_in: false,
            dns_redirect: false,
            dns_server: None,
            dns_bootstrap: None,
        }
    }

    fn matches_test_domain(rule: &Value, host: &str) -> bool {
        let matches = if let Some(rules) = rule["rules"].as_array() {
            assert_eq!(rule["mode"], "and");
            rules.iter().all(|rule| matches_test_domain(rule, host))
        } else {
            let matches_any = |field: &str, is_match: fn(&str, &str) -> bool| {
                rule[field].as_array().is_some_and(|names| {
                    names.iter().any(|name| is_match(host, name.as_str().unwrap()))
                })
            };
            matches_any("domain", |host, name| host == name) || matches_any("domain_suffix", matches_suffix)
        };
        matches != (rule["invert"] == true)
    }

    #[test]
    fn smart_dns_targets_only_selected_services_and_excludes_youtube_except_login() {
        let server = link();
        let hosts = [
            (["mail.google.com", "accounts.google.co.uk", "accounts.youtube.com.",
              "oauth2.mtls.googleapis.com", "gemini.google.com", "www.googleapis.com"], 1),
            (["api.openai.com", "auth.openai.com", "chatgpt.com.", "x.oaistatic.com",
              "assets.oaiusercontent.com", "www.chatgpt.com"], 2),
            (["claude.ai", "api.anthropic.com", "a-cdn.claude.ai", "claude.com",
              "x.claudeusercontent.com", "www.clau.de"], 4),
            (["www.youtube.com.br.", "r1.googlevideo.com", "youtubei.googleapis.com.",
              "yt3.googleusercontent.com", "i.ytimg.com", "youtube.googleapis.com"], 0),
        ];
        for mask in 1..8 {
            let smart = SmartDns {
                enabled: true, google: mask & 1 != 0, openai: mask & 2 != 0, claude: mask & 4 != 0,
                ..Default::default()
            };
            for proxy_all_google in [false, true] {
                let cfg = build(&Options {
                    own: Some(&server), fallback: Some(&server), dns_in: true,
                    dns_redirect: true, proxy_all_google, smart_dns: &smart, ..base_opts()
                });
                let target = find(&cfg["route"], "rule_set", SMART_DNS_TARGETS).unwrap();
                let targets = target["rules"].as_array().unwrap();
                for (names, flag) in hosts {
                    for host in names {
                        assert_eq!(
                            targets.iter().any(|rule| matches_test_domain(rule, host)),
                            flag & mask != 0,
                            "{host}, mask {mask}, all Google {proxy_all_google}"
                        );
                    }
                }
                let rules = cfg["route"]["rules"].as_array().unwrap();
                let i = rules.iter().position(|r| r["server"] == SMART_DNS_SERVER).unwrap();
                assert_eq!(rules[i]["action"], "resolve");
                assert_eq!(rules[i]["rules"][1]["port"], 443);
                assert_eq!(rules[i - 1]["action"], "reject");
                assert_eq!(rules[i - 1]["rules"][1]["ip_cidr"], json!(ANY_IP));
                assert_eq!(rules[i + 1]["outbound"], MAGIC_SELECTOR);
                assert_eq!(rules[i + 1]["rules"], rules[i]["rules"]);
                assert!(rules[..i].iter().any(|rule| rule["inbound"] == "chk-own"));
                assert_eq!(
                    rules[..i].iter().any(|rule| rule["override_address"] == YOUTUBE_LOGIN_HOST),
                    smart.google
                );
                assert!(rules.iter().all(|rule| rule["override_address"] != "youtubei.googleapis.com"));
                let google_route = rules.iter().position(|r| r["rule_set"] == SMART_DNS_GOOGLE);
                assert_eq!(google_route, smart.google.then_some(i + 2));
                if let Some(pos) = google_route {
                    assert_eq!(rules[pos]["outbound"], MAGIC_SELECTOR);
                    assert!(rules[pos].get("port").is_none());
                    assert!(rules[pos].get("inbound").is_none());
                }
                let ag_ip = rules.iter().find(|r| r["rules"][0]["inbound"] == "antigravity-client"
                    && r["rules"][1]["ip_cidr"] == json!(ANY_IP)).unwrap();
                assert_eq!(ag_ip["rules"][2], json!({"ip_is_private":true,"invert":true}));
                assert_eq!(ag_ip["outbound"], if smart.google { MAGIC_SELECTOR } else { "antigravity" });
                if smart.google {
                    assert_eq!(ag_ip["rules"][3], json!({"domain_regex": ".+", "invert":true}));
                }
                assert_eq!(cfg["dns"]["final"], "doh");
                let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
                assert!(dns_rules.iter().any(|rule| {
                    rule["server"] == SMART_DNS_SERVER && rule["rules"][0]["rule_set"] == SMART_DNS_TARGETS
                }));
            }
        }
    }

    #[test]
    fn youtube_exception_matches_android_categories_and_dns_spelling() {
        for host in [
            "WWW.YouTube.com.BR.", "youtubei.mtls.googleapis.com", "yt3.ggpht.com",
            "wide-youtube.l.google.com", "r1.googlevideo.com", "a.ytimg.com", "music.youtube.com",
        ] {
            assert!(is_youtube(host), "{host}");
        }
        for host in ["accounts.youtube.com.", "notyoutube.com", "youtube.com.example.org", "ggpht.com"] {
            assert!(!is_youtube(host), "{host}");
        }
    }

    #[test]
    fn smart_dns_custom_https_uses_its_path_port_tls_and_relay_with_dns_redirect_off() {
        let server = link();
        let smart = SmartDns {
            enabled: true, google: false, openai: true,
            custom_url: Some("https://doh.example.org:8443/tenant/dns-query".into()),
            ..Default::default()
        };
        let cfg = build(&Options { own: Some(&server), dns_in: true, smart_dns: &smart, ..base_opts() });
        let dns = find(&cfg["dns"], "servers", SMART_DNS_SERVER).unwrap();
        assert_eq!(dns["type"], "https");
        assert_eq!(dns["server"], "doh.example.org");
        assert_eq!(dns["server_port"], 8443);
        assert_eq!(dns["path"], "/tenant/dns-query");
        assert_eq!(dns["tls"], json!({"enabled": true, "server_name": "doh.example.org"}));
        assert_eq!(dns["detour"], MAGIC_SELECTOR);
        assert_eq!(cfg["dns"]["rules"][0]["server"], SMART_DNS_SERVER);
        assert!(find(&cfg["route"], "rule_set", SMART_DNS_GOOGLE).is_none());
        assert!(find(&build(&base_opts())["dns"], "servers", SMART_DNS_SERVER).is_none());
    }

    #[test]
    fn magic_selector_never_uses_external_proxy_or_legacy_reserve() {
        let tcp = link();
        let udp = crate::hy2::parse("hy2://pw@192.0.2.1:443?sni=example.org&pubkey-sha256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D").unwrap();
        let proxy = ProxyLink::parse("socks5://127.0.0.1:18888").unwrap();
        let smart = SmartDns { enabled: true, ..Default::default() };
        let disabled = SmartDns::default();
        let mut opts = Options {
            own: Some(&tcp), own_udp: Some(&udp), proxy: Some(&proxy), fallback: Some(&tcp),
            smart_dns: &smart, default_exit: Some(ExitKind::Proxy), ..base_opts()
        };
        for (has_udp, has_tcp, members) in [
            (true, true, json!(["own-udp", "own"])), (true, false, json!(["own-udp"])),
            (false, true, json!(["own"]))
        ] {
            opts.own = has_tcp.then_some(&tcp);
            opts.own_udp = has_udp.then_some(&udp);
            let c = build(&opts);
            let g = find(&c, "outbounds", MAGIC_SELECTOR).unwrap();
            assert_eq!(g["default"], members[0]);
            assert_eq!(g["outbounds"], members);
            assert_eq!(g["interrupt_exist_connections"], true);
            assert!(!SELECTORS.contains(&MAGIC_SELECTOR));
            assert_eq!(find(&c, "outbounds", "codex").unwrap()["default"], "proxy");
        }
        opts.smart_dns = &disabled;
        assert!(!build(&opts).to_string().contains(MAGIC_SELECTOR));
    }

    #[test]
    fn fallback_is_a_separate_tunnel_for_every_selector() {
        let l = link();
        let mut opts = Options {
            own: Some(&l),
            fallback: Some(&l),
            default_exit: Some(ExitKind::Fallback),
            bind_interface: Some("Wi-Fi"),
            ..base_opts()
        };
        let c = build(&opts);
        let ob = find(&c, "outbounds", "fallback").unwrap();
        assert_eq!(ob["bind_interface"], "Wi-Fi");
        assert_eq!(ob["server"], l.host());
        assert_eq!(find(&c, "inbounds", "chk-fallback").unwrap()["listen_port"], 1415);
        assert!(c["route"]["rules"].as_array().unwrap().iter().any(|r|
            r["inbound"] == "chk-fallback" && r["outbound"] == "fallback"
        ));
        for name in SELECTORS {
            let sel = find(&c, "outbounds", name).unwrap();
            assert_eq!(sel["default"], "fallback");
            assert_eq!(sel["outbounds"], json!(["own", "fallback"]));
        }
        opts.main_port = 1415;
        assert!(build_for_paths(&opts, &CorePaths::from_home("test")).is_err());
    }

    #[test]
    fn strict_route_has_one_exit_and_no_local_resolution() {
        let link = TcpLink::parse("trojan://test@192.0.2.19:443?sni=example.org").unwrap();
        let cfg = strict_fallback(&link, 19191, Some("Ethernet")).unwrap();
        assert_eq!(cfg["route"], json!({"final":"ag-pinned"}));
        assert_eq!(cfg["inbounds"][0]["type"], "http");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["outbounds"][0]["tag"], "ag-pinned");
        assert_eq!(cfg["outbounds"][0]["bind_interface"], "Ethernet");
        assert!(cfg.get("dns").is_none());
        for uri in [
            "trojan://test@example.org:443",
            "trojan://test@127.0.0.1:443",
            "trojan://test@192.0.2.19:443?insecure=1",
        ] {
            assert!(strict_fallback(&TcpLink::parse(uri).unwrap(), 19191, None).is_err());
        }
    }

    #[test]
    fn without_server_falls_back_to_direct() {
        let c = build(&base_opts());
        assert_eq!(c["inbounds"].as_array().unwrap().len(), 2);
        let sel = find(&c, "outbounds", "claude").unwrap();
        assert_eq!(sel["outbounds"], json!(["direct"]));
        assert_eq!(sel["default"], "direct");
        assert_eq!(c["route"]["default_domain_resolver"], "local");
        assert_eq!(c["dns"]["final"], "local");
        assert!(find(&c, "inbounds", "dns-in").is_none());
    }

    #[test]
    fn with_servers_ports_and_custom_domains() {
        let l = link();
        let u = crate::hy2::parse(
            "hysteria2://pw@example.com:8443/?sni=www.example.org&obfs=salamander&obfs-password=x&pubkey-sha256=abc%3D",
        )
        .unwrap();
        let custom = vec!["cursor.sh".to_string(), "copilot.github.com".to_string()];
        let c = build(&Options {
            own: Some(&l),
            own_udp: Some(&u),
            default_exit: Some(ExitKind::Own),
            bind_interface: Some("Wi-Fi"),
            main_port: 1500,
            antigravity_port: 1514,
            custom_domains: &custom,
            ..base_opts()
        });
        assert_eq!(find(&c, "inbounds", "main").unwrap()["listen_port"], 1500);
        assert_eq!(find(&c, "inbounds", "antigravity-client").unwrap()["listen_port"], 1514);
        assert_eq!(find(&c, "outbounds", "own").unwrap()["bind_interface"], "Wi-Fi");
        assert_eq!(find(&c, "outbounds", "own-udp").unwrap()["bind_interface"], "Wi-Fi");
        assert!(find(&c, "outbounds", "direct").unwrap().get("bind_interface").is_none());
        let sel = find(&c, "outbounds", "custom").unwrap();
        assert_eq!(sel["outbounds"], json!(["own", "own-udp"]));
        assert_eq!(sel["default"], "own");
        let rules = c["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap()["domain_suffix"], json!(["cursor.sh", "copilot.github.com"]));
        assert_eq!(rules.last().unwrap()["outbound"], "custom");
        // Общий вход должен маршрутизировать accounts.google.com и пр. через antigravity.
        let ag_rule = rules
            .iter()
            .find(|r| r.get("inbound").is_none() && r["domain"].is_array() && r["outbound"] == "antigravity")
            .unwrap();
        let exact = ag_rule["domain"].as_array().unwrap();
        for host in [
            "oauth2.googleapis.com",
            "accounts.google.com.",
            "accounts.google.co.uk.",
            "myaccount.google.com",
        ] {
            assert!(exact.contains(&json!(host)), "{host}");
        }
        assert!(!exact.contains(&json!("mail.google.com")));
    }

    #[test]
    fn no_bind_interface_for_tailscale_server() {
        let l = TcpLink::parse(
            "vless://11111111-2222-3333-4444-555555555555@100.64.0.10:8443?security=reality&pbk=K&sid=a1&sni=www.example.com#ts",
        )
        .unwrap();
        let c = build(&Options {
            own: Some(&l),
            default_exit: Some(ExitKind::Own),
            bind_interface: Some("Wi-Fi"),
            ..base_opts()
        });
        assert!(find(&c, "outbounds", "own").unwrap().get("bind_interface").is_none());
        assert!(via_tailscale("node.example.ts.net"));
        assert!(via_tailscale("100.64.0.1") && via_tailscale("100.127.255.255"));
        assert!(!via_tailscale("100.128.0.1") && !via_tailscale("198.51.100.10") && !via_tailscale("example.com"));
    }

    #[test]
    fn dns_in_ads_and_custom_doh() {
        let allow = vec!["metrika.yandex.ru".to_string()];
        let custom = vec!["cursor.sh".to_string()];
        let c = build(&Options {
            dns_in: true,
            dns_redirect: true,
            ads: Some(("C:/x/ads.srs", &allow)),
            custom_domains: &custom,
            dns_server: Some("dns.google/dns-query"),
            dns_bootstrap: Some("8.8.8.8"),
            ..base_opts()
        });
        assert_eq!(find(&c, "inbounds", "dns-in").unwrap()["listen"], LOCAL_IP);
        assert_eq!(find(&c, "inbounds", "dns-in").unwrap()["listen_port"], 53);
        assert_eq!(c["route"]["rules"][1]["action"], "hijack-dns");
        assert_eq!(c["route"]["default_domain_resolver"], "doh");
        assert_eq!(c["dns"]["final"], "doh");
        assert_eq!(c["dns"]["servers"][0]["server"], "dns.google/dns-query");
        assert_eq!(c["dns"]["servers"][1]["server"], "8.8.8.8");
        assert_eq!(c["route"]["rule_set"][0]["path"], "C:/x/ads.srs");

        let dr = c["dns"]["rules"].as_array().unwrap();
        assert_eq!(dr.len(), 5);
        assert_eq!(dr[0]["server"], "doh");
        assert!(dr[0]["domain_suffix"].as_array().unwrap().contains(&json!("drive.googleapis.com")));
        assert_eq!(dr[1]["answer"], json!(["*. 30 IN A 127.0.0.2"]));
        assert!(dr[2]["domain_suffix"].as_array().unwrap().contains(&json!("chatgpt.com")));
        assert!(dr[2]["domain_suffix"].as_array().unwrap().contains(&json!("cursor.sh")));
        assert_eq!(dr[3]["domain_suffix"], json!(["metrika.yandex.ru"]));
        assert_eq!(dr[4]["rcode"], "NXDOMAIN");

        // При dns_redirect = false подмена выключена, а антиреклама и дефолтный DoH работают.
        let c_no_redir = build(&Options {
            dns_in: true,
            dns_redirect: false,
            ads: Some(("C:/x/ads.srs", &allow)),
            ..base_opts()
        });
        assert_eq!(c_no_redir["dns"]["servers"][0]["server"], DOH_SERVER);
        assert_eq!(c_no_redir["dns"]["servers"][1]["server"], DOH_BOOT);
        let dr2 = c_no_redir["dns"]["rules"].as_array().unwrap();
        assert_eq!(dr2.len(), 2);
        assert_eq!(dr2[1]["rcode"], "NXDOMAIN");

        // Пустой allow не создаёт лишнее правило allow.
        let empty_allow: Vec<String> = Vec::new();
        let c_empty_allow = build(&Options {
            dns_in: true,
            dns_redirect: false,
            ads: Some(("C:/x/ads.srs", &empty_allow)),
            ..base_opts()
        });
        let dr3 = c_empty_allow["dns"]["rules"].as_array().unwrap();
        assert_eq!(dr3.len(), 1);
        assert_eq!(dr3[0]["rcode"], "NXDOMAIN");
    }

    #[test]
    fn antigravity_google_route_covers_client_services() {
        let domains = antigravity_google_domains();
        let suffixes = antigravity_google_suffixes();
        let matches_google = |host: &str| {
            domains.iter().any(|domain| domain == host)
                || suffixes.iter().map(String::as_str).any(|suffix| {
                    host == suffix || host.strip_suffix(suffix).is_some_and(|p| p.ends_with('.'))
                })
        };
        for host in [
            "www.gstatic.com",
            "accounts.google.com",
            "accounts.blogger.com.",
            "auth.cloud.google",
            "oauth2.googleapis.com",
            "www.google.co.uk",
            "www.youtube.com",
        ] {
            assert!(matches_google(host), "{host}");
        }
        for host in ["notgstatic.com", "www.blogger.com", "api.openai.com", "localhost"] {
            assert!(!matches_google(host), "{host}");
        }
    }

    #[test]
    fn all_google_domains_use_the_same_route_on_main_and_antigravity_inputs() {
        let c = build(&Options {
            proxy_all_google: true,
            ..base_opts()
        });
        let rules = c["route"]["rules"].as_array().unwrap();
        let google_rule = &rules[1];
        assert!(google_rule.get("inbound").is_none());
        assert_eq!(google_rule["outbound"], "antigravity");
        assert_eq!(rules[2]["rules"][0]["inbound"], "antigravity-client");
        assert_eq!(rules[2]["rules"][1]["ip_cidr"], json!(["0.0.0.0/0","::/0"]));
        assert_eq!(rules[2]["outbound"], "antigravity");
        assert_eq!(rules[3]["inbound"], "antigravity-client");
        assert_eq!(rules[3]["outbound"], "direct");
        assert_eq!(c["route"]["final"], "direct");

        let google = google_domains();
        for host in [
            "maps.googleapis.com",
            "www.google.co.uk",
            "fonts.gstatic.com",
            "www.youtube.com.br",
            "r1.googlevideo.com",
            "ryan.example.us-central1.run.app",
            "safebrowsing.google.com",
            "antigravity-ide-auto-updater-974169037036.us-central1.run.app",
            "ohttp-relay-safebrowsing-chrome.google.fastly-edge.com",
        ] {
            assert!(google.matches(host), "{host}");
        }
        for host in [
            "notgoogle.com",
            "google.com.example.org",
            "youtube.com.br.example.org",
            "other.google.fastly-edge.com",
            "example.dev",
            "chatgpt.com",
        ] {
            assert!(!google.matches(host), "{host}");
        }
        let suffixes = google_rule["domain_suffix"].as_array().unwrap();
        let domains = google_rule["domain"].as_array().unwrap();
        assert!(suffixes.contains(&json!("googleapis.com.")));
        assert!(suffixes.contains(&json!("google.co.uk.")));
        assert!(domains.contains(&json!("ohttp-relay-safebrowsing-chrome.google.fastly-edge.com.")));
    }

    #[test]
    fn all_google_dns_redirect_preserves_ad_block_and_its_exceptions() {
        let c = build(&Options {
            proxy_all_google: true,
            dns_in: true,
            dns_redirect: true,
            ads: Some(("ads.srs", &["doubleclick.net".into()])),
            ..base_opts()
        });
        let rules = c["dns"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["mode"], "and");
        assert_eq!(rules[0]["rules"][1]["rule_set"], "ads");
        assert_eq!(
            rules[0]["rules"][2],
            json!({ "domain_suffix": ["doubleclick.net"], "invert": true }),
        );
        assert_eq!(rules[0]["rcode"], "NXDOMAIN");
        assert_eq!(rules[2]["query_type"], "A");
        assert_eq!(rules[2]["answer"], json!(["*. 30 IN A 127.0.0.2"]));
        assert_eq!(rules[3]["action"], "predefined");
        assert_eq!(rules[3]["query_type"], json!(["AAAA", "HTTPS", "SVCB"]));
        assert!(rules[3].get("answer").is_none());
        for domain in ["googleapis.com", "doubleclick.net", "googlevideo.com"] {
            for rule in [&rules[0]["rules"][0], &rules[2], &rules[3]] {
                assert!(rule["domain_suffix"].as_array().unwrap().contains(&json!(domain)));
            }
        }
        assert_eq!(rules[4]["server"], "doh");
        assert!(rules[4]["domain_suffix"].as_array().unwrap().contains(&json!("drive.googleapis.com")));
        assert_eq!(rules[7]["server"], "doh");
        assert_eq!(rules[8]["rule_set"], "ads");

        let routes = c["route"]["rules"].as_array().unwrap();
        assert_eq!(routes[2]["action"], "reject");
        assert_eq!(routes[2]["mode"], "and");
        assert_eq!(routes[2]["rules"][1], rules[0]["rules"][1]);
        assert_eq!(routes[2]["rules"][2], rules[0]["rules"][2]);
        assert_eq!(routes[3]["outbound"], "antigravity");
    }

    #[test]
    fn all_google_keeps_normal_dns_for_dedicated_service_hosts() {
        let c = build(&Options {
            proxy_all_google: true,
            dns_in: true,
            dns_redirect: true,
            ..base_opts()
        });
        let dns_rules = c["dns"]["rules"].as_array().unwrap();
        let bypass = &dns_rules[0];
        assert_eq!(bypass["server"], "doh");
        assert!(bypass.get("query_type").is_none());
        for host in [
            "smtp.gmail.com",
            "imap.googlemail.com",
            "smtp.google.com",
            "time1.google.com",
            "mtalk.google.com",
        ] {
            assert!(bypass["domain"].as_array().unwrap().contains(&json!(host)));
            assert!(google_dns_bypass(host));
            assert!(google_domains().matches(host), "{host} still uses the explicit proxy");
        }
        assert!(bypass["domain_suffix"].as_array().unwrap().contains(&json!("aspmx.l.google.com")));
        assert!(google_dns_bypass("alt1.aspmx.l.google.com"));
        assert!(google_dns_bypass("alt2.gmail-smtp-in.l.google.com"));
        assert!(!google_dns_bypass("notaspmx.l.google.com"));
        assert!(!google_dns_bypass("mail.google.com"));
        assert_eq!(dns_rules[1]["query_type"], "A");
        assert_eq!(dns_rules[2]["query_type"], json!(["AAAA", "HTTPS", "SVCB"]));
        assert_eq!(c["dns"]["final"], "doh");
    }

    #[test]
    fn build_for_paths_uses_custom_logs_dir() {
        let opts = base_opts();
        let std_paths = CorePaths::from_home("hop-data");
        let std_cfg = build_for_paths(&opts, &std_paths).unwrap();
        assert_eq!(std_cfg["log"]["output"], "logs/sing-box.log");

        let custom_paths = CorePaths::new("hop-data", "hop-cfg", "custom-logs", "sing-box");
        let custom_cfg = build_for_paths(&opts, &custom_paths).unwrap();
        let expected = std::path::absolute(custom_paths.sing_box_log()).unwrap();
        assert_eq!(custom_cfg["log"]["output"], expected.to_string_lossy().as_ref());
    }

    #[test]
    fn proxy_outbound_respects_local_bind_and_https_sni() {
        let local_https = ProxyLink::parse("https://localhost:8443#LocalProxy").unwrap();
        let c_local = build(&Options {
            proxy: Some(&local_https),
            proxy_check_port: Some(1499),
            default_exit: Some(ExitKind::Proxy),
            bind_interface: Some("Wi-Fi"),
            ..base_opts()
        });
        assert_eq!(find(&c_local, "inbounds", "chk-proxy").unwrap()["listen_port"], 1499);
        let ob_local = find(&c_local, "outbounds", "proxy").unwrap();
        assert_eq!(ob_local["type"], "http");
        assert_eq!(ob_local["server"], "127.0.0.1");
        assert_eq!(ob_local["tls"]["enabled"], true);
        assert_eq!(ob_local["tls"]["server_name"], "localhost");
        assert!(ob_local.get("bind_interface").is_none());
        let sel = find(&c_local, "outbounds", "claude").unwrap();
        assert_eq!(sel["outbounds"], json!(["proxy"]));
        assert_eq!(sel["default"], "proxy");

        let remote_socks = ProxyLink::parse("socks5://user:pass@proxy.example.com:10808").unwrap();
        let c_remote = build(&Options {
            proxy: Some(&remote_socks),
            bind_interface: Some("Wi-Fi"),
            ..base_opts()
        });
        assert_eq!(
            find(&c_remote, "inbounds", "chk-proxy").unwrap()["listen_port"],
            ExitKind::Proxy.check_port()
        );
        let ob_remote = find(&c_remote, "outbounds", "proxy").unwrap();
        assert_eq!(ob_remote["type"], "socks");
        assert_eq!(ob_remote["bind_interface"], "Wi-Fi");
    }
}
