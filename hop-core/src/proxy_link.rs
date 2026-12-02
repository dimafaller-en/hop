//! Разбор ссылок внешних прокси (HTTP / HTTPS / SOCKS5 / SOCKS4 / SOCKS4a / host:port),
//! автоопределение локальных прокси и генерация outbound для sing-box.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::vless::percent_decode;

const PROBE_TIMEOUT: Duration = Duration::from_millis(250);

/// Стандартные локальные порты сторонних VPN и прокси-клиентов.
const COMMON_PROXY_PORTS: &[u16] = &[
    7890, 7897, 7891, 10808, 10809, 2080, 2081, 12334, 2334, 1080, 1081, 8080, 8888, 9050, 8118,
    3128,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProto {
    Http,
    Https,
    Socks5,
    Socks4,
    Socks4a,
    Auto,
}

impl ProxyProto {
    pub fn scheme(self) -> Option<&'static str> {
        match self {
            ProxyProto::Http => Some("http"),
            ProxyProto::Https => Some("https"),
            ProxyProto::Socks5 => Some("socks5"),
            ProxyProto::Socks4 => Some("socks4"),
            ProxyProto::Socks4a => Some("socks4a"),
            ProxyProto::Auto => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyLink {
    pub proto: ProxyProto,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Исходный SNI для `https://` (например `"localhost"`, даже если `host` нормализован в `"127.0.0.1"`).
    pub sni: Option<String>,
    pub name: Option<String>,
}

// Пароль и логин не должны попадать в журнал случайно.
impl std::fmt::Debug for ProxyLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyLink")
            .field("proto", &self.proto)
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "has_auth",
                &(self.username.is_some() || self.password.is_some()),
            )
            .field("sni", &self.sni)
            .field("name", &self.name)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedProxy {
    pub host: String,
    pub port: u16,
    pub proto: ProxyProto,
    pub needs_auth: bool,
}

impl DetectedProxy {
    pub fn to_link(&self) -> String {
        match self.proto.scheme() {
            Some(scheme) => format!("{scheme}://{}:{}", self.host, self.port),
            None => format!("{}:{}", self.host, self.port),
        }
    }
}

pub fn parse(link: &str) -> Result<ProxyLink> {
    ProxyLink::parse(link)
}

impl ProxyLink {
    /// Разбор ссылки прокси без сетевых запросов.
    /// Для короткого ввода без схемы (`host:port` или `port`) выставляет `ProxyProto::Auto`.
    pub fn parse(link: &str) -> Result<ProxyLink> {
        let raw = link.trim();
        if raw.is_empty() {
            bail!("пустая ссылка прокси");
        }

        // Короткий ввод: только номер порта (например "7890").
        if raw.bytes().all(|b| b.is_ascii_digit()) {
            let port: u16 = raw
                .parse()
                .map_err(|_| anyhow::anyhow!("некорректный порт прокси: «{raw}»"))?;
            if port == 0 {
                bail!("порт прокси не может быть 0");
            }
            return Ok(ProxyLink {
                proto: ProxyProto::Auto,
                host: "127.0.0.1".to_string(),
                port,
                username: None,
                password: None,
                sni: None,
                name: None,
            });
        }

        let has_scheme = raw.contains("://");
        let to_parse = if has_scheme {
            raw.to_string()
        } else {
            format!("http://{raw}")
        };

        let url = url::Url::parse(&to_parse)
            .map_err(|_| anyhow::anyhow!("некорректная ссылка прокси (ожидается http://…, socks5://… или host:port)"))?;

        let proto = if !has_scheme {
            ProxyProto::Auto
        } else {
            match url.scheme().to_ascii_lowercase().as_str() {
                "http" => ProxyProto::Http,
                "https" => ProxyProto::Https,
                "socks5" | "socks" | "socks5h" => ProxyProto::Socks5,
                "socks4" => ProxyProto::Socks4,
                "socks4a" => ProxyProto::Socks4a,
                other => bail!("неподдерживаемая схема прокси: {other}://"),
            }
        };

        let raw_host = url
            .host_str()
            .map(|h| h.trim_matches(['[', ']']).to_string())
            .filter(|h| !h.is_empty());
        let Some(raw_host) = raw_host else {
            bail!("в ссылке прокси нет адреса сервера");
        };

        let port = if !has_scheme {
            match url.port().or_else(|| explicit_http_port_80(raw)) {
                Some(p) if p > 0 => p,
                _ => bail!("в короткой записи прокси должен быть указан порт (например host:7890)"),
            }
        } else {
            match proto {
                ProxyProto::Http => url.port().unwrap_or(80),
                ProxyProto::Https => url.port().unwrap_or(443),
                ProxyProto::Socks5 | ProxyProto::Socks4 | ProxyProto::Socks4a => {
                    url.port().unwrap_or(1080)
                }
                ProxyProto::Auto => unreachable!(),
            }
        };
        if port == 0 {
            bail!("порт прокси не может быть 0");
        }

        let username = (!url.username().is_empty()).then(|| percent_decode(url.username()));
        let password = url
            .password()
            .map(percent_decode)
            .filter(|p| !p.is_empty());

        let q_sni = url
            .query_pairs()
            .find(|(k, v)| k == "sni" && !v.is_empty())
            .map(|(_, v)| v.into_owned());

        let is_localhost = raw_host.eq_ignore_ascii_case("localhost");
        let host = if is_localhost {
            "127.0.0.1".to_string()
        } else {
            raw_host.clone()
        };

        let sni = if proto == ProxyProto::Https {
            q_sni.or_else(|| {
                if raw_host.parse::<IpAddr>().is_err() {
                    Some(raw_host)
                } else {
                    None
                }
            })
        } else {
            q_sni
        };

        let name = url
            .fragment()
            .map(percent_decode)
            .filter(|n| !n.trim().is_empty());

        Ok(ProxyLink {
            proto,
            host,
            port,
            username,
            password,
            sni,
            name,
        })
    }

    /// Разбор ссылки прокси с автоопределением протокола для короткого ввода (`host:port` / `port`),
    /// если порт сейчас доступен. Если порт закрыт, оставляет `ProxyProto::Auto`.
    pub fn parse_and_probe(link: &str) -> Result<ProxyLink> {
        let mut parsed = Self::parse(link)?;
        if parsed.proto == ProxyProto::Auto
            && let Some((proto, _needs_auth)) = probe_port_protocol(&parsed.host, parsed.port)
        {
            parsed.proto = proto;
        }
        Ok(parsed)
    }

    pub fn display_name(&self) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| format!("{}:{}", self.host, self.port))
    }

    /// Нормализованная строка ссылки.
    /// Для `ProxyProto::Auto` не выдумывает схему и возвращает `host:port` (плюс `#name`, если задано).
    pub fn normalized_link(&self) -> String {
        let host_fmt = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };

        let mut out = String::new();
        if let Some(scheme) = self.proto.scheme() {
            out.push_str(scheme);
            out.push_str("://");
        }
        if let Some(ref user) = self.username {
            out.push_str(&percent_encode_component(user));
            if let Some(ref pass) = self.password {
                out.push(':');
                out.push_str(&percent_encode_component(pass));
            }
            out.push('@');
        }
        out.push_str(&format!("{host_fmt}:{}", self.port));
        if self.proto == ProxyProto::Https
            && let Some(ref sni) = self.sni
            && sni != &self.host
        {
            out.push_str("?sni=");
            out.push_str(&percent_encode_component(sni));
        }
        if let Some(ref name) = self.name {
            out.push('#');
            out.push_str(&percent_encode_component(name));
        }
        out
    }

    /// `true`, если адрес указывает на локальную машину (`127.0.0.0/8`, `::1`, `localhost`).
    pub fn is_loopback_or_local(&self) -> bool {
        let clean = self.host.trim_matches(['[', ']']);
        if clean.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return ip.is_loopback();
        }
        false
    }

    /// Защита от петли проксирования: проверяет совпадение локального адреса (включая псевдонимы из hosts) и портов Hop.
    pub fn conflicts_with_hop_ports(
        &self,
        main_port: u16,
        antigravity_port: u16,
        extra_ports: &[u16],
    ) -> bool {
        let port_matches = self.port == main_port
            || self.port == antigravity_port
            || matches!(self.port, 1402 | 1403 | 1411 | 1412 | 1413)
            || extra_ports.contains(&self.port);
        if !port_matches {
            return false;
        }
        if self.is_loopback_or_local() {
            return true;
        }
        use std::net::ToSocketAddrs;
        let clean = self.host.trim_matches(['[', ']']);
        (clean, self.port)
            .to_socket_addrs()
            .map(|addrs| addrs.into_iter().any(|a| a.ip().is_loopback()))
            .unwrap_or(false)
    }

    /// JSON outbound для sing-box 1.14.4 с указанным тегом.
    pub fn to_outbound(&self, tag: &str) -> Value {
        let effective_proto = match self.proto {
            ProxyProto::Auto => {
                if matches!(self.port, 1080 | 10808 | 9050) {
                    ProxyProto::Socks5
                } else {
                    ProxyProto::Http
                }
            }
            other => other,
        };

        let mut out = match effective_proto {
            ProxyProto::Http | ProxyProto::Https => {
                let mut obj = json!({
                    "type": "http",
                    "tag": tag,
                    "server": self.host,
                    "server_port": self.port,
                });
                if effective_proto == ProxyProto::Https {
                    let mut tls = json!({ "enabled": true });
                    if let Some(ref sni) = self.sni {
                        tls["server_name"] = json!(sni);
                    }
                    obj["tls"] = tls;
                }
                obj
            }
            ProxyProto::Socks5 => json!({
                "type": "socks",
                "tag": tag,
                "server": self.host,
                "server_port": self.port,
                "version": "5",
            }),
            ProxyProto::Socks4 => json!({
                "type": "socks",
                "tag": tag,
                "server": self.host,
                "server_port": self.port,
                "version": "4",
            }),
            ProxyProto::Socks4a => json!({
                "type": "socks",
                "tag": tag,
                "server": self.host,
                "server_port": self.port,
                "version": "4a",
            }),
            ProxyProto::Auto => unreachable!(),
        };

        if let Some(ref user) = self.username {
            out["username"] = json!(user);
        }
        if let Some(ref pass) = self.password {
            out["password"] = json!(pass);
        }

        out
    }
}

/// Проверяет, какой прокси-протокол слушает на `host:port` (SOCKS5 или HTTP).
/// Возвращает `Some((proto, needs_auth))`, если порт отвечает как прокси.
pub fn probe_port_protocol(host: &str, port: u16) -> Option<(ProxyProto, bool)> {
    let addr = resolve_first(host, port)?;

    if let Some(needs_auth) = probe_socks5(addr) {
        return Some((ProxyProto::Socks5, needs_auth));
    }
    if let Some(needs_auth) = probe_http(addr) {
        return Some((ProxyProto::Http, needs_auth));
    }
    None
}

/// Сканирует стандартные локальные порты сторонних VPN на `127.0.0.1`, пропуская `excluded_ports`.
pub fn detect_local_proxies(excluded_ports: &[u16]) -> Vec<DetectedProxy> {
    let mut found = Vec::new();
    for &port in COMMON_PROXY_PORTS {
        if excluded_ports.contains(&port) {
            continue;
        }
        if let Some((proto, needs_auth)) = probe_port_protocol("127.0.0.1", port) {
            found.push(DetectedProxy {
                host: "127.0.0.1".to_string(),
                port,
                proto,
                needs_auth,
            });
        }
    }
    found
}

fn resolve_first(host: &str, port: u16) -> Option<SocketAddr> {
    let clean = host.trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    (clean, port).to_socket_addrs().ok()?.next()
}

fn probe_socks5(addr: SocketAddr) -> Option<bool> {
    let mut stream = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROBE_TIMEOUT));

    // Предлагаем 2 метода: 0x00 (без авторизации) и 0x02 (логин/пароль).
    stream.write_all(&[0x05, 0x02, 0x00, 0x02]).ok()?;
    let mut buf = [0u8; 2];
    let n = stream.read(&mut buf).ok()?;
    if n < 2 || buf[0] != 0x05 {
        return None;
    }
    match buf[1] {
        0x00 => Some(false),
        0x02 | 0xFF => Some(true),
        _ => Some(false),
    }
}

fn probe_http(addr: SocketAddr) -> Option<bool> {
    let mut stream = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROBE_TIMEOUT));

    stream
        .write_all(b"CONNECT 127.0.0.1:0 HTTP/1.1\r\nHost: 127.0.0.1:0\r\n\r\n")
        .ok()?;
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let resp = String::from_utf8_lossy(&buf[..n]);
    let first_line = resp.lines().next()?;
    let rest = first_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| first_line.strip_prefix("HTTP/1.0 "))?;
    let code: u16 = rest.get(..3)?.parse().ok()?;

    if matches!(code, 200 | 407 | 502 | 503) {
        return Some(code == 407);
    }
    if matches!(code, 400 | 403) {
        let lower = resp.to_ascii_lowercase();
        if lower.contains("proxy-authenticate:")
            || lower.contains("proxy-agent:")
            || lower.contains("\nvia:")
        {
            return Some(false);
        }
    }
    None
}

fn explicit_http_port_80(raw: &str) -> Option<u16> {
    let authority = raw.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (_, port_str) = host_port.rsplit_once(':')?;
    (port_str == "80").then_some(80)
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parse_all_schemes() {
        let p_http = ProxyLink::parse("http://user:pass@10.0.0.1:8080#Work").unwrap();
        assert_eq!(p_http.proto, ProxyProto::Http);
        assert_eq!(p_http.host, "10.0.0.1");
        assert_eq!(p_http.port, 8080);
        assert_eq!(p_http.username.as_deref(), Some("user"));
        assert_eq!(p_http.password.as_deref(), Some("pass"));
        assert_eq!(p_http.name.as_deref(), Some("Work"));

        let p_https = ProxyLink::parse("https://proxy.example.com:8443").unwrap();
        assert_eq!(p_https.proto, ProxyProto::Https);
        assert_eq!(p_https.host, "proxy.example.com");
        assert_eq!(p_https.port, 8443);
        assert_eq!(p_https.sni.as_deref(), Some("proxy.example.com"));

        for scheme in ["socks5", "socks", "socks5h"] {
            let p = ProxyLink::parse(&format!("{scheme}://127.0.0.1:10808")).unwrap();
            assert_eq!(p.proto, ProxyProto::Socks5);
            assert_eq!(p.port, 10808);
        }

        let p_s4 = ProxyLink::parse("socks4://127.0.0.1:1080").unwrap();
        assert_eq!(p_s4.proto, ProxyProto::Socks4);

        let p_s4a = ProxyLink::parse("socks4a://127.0.0.1:1080").unwrap();
        assert_eq!(p_s4a.proto, ProxyProto::Socks4a);
    }

    #[test]
    fn parse_short_inputs() {
        let p_port = ProxyLink::parse("7890").unwrap();
        assert_eq!(p_port.proto, ProxyProto::Auto);
        assert_eq!(p_port.host, "127.0.0.1");
        assert_eq!(p_port.port, 7890);
        assert_eq!(p_port.normalized_link(), "127.0.0.1:7890");

        let p_host_port = ProxyLink::parse("192.168.1.10:3128").unwrap();
        assert_eq!(p_host_port.proto, ProxyProto::Auto);
        assert_eq!(p_host_port.host, "192.168.1.10");
        assert_eq!(p_host_port.port, 3128);
        assert_eq!(p_host_port.normalized_link(), "192.168.1.10:3128");

        let p_port_80 = ProxyLink::parse("example.com:80").unwrap();
        assert_eq!(p_port_80.proto, ProxyProto::Auto);
        assert_eq!(p_port_80.host, "example.com");
        assert_eq!(p_port_80.port, 80);

        let p_special = ProxyLink::parse("http://u%401:p%232%3A3@127.0.0.1:8080#My%20Proxy").unwrap();
        assert_eq!(p_special.username.as_deref(), Some("u@1"));
        assert_eq!(p_special.password.as_deref(), Some("p#2:3"));
        let reparsed_special = ProxyLink::parse(&p_special.normalized_link()).unwrap();
        assert_eq!(reparsed_special.username.as_deref(), Some("u@1"));
        assert_eq!(reparsed_special.password.as_deref(), Some("p#2:3"));
        assert_eq!(reparsed_special.name.as_deref(), Some("My Proxy"));

        assert!(ProxyLink::parse("example.com").is_err());
        assert!(ProxyLink::parse("0").is_err());
        assert!(ProxyLink::parse("").is_err());
    }

    #[test]
    fn localhost_normalization_preserves_https_sni() {
        let p = ProxyLink::parse("https://localhost:8443").unwrap();
        assert_eq!(p.proto, ProxyProto::Https);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 8443);
        assert_eq!(p.sni.as_deref(), Some("localhost"));

        let out = p.to_outbound("proxy");
        assert_eq!(out["type"], "http");
        assert_eq!(out["server"], "127.0.0.1");
        assert_eq!(out["tls"]["enabled"], true);
        assert_eq!(out["tls"]["server_name"], "localhost");

        let reparsed = ProxyLink::parse(&p.normalized_link()).unwrap();
        assert_eq!(reparsed.host, "127.0.0.1");
        assert_eq!(reparsed.sni.as_deref(), Some("localhost"));
    }

    #[test]
    fn debug_does_not_leak_password() {
        let p = ProxyLink::parse("http://myuser:super_secret_pw@127.0.0.1:8080").unwrap();
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("super_secret_pw"));
        assert!(!dbg.contains("myuser"));
    }

    #[test]
    fn loop_protection_checks_local_addresses_and_hop_ports() {
        for addr in ["127.0.0.1:1400", "127.0.1.1:1414", "[::1]:1412", "localhost:1402"] {
            let p = ProxyLink::parse(addr).unwrap();
            assert!(p.is_loopback_or_local(), "expected loopback for {addr}");
            assert!(
                p.conflicts_with_hop_ports(1400, 1414, &[1450]),
                "expected conflict for {addr}"
            );
        }

        let extra = ProxyLink::parse("127.0.0.1:1450").unwrap();
        assert!(extra.conflicts_with_hop_ports(1400, 1414, &[1450]));

        let safe_local = ProxyLink::parse("127.0.0.1:7890").unwrap();
        assert!(safe_local.is_loopback_or_local());
        assert!(!safe_local.conflicts_with_hop_ports(1400, 1414, &[]));

        let remote = ProxyLink::parse("http://203.0.113.10:1400").unwrap();
        assert!(!remote.is_loopback_or_local());
        assert!(!remote.conflicts_with_hop_ports(1400, 1414, &[]));
    }

    #[test]
    fn to_outbound_formats_socks4_vs_socks4a_and_auto() {
        let s4 = ProxyLink::parse("socks4://1.2.3.4:1080").unwrap().to_outbound("proxy");
        assert_eq!(s4["type"], "socks");
        assert_eq!(s4["version"], "4");

        let s4a = ProxyLink::parse("socks4a://1.2.3.4:1080").unwrap().to_outbound("proxy");
        assert_eq!(s4a["type"], "socks");
        assert_eq!(s4a["version"], "4a");

        let s5 = ProxyLink::parse("socks5://u:p@1.2.3.4:1080").unwrap().to_outbound("proxy");
        assert_eq!(s5["type"], "socks");
        assert_eq!(s5["version"], "5");
        assert_eq!(s5["username"], "u");
        assert_eq!(s5["password"], "p");

        let auto_http = ProxyLink::parse("127.0.0.1:7890").unwrap().to_outbound("proxy");
        assert_eq!(auto_http["type"], "http");

        let auto_socks = ProxyLink::parse("127.0.0.1:10808").unwrap().to_outbound("proxy");
        assert_eq!(auto_socks["type"], "socks");
        assert_eq!(auto_socks["version"], "5");
    }

    #[test]
    fn probe_port_protocol_detects_socks5_and_http_mocks() {
        // Mock SOCKS5 with auth required (0x02)
        let listener_s5 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_s5 = listener_s5.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener_s5.accept() {
                let mut buf = [0u8; 8];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&[0x05, 0x02]);
            }
        });
        assert_eq!(
            probe_port_protocol("127.0.0.1", port_s5),
            Some((ProxyProto::Socks5, true))
        );

        // Mock HTTP proxy returning 407 Proxy Authentication Required
        let listener_http = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_http = listener_http.local_addr().unwrap().port();
        thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener_http.accept() {
                    let mut buf = [0u8; 256];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n > 0 && buf[0] == 0x05 {
                        // Не SOCKS5: закрываем или шлём мусор
                        continue;
                    }
                    let _ = stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
                }
            }
        });
        assert_eq!(
            probe_port_protocol("127.0.0.1", port_http),
            Some((ProxyProto::Http, true))
        );

        // parse_and_probe на открытом HTTP-мок-порту (200 OK)
        let listener_ok = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_ok = listener_ok.local_addr().unwrap().port();
        thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener_ok.accept() {
                    let mut buf = [0u8; 256];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n > 0 && buf[0] == 0x05 {
                        continue;
                    }
                    let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                }
            }
        });
        let probed = ProxyLink::parse_and_probe(&port_ok.to_string()).unwrap();
        assert_eq!(probed.proto, ProxyProto::Http);
    }
}
