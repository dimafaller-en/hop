//! Разбор ссылки trojan:// (TCP / WS / gRPC, TLS) и общий тип TcpLink (VLESS | Trojan).

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::vless::{self, Transport, VlessLink, parse_transport, percent_decode};

#[derive(Clone, PartialEq)]
pub struct TrojanLink {
    pub password: String,
    pub host: String,
    pub port: u16,
    pub transport: Transport,
    pub sni: String,
    pub fp: String,
    pub insecure: bool,
    pub name: Option<String>,
}

// Пароль не должен попадать в журнал случайно.
impl std::fmt::Debug for TrojanLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TrojanLink({}:{})", self.host, self.port)
    }
}

pub fn parse(link: &str) -> Result<TrojanLink> {
    let url = url::Url::parse(link.trim())
        .map_err(|_| anyhow::anyhow!("это не ссылка (ожидается trojan://…)"))?;
    if url.scheme() != "trojan" {
        bail!("ссылка должна начинаться с trojan://");
    }
    let mut password = percent_decode(url.username());
    if let Some(p) = url.password() {
        password.push(':');
        password.push_str(&percent_decode(p));
    }
    if password.is_empty() {
        bail!("в ссылке trojan:// нет пароля");
    }
    let host = url
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_string())
        .filter(|h| !h.is_empty());
    let Some(host) = host else {
        bail!("в ссылке нет адреса сервера");
    };
    let port = url.port().unwrap_or(443);

    let q = |key: &str| -> Option<String> {
        url.query_pairs()
            .find(|(k, v)| k == key && !v.is_empty())
            .map(|(_, v)| v.into_owned())
    };

    let transport = parse_transport(&q)?;
    let sni = q("sni")
        .or_else(|| q("peer"))
        .or_else(|| q("host"))
        .unwrap_or_else(|| host.clone());
    let insecure = matches!(
        q("allowInsecure").or_else(|| q("insecure")).as_deref(),
        Some("1" | "true")
    );
    if let Some(sec) = q("security").as_deref()
        && sec != "tls"
    {
        bail!("для trojan:// поддерживается только security=tls (получено: {sec})");
    }

    Ok(TrojanLink {
        password,
        host,
        port,
        transport,
        sni,
        fp: q("fp").unwrap_or_else(|| "chrome".to_string()),
        insecure,
        name: url
            .fragment()
            .map(percent_decode)
            .filter(|n| !n.trim().is_empty()),
    })
}

impl TrojanLink {
    pub fn display_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| self.host.clone())
    }

    /// JSON outbound с тегом `own`.
    pub fn to_outbound(&self) -> Value {
        let mut tls = json!({
            "enabled": true,
            "server_name": self.sni,
            "utls": { "enabled": true, "fingerprint": self.fp },
        });
        if self.insecure {
            tls["insecure"] = json!(true);
        }
        let mut o = json!({
            "type": "trojan",
            "tag": "own",
            "server": self.host,
            "server_port": self.port,
            "password": self.password,
            "tls": tls,
        });
        self.transport.apply_to(&mut o);
        o
    }
}

/// Любая поддерживаемая TCP-ссылка (VLESS или Trojan).
#[derive(Clone, Debug, PartialEq)]
pub enum TcpLink {
    Vless(VlessLink),
    Trojan(TrojanLink),
}

impl TcpLink {
    pub fn parse(link: &str) -> Result<TcpLink> {
        let trimmed = link.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("vless://") {
            Ok(TcpLink::Vless(vless::parse(trimmed)?))
        } else if lower.starts_with("trojan://") {
            Ok(TcpLink::Trojan(parse(trimmed)?))
        } else {
            bail!("ссылка должна начинаться с vless:// или trojan://");
        }
    }

    pub fn host(&self) -> &str {
        match self {
            TcpLink::Vless(v) => &v.host,
            TcpLink::Trojan(t) => &t.host,
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            TcpLink::Vless(v) => v.display_name(),
            TcpLink::Trojan(t) => t.display_name(),
        }
    }

    pub fn to_outbound(&self) -> Value {
        match self {
            TcpLink::Vless(v) => v.to_outbound(),
            TcpLink::Trojan(t) => t.to_outbound(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trojan_tcp_and_ws() {
        let t = parse("trojan://p%40ss@example.com:443?sni=cdn.example.com&fp=firefox#MyTrojan").unwrap();
        assert_eq!(t.password, "p@ss");
        assert_eq!(t.display_name(), "MyTrojan");
        assert!(!format!("{t:?}").contains("p@ss"));
        let o = t.to_outbound();
        assert_eq!(o["type"], "trojan");
        assert_eq!(o["tls"]["server_name"], "cdn.example.com");
        assert_eq!(o["tls"]["utls"]["fingerprint"], "firefox");
        assert!(o["tls"].get("insecure").is_none());

        let ws = parse("trojan://secret@example.com?type=ws&path=/tr&host=h.example.com&allowInsecure=1").unwrap();
        assert_eq!(ws.port, 443);
        let o = ws.to_outbound();
        assert_eq!(o["transport"]["type"], "ws");
        assert_eq!(o["transport"]["path"], "/tr");
        assert_eq!(o["transport"]["headers"]["Host"], "h.example.com");
        assert_eq!(o["tls"]["insecure"], true);
    }

    #[test]
    fn tcp_link_dispatch() {
        assert!(matches!(
            TcpLink::parse("trojan://pw@example.com:443?sni=example.com").unwrap(),
            TcpLink::Trojan(_)
        ));
        assert!(TcpLink::parse("http://example.com").is_err());
    }
}
