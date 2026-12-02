//! Разбор ссылки hysteria2:// (hy2://) и превращение в outbound sing-box.

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::vless::percent_decode;

#[derive(Clone, PartialEq)]
pub struct Hy2Link {
    pub password: String,
    pub host: String,
    pub port: u16,
    pub sni: String,
    /// Пароль salamander; None — без obfs.
    pub obfs_password: Option<String>,
    /// SHA-256 публичного ключа сертификата (base64).
    pub pubkeys: Vec<String>,
    pub insecure: bool,
    pub name: Option<String>,
}

// Пароли не должны попадать в журнал случайно.
impl std::fmt::Debug for Hy2Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hy2Link({}:{})", self.host, self.port)
    }
}

pub fn parse(link: &str) -> Result<Hy2Link> {
    let url = url::Url::parse(link.trim())
        .map_err(|_| anyhow::anyhow!("это не ссылка (ожидается hysteria2://…)"))?;
    if url.scheme() != "hysteria2" && url.scheme() != "hy2" {
        bail!("ссылка должна начинаться с hysteria2://");
    }
    let mut password = percent_decode(url.username());
    if let Some(p) = url.password() {
        password.push(':');
        password.push_str(&percent_decode(p));
    }
    if password.is_empty() {
        bail!("в ссылке нет пароля");
    }
    let host = url
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_string())
        .filter(|h| !h.is_empty());
    let Some(host) = host else {
        bail!("в ссылке нет адреса сервера");
    };
    let Some(port) = url.port() else {
        bail!("в ссылке нет порта");
    };

    let all = |key: &str| -> Vec<String> {
        url.query_pairs()
            .filter(|(k, v)| k == key && !v.is_empty())
            .map(|(_, v)| v.into_owned())
            .collect()
    };
    let q = |key: &str| all(key).into_iter().next();

    let Some(sni) = q("sni") else {
        bail!("в ссылке нет sni");
    };
    let obfs_password = match q("obfs").as_deref() {
        None => None,
        Some("salamander") => match q("obfs-password") {
            Some(p) => Some(p),
            None => bail!("для obfs=salamander в ссылке нет obfs-password"),
        },
        Some(other) => bail!("пока не поддерживается: obfs={other}"),
    };
    // «+» в base64 мог потеряться как пробел, если ссылку записали без кодирования.
    let pubkeys: Vec<String> = all("pubkey-sha256")
        .iter()
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().replace(' ', "+"))
        .filter(|s| !s.is_empty())
        .collect();
    let insecure = matches!(q("insecure").as_deref(), Some("1" | "true"));
    if pubkeys.is_empty() && !insecure {
        bail!("в ссылке нет pubkey-sha256 (и нет insecure=1): сертификат нечем проверить");
    }

    Ok(Hy2Link {
        password,
        host,
        port,
        sni,
        obfs_password,
        pubkeys,
        insecure,
        name: url
            .fragment()
            .map(percent_decode)
            .filter(|n| !n.trim().is_empty()),
    })
}

impl Hy2Link {
    pub fn display_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| self.host.clone())
    }

    /// JSON outbound с тегом `own-udp`.
    pub fn to_outbound(&self) -> Value {
        let mut tls = json!({
            "enabled": true,
            "server_name": self.sni,
            "alpn": ["h3"],
        });
        if !self.pubkeys.is_empty() {
            tls["certificate_public_key_sha256"] = json!(self.pubkeys);
        } else {
            tls["insecure"] = json!(true);
        }
        let mut o = json!({
            "type": "hysteria2",
            "tag": "own-udp",
            "server": self.host,
            "server_port": self.port,
            "password": self.password,
            "tls": tls,
        });
        if let Some(p) = &self.obfs_password {
            o["obfs"] = json!({ "type": "salamander", "password": p });
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_link() {
        let l = parse(
            "hysteria2://p%40ss%2Fw@example.com:8443/?sni=www.example.org&obfs=salamander&obfs-password=ob%20fs&pubkey-sha256=ab%2Bc%2Fd%3D%3D#%D0%A1%D0%B5%D1%80%D0%B2%D0%B5%D1%80",
        )
        .unwrap();
        assert_eq!(l.password, "p@ss/w");
        assert_eq!(l.host, "example.com");
        assert_eq!(l.port, 8443);
        assert_eq!(l.name.as_deref(), Some("Сервер"));
        let o = l.to_outbound();
        assert_eq!(o["type"], "hysteria2");
        assert_eq!(o["obfs"]["type"], "salamander");
        assert_eq!(o["obfs"]["password"], "ob fs");
        assert_eq!(o["tls"]["server_name"], "www.example.org");
        assert_eq!(o["tls"]["certificate_public_key_sha256"], json!(["ab+c/d=="]));
        assert!(o["tls"].get("insecure").is_none());
        assert!(!format!("{l:?}").contains("p@ss"));
    }

    #[test]
    fn no_cert_check_is_error() {
        assert!(parse("hy2://pw@example.com:443/?sni=a.com&obfs=salamander&obfs-password=x").is_err());
        assert!(parse("hy2://pw@example.com:443/?sni=a.com&insecure=1").is_ok());
    }
}
