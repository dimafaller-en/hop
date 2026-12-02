//! Разбор ссылки vless:// (TCP / WS / gRPC, Reality / TLS) и превращение в outbound sing-box.

use anyhow::{Result, bail};
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Ws { path: String, host: Option<String>, max_early_data: Option<u32> },
    Grpc { service_name: String },
}

impl Transport {
    pub(crate) fn apply_to(&self, ob: &mut Value) {
        match self {
            Transport::Tcp => {}
            Transport::Ws { path, host, max_early_data } => {
                let mut tr = json!({ "type": "ws", "path": path });
                if let Some(h) = host {
                    tr["headers"] = json!({ "Host": h });
                }
                if let Some(ed) = max_early_data {
                    tr["max_early_data"] = json!(ed);
                    tr["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
                }
                ob["transport"] = tr;
            }
            Transport::Grpc { service_name } => {
                ob["transport"] = json!({ "type": "grpc", "service_name": service_name });
            }
        }
    }
}

#[derive(Clone, PartialEq)]
pub enum Security {
    Reality { pbk: String, sid: Option<String> },
    Tls { insecure: bool },
}

#[derive(Clone, PartialEq)]
pub struct VlessLink {
    pub uuid: String,
    pub host: String,
    pub port: u16,
    pub flow: Option<String>,
    pub transport: Transport,
    pub security: Security,
    pub sni: String,
    pub fp: String,
    pub name: Option<String>,
}

// UUID и ключи не должны попадать в журнал случайно.
impl std::fmt::Debug for VlessLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VlessLink({}:{})", self.host, self.port)
    }
}

pub(crate) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn split_ws_ed(raw_path: String) -> (String, Option<u32>) {
    let path = if raw_path.starts_with('/') { raw_path } else { format!("/{raw_path}") };
    let Some((base, query)) = path.split_once('?') else {
        return (path, None);
    };
    let mut ed: Option<u32> = None;
    let mut rest = Vec::new();
    for pair in query.split('&') {
        if let Some(val) = pair.strip_prefix("ed=")
            && let Ok(n) = val.parse::<u32>()
            && n > 0
        {
            ed = Some(n);
            continue;
        }
        if !pair.is_empty() {
            rest.push(pair);
        }
    }
    let clean = if rest.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", rest.join("&"))
    };
    (clean, ed)
}

pub(crate) fn parse_transport(q: &dyn Fn(&str) -> Option<String>) -> Result<Transport> {
    match q("type").as_deref() {
        None | Some("tcp") => Ok(Transport::Tcp),
        Some("ws") => {
            let (path, max_early_data) = split_ws_ed(q("path").unwrap_or_else(|| "/".to_string()));
            Ok(Transport::Ws { path, host: q("host"), max_early_data })
        }
        Some("grpc") => {
            let Some(service_name) = q("serviceName").or_else(|| q("service_name")) else {
                bail!("для type=grpc в ссылке нет serviceName");
            };
            Ok(Transport::Grpc { service_name })
        }
        Some(t) => bail!("пока не поддерживается: type={t}"),
    }
}

pub fn parse(link: &str) -> Result<VlessLink> {
    let url = url::Url::parse(link.trim())
        .map_err(|_| anyhow::anyhow!("это не ссылка (ожидается vless://…)"))?;
    if url.scheme() != "vless" {
        bail!("ссылка должна начинаться с vless://");
    }
    let uuid = url.username().to_string();
    let hex: String = uuid.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("в ссылке нет корректного UUID");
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

    let q = |key: &str| -> Option<String> {
        url.query_pairs()
            .find(|(k, v)| k == key && !v.is_empty())
            .map(|(_, v)| v.into_owned())
    };

    if q("pcs").is_some() {
        bail!("параметр pcs (закрепление сертификата) не поддерживается sing-box");
    }
    let transport = parse_transport(&q)?;
    let sni = q("sni").unwrap_or_else(|| host.clone());
    let insecure = matches!(
        q("allowInsecure").or_else(|| q("insecure")).as_deref(),
        Some("1" | "true")
    );
    let security = match q("security").as_deref() {
        Some("reality") => {
            let Some(pbk) = q("pbk") else {
                bail!("для reality в ссылке нет pbk");
            };
            Security::Reality { pbk, sid: q("sid") }
        }
        Some("tls") => Security::Tls { insecure },
        Some(other) => bail!("пока не поддерживается: security={other}"),
        None => bail!("пока не поддерживается: security=none"),
    };

    let flow = if transport == Transport::Tcp { q("flow") } else { None };

    Ok(VlessLink {
        uuid,
        host,
        port,
        flow,
        transport,
        security,
        sni,
        fp: q("fp").unwrap_or_else(|| "chrome".to_string()),
        name: url
            .fragment()
            .map(percent_decode)
            .filter(|n| !n.trim().is_empty()),
    })
}

impl VlessLink {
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
        match &self.security {
            Security::Reality { pbk, sid } => {
                let mut r = json!({ "enabled": true, "public_key": pbk });
                if let Some(sid) = sid {
                    r["short_id"] = json!(sid);
                }
                tls["reality"] = r;
            }
            Security::Tls { insecure: true } => {
                tls["insecure"] = json!(true);
            }
            Security::Tls { insecure: false } => {}
        }
        let mut o = json!({
            "type": "vless",
            "tag": "own",
            "server": self.host,
            "server_port": self.port,
            "uuid": self.uuid,
            "tls": tls,
        });
        if let Some(flow) = &self.flow {
            o["flow"] = json!(flow);
        }
        self.transport.apply_to(&mut o);
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "11111111-2222-3333-4444-555555555555";

    #[test]
    fn reality() {
        let l = parse(&format!(
            "vless://{UUID}@example.com:443?type=tcp&security=reality&pbk=KEY&sid=ab12&sni=www.microsoft.com&fp=firefox&flow=xtls-rprx-vision#My%20Server"
        ))
        .unwrap();
        assert_eq!(l.host, "example.com");
        assert_eq!(l.port, 443);
        assert_eq!(l.name.as_deref(), Some("My Server"));
        let o = l.to_outbound();
        assert_eq!(o["flow"], "xtls-rprx-vision");
        assert_eq!(o["tls"]["server_name"], "www.microsoft.com");
        assert_eq!(o["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(o["tls"]["reality"]["public_key"], "KEY");
        assert_eq!(o["tls"]["reality"]["short_id"], "ab12");
        assert!(o.get("transport").is_none());
    }

    #[test]
    fn ws_and_grpc() {
        let ws = parse(&format!(
            "vless://{UUID}@example.com:443?type=ws&security=tls&path=%2Fws&host=cdn.example.com&sni=cdn.example.com#WS"
        ))
        .unwrap();
        let o = ws.to_outbound();
        assert_eq!(o["transport"]["type"], "ws");
        assert_eq!(o["transport"]["path"], "/ws");
        assert_eq!(o["transport"]["headers"]["Host"], "cdn.example.com");

        let grpc = parse(&format!(
            "vless://{UUID}@example.com:443?type=grpc&security=reality&pbk=KEY&serviceName=gun&sni=www.microsoft.com#GRPC"
        ))
        .unwrap();
        let o = grpc.to_outbound();
        assert_eq!(o["transport"]["type"], "grpc");
        assert_eq!(o["transport"]["service_name"], "gun");
        assert!(o.get("flow").is_none());
    }

    #[test]
    fn tls_defaults() {
        let l = parse(&format!("vless://{UUID}@1.2.3.4:8443?security=tls")).unwrap();
        let o = l.to_outbound();
        assert_eq!(o["tls"]["server_name"], "1.2.3.4");
        assert_eq!(o["tls"]["utls"]["fingerprint"], "chrome");
        assert!(o["tls"].get("reality").is_none());
        assert!(o.get("flow").is_none());
        assert_eq!(l.display_name(), "1.2.3.4");
    }

    #[test]
    fn unsupported_type() {
        let e = parse(&format!("vless://{UUID}@h.com:443?type=kcp&security=tls")).unwrap_err();
        assert_eq!(e.to_string(), "пока не поддерживается: type=kcp");
    }

    #[test]
    fn broken() {
        assert!(parse("http://x.com").is_err());
        assert!(parse("vless://not-a-uuid@h.com:443?security=tls").is_err());
        assert!(parse(&format!("vless://{UUID}@h.com:443?security=reality")).is_err());
        assert!(parse(&format!("vless://{UUID}@h.com?security=tls")).is_err());
        assert!(parse(&format!("vless://{UUID}@h.com:443?type=grpc&security=tls")).is_err());
    }
}
