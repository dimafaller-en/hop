//! PAC-сервер: http://127.0.0.1:1403/proxy.pac. Выбирает прокси для ИИ и пользовательских доменов.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use crate::applog::log;
use crate::singbox_config::{ANTHROPIC, ANTIGRAVITY_API, ANTIGRAVITY_SUFFIXES, OPENAI};

pub const PORT_PAC: u16 = 1403;
pub const PAC_URL: &str = "http://127.0.0.1:1403/proxy.pac";

pub fn pac_text(main_port: u16, custom_domains: &[String]) -> String {
    let suffixes: Vec<&str> = ANTHROPIC
        .iter()
        .chain(OPENAI)
        .chain(ANTIGRAVITY_SUFFIXES)
        .copied()
        .chain(custom_domains.iter().map(String::as_str))
        .collect();
    format!(
        "function FindProxyForURL(url, host) {{
  host = host.toLowerCase().replace(/\\.$/, \"\");
  var proxy = \"PROXY 127.0.0.1:{main_port}; DIRECT\";
  var exact = {};
  for (var i = 0; i < exact.length; i++) {{
    if (host == exact[i]) return proxy;
  }}
  var suffix = {};
  for (var i = 0; i < suffix.length; i++) {{
    if (host == suffix[i] || dnsDomainIs(host, \".\" + suffix[i])) return proxy;
  }}
  return \"DIRECT\";
}}
",
        serde_json::json!(ANTIGRAVITY_API),
        serde_json::json!(suffixes),
    )
}

/// Поднимает PAC-сервер в потоке, читает актуальное тело из `body`. false — порт занят.
pub fn start(body: Arc<Mutex<String>>) -> bool {
    let listener = match TcpListener::bind(("127.0.0.1", PORT_PAC)) {
        Ok(l) => l,
        Err(_) => {
            log(format!("PAC: порт {PORT_PAC} занят"));
            return false;
        }
    };
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(3)));
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let current = body.lock().unwrap().clone();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-cache\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                current.len(),
                current
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pac_has_ai_and_custom_domains() {
        let custom = vec!["cursor.sh".to_string()];
        let p = pac_text(1500, &custom);
        assert!(p.contains("claude.ai"));
        assert!(p.contains("chatgpt.com"));
        assert!(p.contains("antigravity.google"));
        assert!(p.contains("cloudcode-pa.googleapis.com"));
        assert!(p.contains("cursor.sh"));
        assert!(!p.contains("accounts.google.com"));
        assert!(p.contains("PROXY 127.0.0.1:1500; DIRECT"));
        assert!(p.contains("return \"DIRECT\""));
    }
}
