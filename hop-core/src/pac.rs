//! PAC-сервер: http://127.0.0.1:1403/proxy.pac. Выбирает прокси для ИИ, Google и пользовательских доменов.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::applog::log;
use crate::settings::{Settings, SmartDns};
use crate::singbox_config::{YOUTUBE_HOSTS, YOUTUBE_SUFFIXES, YOUTUBE_LOGIN_HOST};
use crate::singbox_config::{
    ANTHROPIC, ANTIGRAVITY_DIRECT_GOOGLEAPIS, ANTIGRAVITY_SUFFIXES, OPENAI,
    antigravity_exact_hosts, google_domains,
};

pub const PORT_PAC: u16 = 1403;
pub const PAC_URL: &str = "http://127.0.0.1:1403/proxy.pac";

pub fn pac_url(proxy_all_google: bool) -> &'static str {
    if proxy_all_google {
        "http://127.0.0.1:1403/proxy.pac?google=all"
    } else {
        PAC_URL
    }
}

/// Invalidate cached proxy scripts when a service changes its fallback policy.
/// A PAC URL never contains the provider address or personal identifiers.
pub fn settings_pac_url(st: &Settings) -> String {
    let dns = &st.smart_dns;
    if !dns.enabled {
        return pac_url(st.proxy_all_google).into();
    }
    let mask = u8::from(dns.google) | (u8::from(dns.openai) << 1)
        | (u8::from(dns.claude) << 2) | (u8::from(st.proxy_all_google) << 3);
    format!("{PAC_URL}?smart={mask}")
}

pub fn is_hop_pac_url(url: &str) -> bool {
    url == PAC_URL || url == pac_url(true)
        || url.strip_prefix(PAC_URL).and_then(|q| q.strip_prefix("?smart="))
            .is_some_and(|value| (1..=15).any(|n| n != 8 && value == n.to_string()))
}

pub fn pac_text(
    main_port: u16,
    antigravity_port: u16,
    custom_domains: &[String],
    proxy_all_google: bool,
) -> String {
    pac_text_with_smart_dns(main_port, antigravity_port, custom_domains, proxy_all_google, &SmartDns::default())
}

pub fn pac_text_with_smart_dns(
    main_port: u16,
    antigravity_port: u16,
    custom_domains: &[String],
    proxy_all_google: bool,
    dns: &SmartDns,
) -> String {
    let exact: BTreeMap<_, _> = antigravity_exact_hosts()
        .iter()
        .map(|name| (name, true))
        .collect();
    let suffixes: Vec<&str> = ANTHROPIC
        .iter()
        .chain(OPENAI)
        .copied()
        .chain(custom_domains.iter().map(String::as_str))
        .collect();
    let mut strict = Vec::new();
    if dns.enabled && dns.openai {
        strict.extend_from_slice(OPENAI);
    }
    if dns.enabled && dns.claude {
        strict.extend_from_slice(ANTHROPIC);
    }
    let strict_route = if strict.is_empty() {
        String::new()
    } else {
        format!("  if (matchesSuffix(host, {})) return \"PROXY 127.0.0.1:{main_port}\";\n",
            serde_json::json!(strict))
    };
    let (google_matcher, google_route) = if proxy_all_google || dns.active_google() {
        let google = google_domains();
        // In Smart DNS-only mode YouTube keeps its ordinary PAC rules.
        // Evaluate its login name first, before matching youtube.com.
        let exclusion = if !proxy_all_google {
            format!("  if (host != \"{YOUTUBE_LOGIN_HOST}\" && ({}.indexOf(host) !== -1 || matchesSuffix(host, {}))) return false;\n",
                serde_json::json!(YOUTUBE_HOSTS), serde_json::json!(YOUTUBE_SUFFIXES))
        } else { String::new() };
        let exact: BTreeMap<_, _> = google.exact.iter().map(|host| (host, true)).collect();
        let suffixes: BTreeMap<_, _> = google.suffixes.iter().map(|host| (host, true)).collect();
        (
            format!(
                r#"var googleHosts = {};
var googleSuffixes = {};
function isGoogleDomain(host) {{
{exclusion}  if (googleHosts[host] === true) return true;
  while (true) {{
    if (googleSuffixes[host] === true) return true;
    var dot = host.indexOf(".");
    if (dot === -1) return false;
    host = host.slice(dot + 1);
  }}
}}
"#,
                serde_json::json!(exact),
                serde_json::json!(suffixes),
            ),
            format!("  if (isGoogleDomain(host)) return \"PROXY 127.0.0.1:{antigravity_port}\";\n{}",
                if proxy_all_google { String::new() } else {
                    format!("  if (matchesSuffix(host, {})) return \"DIRECT\";\n", serde_json::json!(ANTIGRAVITY_DIRECT_GOOGLEAPIS))
                }),
        )
    } else {
        (
            String::new(),
            format!(
                "  if (matchesSuffix(host, {})) return \"DIRECT\";\n",
                serde_json::json!(ANTIGRAVITY_DIRECT_GOOGLEAPIS),
            ),
        )
    };
    format!(
        r#"var antigravityHosts = {};
{google_matcher}function matchesSuffix(host, suffixes) {{
  for (var i = 0; i < suffixes.length; i++) {{
    if (host == suffixes[i] || dnsDomainIs(host, "." + suffixes[i])) return true;
  }}
  return false;
}}
function FindProxyForURL(url, host) {{
  host = host.toLowerCase().replace(/\.$/, "");
{google_route}{strict_route}  if (antigravityHosts[host] === true || matchesSuffix(host, {})) {{
    return "PROXY 127.0.0.1:{antigravity_port}";
  }}
  if (matchesSuffix(host, {})) return "PROXY 127.0.0.1:{main_port}; DIRECT";
  return "DIRECT";
}}
"#,
        serde_json::json!(exact),
        serde_json::json!(ANTIGRAVITY_SUFFIXES),
        serde_json::json!(suffixes),
    )
}

/// Запущенный PAC-сервер; закрывает сокет и поток при `stop()` или `Drop`.
pub struct PacServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl PacServer {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}

impl Drop for PacServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Поднимает PAC-сервер в потоке, читает актуальное тело из `body`. None — порт занят.
pub fn start(body: Arc<Mutex<String>>) -> Option<PacServer> {
    start_on(PORT_PAC, body)
}

/// Поднимает PAC-сервер на указанном порту (`0` — любой свободный порт).
pub fn start_on(port: u16, body: Arc<Mutex<String>>) -> Option<PacServer> {
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(_) => {
            log(format!("PAC: порт {port} занят"));
            return None;
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        log(format!("PAC: не удалось настроить сокет: {e}"));
        return None;
    }
    let addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], port)));
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let handle = std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    if stop2.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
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
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    });
    Some(PacServer {
        addr,
        stop,
        thread: Mutex::new(Some(handle)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pac_has_ai_and_custom_domains() {
        let custom = vec!["cursor.sh".to_string()];
        let p = pac_text(1500, 1414, &custom, false);
        assert!(p.contains("claude.ai"));
        assert!(p.contains("chatgpt.com"));
        assert!(p.contains("antigravity.google"));
        assert!(p.contains("googleapis.com"));
        assert!(p.contains("drive.googleapis.com"));
        assert!(p.contains("cloudcode-pa.googleapis.com"));
        assert!(p.contains("cursor.sh"));
        for host in [
            "accounts.google.com",
            "myaccount.google.com",
            "accounts.google.ru",
            "auth.cloud.google",
            "oauth2.googleapis.com",
        ] {
            assert!(p.contains(&format!("\"{host}\"")), "{host}");
        }
        assert!(p.contains("\"PROXY 127.0.0.1:1414\""));
        assert!(!p.contains("1414; DIRECT"));
        assert!(p.contains("PROXY 127.0.0.1:1500; DIRECT"));
        assert!(p.contains("return \"DIRECT\""));
        assert!(!p.contains("googleSuffixes"));
    }

    #[test]
    fn all_google_pac_uses_antigravity_without_direct_fallback() {
        let p = pac_text(1500, 1414, &["cursor.sh".into()], true);
        let suffixes = p
            .lines()
            .find_map(|line| line.strip_prefix("var googleSuffixes = "))
            .unwrap()
            .trim_end_matches(';');
        let suffixes: BTreeMap<String, bool> = serde_json::from_str(suffixes).unwrap();
        for suffix in [
            "google.co.uk",
            "googleapis.com",
            "googleapis.cn",
            "googlevideo.com",
            "youtube.com.br",
            "gstatic.com",
            "run.app",
        ] {
            assert_eq!(suffixes.get(suffix), Some(&true), "{suffix}");
        }
        assert!(!suffixes.contains_key("example.org"));
        assert!(!p.contains("\"drive.googleapis.com\""));
        assert!(p.contains("if (isGoogleDomain(host)) return \"PROXY 127.0.0.1:1414\";"));
        assert!(p.contains("PROXY 127.0.0.1:1500; DIRECT"));
        assert!(p.contains("\"cursor.sh\""));
    }

    #[test]
    fn smart_dns_pac_has_separate_service_and_youtube_rules() {
        let mut st = Settings::default();
        st.smart_dns.enabled = true;
        let pac = pac_text_with_smart_dns(1400, 1414, &[], false, &st.smart_dns);
        assert!(pac.contains("host != \"accounts.youtube.com\""));
        assert!(pac.contains("\"googlevideo.com\""));
        assert!(pac.contains("\"youtubei.googleapis.com\""));
        let before = settings_pac_url(&st);
        st.smart_dns.google = false;
        st.smart_dns.openai = true;
        let pac = pac_text_with_smart_dns(1400, 1414, &[], false, &st.smart_dns);
        assert!(!pac.contains("googleSuffixes"));
        let strict = pac.lines().find(|line| line.contains("1400\";")).unwrap();
        assert!(strict.contains("chatgpt.com") && !strict.contains("claude.ai"));
        assert_ne!(before, settings_pac_url(&st));
        assert!(is_hop_pac_url(&before) && is_hop_pac_url(&settings_pac_url(&st)));
        assert!(!is_hop_pac_url(&format!("{PAC_URL}?smart=7&other=1")));
    }

    #[test]
    fn pac_url_changes_with_google_mode() {
        assert_eq!(pac_url(false), PAC_URL);
        assert_eq!(pac_url(true), format!("{PAC_URL}?google=all"));
    }

    #[test]
    fn pac_server_serves_and_stops_cleanly() {
        let body = Arc::new(Mutex::new(pac_text(1400, 1414, &[], false)));
        let srv = start_on(0, body).expect("bind free port");
        let addr = srv.addr();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("FindProxyForURL"));

        srv.stop();
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err());
    }
}
