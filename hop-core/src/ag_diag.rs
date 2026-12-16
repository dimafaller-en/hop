//! Ручная проверка HTTP-адресов Antigravity через локальный прокси.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ureq::{Agent, Error, Proxy, ProxyProtocol, Timeout};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_ERROR_BODY: u64 = 16 * 1024;

const ENDPOINTS: [(&str, Option<&str>); 5] = [
    ("https://accounts.google.com/", None),
    (
        "https://oauth2.googleapis.com/token",
        Some("application/x-www-form-urlencoded"),
    ),
    ("https://aicode.googleapis.com/", None),
    (
        "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
        Some("application/json"),
    ),
    (
        "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
        Some("application/json"),
    ),
];

/// Выделяет проверяемый тип отказа из HTTP-статуса, ошибки или строки журнала.
pub fn classify(status: Option<u16>, text: &str) -> &'static str {
    let text = text.to_ascii_lowercase();
    let has_forbidden_status = status == Some(403)
        || (status.is_none()
            && text
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| word == "403"));
    if (matches!(status, None | Some(400 | 403))
        && text.contains("user location is not supported"))
        || (has_forbidden_status && text.contains("detected location:"))
    {
        return "region_blocked";
    }
    if matches!(status, None | Some(400 | 403)) && text.contains("account ineligible") {
        return "account_ineligible";
    }

    if let Some(status) = status {
        return match status {
            200..=399 | 400 | 404 | 405 => "http_reachable",
            401 => "unauthorized",
            403 => "forbidden",
            407 => "proxy_error",
            502 => "bad_gateway",
            504 => "gateway_timeout",
            _ => "http_error",
        };
    }

    if text.contains("bad gateway") || text.contains("http 502") {
        return "bad_gateway";
    }
    if text.contains("gateway timeout") || text.contains("http 504") {
        return "gateway_timeout";
    }
    let timeout = ["timeout", "timed out", "deadline exceeded"]
        .into_iter()
        .any(|marker| text.contains(marker));
    let tls = ["tls", "ssl", "certificate", "x509", "x.509"]
        .into_iter()
        .any(|marker| text.contains(marker));
    let dns = [
        "dns",
        "no such host",
        "could not resolve",
        "name resolution",
        "host not found",
        "failed to lookup address",
        "name or service not known",
    ]
    .into_iter()
    .any(|marker| text.contains(marker));

    match (dns, tls, timeout) {
        (true, _, _) => "dns_error",
        (_, true, true) => "tls_timeout",
        (_, _, true) => "timeout",
        (_, true, _) => "tls_error",
        _ if text.contains("proxy") => "proxy_error",
        _ if has_forbidden_status => "forbidden",
        _ => "network_error",
    }
}

/// Выполняет запросы без учётных данных. Проверка занимает до 40 секунд.
pub fn diagnose(port: u16) -> Value {
    diagnose_endpoints(port, &ENDPOINTS)
}

/// Проверка клиентского маршрута не меняет результаты выбора основного выхода.
pub fn magic_route_reachable(port: u16) -> bool {
    let result = diagnose_endpoints(port, &ENDPOINTS[2..3]);
    let check = &result["checks"][0];
    check["source"] == "endpoint" && matches!(
        check["class"].as_str(), Some("http_reachable" | "unauthorized")
    )
}

fn diagnose_endpoints(port: u16, endpoints: &[(&str, Option<&str>)]) -> Value {
    let proxy_address = format!("http://127.0.0.1:{port}");
    let proxy = Proxy::builder(ProxyProtocol::Http)
        .host("127.0.0.1")
        .port(port)
        .resolve_target(false)
        .build();
    let Some(proxy) = proxy.ok().filter(|_| port != 0) else {
        return json!({
            "proxy": proxy_address,
            "generation_checked": false,
            "checks": [],
            "error": "invalid_proxy_port",
        });
    };
    let agent: Agent = Agent::config_builder()
        .proxy(Some(proxy))
        .https_only(true)
        .timeout_global(Some(REQUEST_TIMEOUT))
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into();

    let checks: Vec<Value> = endpoints
        .iter().copied()
        .map(|(endpoint, content_type)| probe(&agent, endpoint, content_type))
        .collect();
    json!({
        "proxy": proxy_address,
        "generation_checked": false,
        "checks": checks,
    })
}

fn probe(agent: &Agent, endpoint: &str, content_type: Option<&str>) -> Value {
    let start = Instant::now();
    let (method, response) = match content_type {
        Some(content_type) => {
            let body = if content_type == "application/json" {
                "{}"
            } else {
                ""
            };
            (
                "POST",
                agent.post(endpoint).content_type(content_type).send(body),
            )
        }
        None => ("GET", agent.get(endpoint).call()),
    };
    let latency_ms = start.elapsed().as_millis() as u64;
    let (status, class, source) = match response {
        Ok(mut response) => {
            let status = response.status().as_u16();
            let mut body = Vec::new();
            if matches!(status, 400 | 403) {
                // Эти ответы могут содержать явный маркер регионального отказа.
                // В отчёт попадает только класс, включая случай частичного чтения.
                let _ = response
                    .body_mut()
                    .as_reader()
                    .take(MAX_ERROR_BODY)
                    .read_to_end(&mut body);
            }
            (
                Some(status),
                classify(Some(status), &String::from_utf8_lossy(&body)),
                "endpoint",
            )
        }
        Err(Error::ConnectProxyFailed(reason)) => {
            let status = reason
                .strip_prefix("proxy server responded ")
                .and_then(|response| response.split_once('/'))
                .and_then(|(status, _)| status.parse::<u16>().ok());
            (status, "proxy_error", "proxy_connect")
        }
        Err(error) => (None, classify_transport(&error), "transport"),
    };

    json!({
        "endpoint": endpoint,
        "method": method,
        "latency_ms": latency_ms,
        "status": status,
        "class": class,
        "source": source,
    })
}

fn classify_transport(error: &Error) -> &'static str {
    match error {
        Error::Timeout(Timeout::Resolve) | Error::HostNotFound => "dns_error",
        Error::Timeout(_) => "timeout",
        Error::Tls(_) | Error::TlsRequired | Error::Rustls(_) => "tls_error",
        Error::Io(error) if error.kind() == io::ErrorKind::TimedOut => "timeout",
        Error::Io(error) if error.kind() == io::ErrorKind::ConnectionRefused => "proxy_error",
        _ => classify(None, &error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_block_requires_a_marker() {
        assert_eq!(classify(Some(403), "Forbidden"), "forbidden");
        assert_eq!(
            classify(Some(403), "Detected location: RU"),
            "region_blocked"
        );
        assert_eq!(
            classify(None, "HTTP 403 Detected location: RU"),
            "region_blocked"
        );
        assert_ne!(classify(None, "Detected location: US"), "region_blocked");
        assert_eq!(
            classify(
                Some(400),
                "FAILED_PRECONDITION: User location is not supported for the API use."
            ),
            "region_blocked"
        );
        assert_eq!(
            classify(Some(400), "FAILED_PRECONDITION"),
            "http_reachable"
        );
        assert_eq!(
            classify(Some(403), "Account ineligible"),
            "account_ineligible"
        );
    }

    #[test]
    fn gateway_dns_and_tls_errors_are_distinct() {
        for (status, text, class) in [
            (Some(502), "", "bad_gateway"),
            (None, "HTTP 502 Bad Gateway", "bad_gateway"),
            (Some(504), "", "gateway_timeout"),
            (None, "net/http: TLS handshake timeout", "tls_timeout"),
            (None, "i/o timeout", "timeout"),
            (
                None,
                "dial tcp: lookup api.example: no such host",
                "dns_error",
            ),
            (None, "tls: failed to verify certificate", "tls_error"),
            (Some(401), "", "unauthorized"),
            (Some(404), "", "http_reachable"),
        ] {
            assert_eq!(classify(status, text), class, "{text}");
        }
    }
}
