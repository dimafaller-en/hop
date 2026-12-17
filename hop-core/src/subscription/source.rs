//! Импорт доверенной подписки. Исходные URL и ответы поставщика не попадают в ошибки.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use anyhow::{Result, anyhow, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD_PAD_INDIFFERENT, URL_SAFE_PAD_INDIFFERENT},
};
use serde_json::Value;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use url::{Host, Url};

use crate::{hy2, proxy_link::ProxyLink, trojan::TcpLink};

const INPUT_LIMIT: usize = 2 * 1024 * 1024;
const URL_LIMIT: usize = 4_096;
const LINK_LIMIT: usize = 8_192;
const SERVER_LIMIT: usize = 64;
const NO_SERVERS: &str = "В подписке нет подходящих серверов";
const TOO_LARGE: &str = "Подписка больше 2 МиБ";

pub(super) fn import(source: &str) -> Result<(Option<String>, Vec<String>)> {
    ensure!(source.len() <= INPUT_LIMIT, "{TOO_LARGE}");
    let source = trim_list(source);
    if source.lines().count() == 1
        && source
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
    {
        let url = source_url(source)?;
        let body = download(&url)?;
        return Ok((Some(url.into()), parse_list(&body)?));
    }
    Ok((None, parse_list(source)?))
}

fn trim_list(body: &str) -> &str {
    body.trim().trim_start_matches('\u{feff}').trim()
}

fn parse_list(body: &str) -> Result<Vec<String>> {
    let body = trim_list(body);
    let direct = parse_lines(body)?;
    if !direct.is_empty() {
        return Ok(direct);
    }

    let compact: Vec<_> = body
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let decoded = STANDARD_PAD_INDIFFERENT
        .decode(&compact)
        .or_else(|_| URL_SAFE_PAD_INDIFFERENT.decode(&compact))
        .map_err(|_| anyhow!(NO_SERVERS))?;
    let text = std::str::from_utf8(&decoded).map_err(|_| anyhow!(NO_SERVERS))?;
    let links = parse_lines(trim_list(text))?;
    ensure!(!links.is_empty(), "{NO_SERVERS}");
    Ok(links)
}

fn parse_lines(text: &str) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut links = Vec::new();
    for link in text.lines().map(str::trim) {
        let Ok(config) = outbound(link) else { continue };
        // Одинаковая конфигурация сохраняется один раз, даже при разных подписях
        // или порядке эквивалентных параметров URI.
        if seen.insert(config.to_string()) {
            ensure!(
                links.len() < SERVER_LIMIT,
                "Подписка содержит больше 64 серверов"
            );
            links.push(link.to_owned());
        }
    }
    Ok(links)
}

pub(super) fn outbound(link: &str) -> Result<Value> {
    ensure!(
        link.len() <= LINK_LIMIT
            && !link
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '\\'),
        "Некорректная ссылка сервера подписки"
    );
    let (scheme, rest) = link
        .split_once("://")
        .ok_or_else(|| anyhow!("Некорректная ссылка сервера подписки"))?;
    let scheme = scheme.to_ascii_lowercase();
    let mut config = match scheme.as_str() {
        "vless" | "trojan" => TcpLink::parse(link)
            .map_err(|_| anyhow!("Некорректная TCP-ссылка сервера подписки"))?
            .to_outbound(),
        "hysteria2" | "hy2" => hy2::parse(link)
            .map_err(|_| anyhow!("Некорректная ссылка Hysteria2 в подписке"))?
            .to_outbound(),
        "http" | "https" | "socks" | "socks5" | "socks5h" | "socks4" | "socks4a" => {
            let url =
                Url::parse(link).map_err(|_| anyhow!("Некорректная ссылка прокси в подписке"))?;
            ensure!(
                matches!(url.path(), "" | "/"),
                "Ссылка прокси в подписке содержит путь"
            );
            ensure!(
                url.query_pairs()
                    .all(|(key, _)| scheme == "https" && key == "sni"),
                "Ссылка прокси в подписке содержит неподдерживаемые параметры"
            );
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            ensure!(
                scheme == "https" || !authority.contains('@'),
                "Учетные данные прокси без TLS можно указать только вручную"
            );
            ProxyLink::parse(link)
                .map_err(|_| anyhow!("Некорректная ссылка прокси в подписке"))?
                .to_outbound("subscription")
        }
        _ => bail!("Протокол сервера подписки не поддерживается"),
    };

    ensure!(
        config["tls"]["insecure"] != true,
        "Сервер подписки требует отключить проверку TLS"
    );
    ensure!(
        config["server_port"].as_u64().is_some_and(|port| port != 0),
        "Некорректный порт сервера подписки"
    );
    let host = config["server"]
        .as_str()
        .ok_or_else(|| anyhow!("Нет адреса сервера подписки"))?;
    let host =
        public_host(host).ok_or_else(|| anyhow!("Адрес сервера подписки должен быть публичным"))?;
    config["server"] = Value::String(host);

    // Вызывающая сторона назначает тег и параметры исходящего подключения.
    if let Some(fields) = config.as_object_mut() {
        fields.remove("tag");
    }
    Ok(config)
}

pub(super) fn label(link: &str, index: usize) -> String {
    let scheme = link
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase());
    let protocol = match scheme.as_deref() {
        Some("vless") => "VLESS",
        Some("trojan") => "Trojan",
        Some("hy2" | "hysteria2") => "Hysteria2",
        Some("http") => "HTTP",
        Some("https") => "HTTPS",
        Some("socks4" | "socks4a") => "SOCKS4",
        Some("socks" | "socks5" | "socks5h") => "SOCKS5",
        _ => "Сервер",
    };
    // Фрагмент ссылки может выглядеть как имя, но содержать ключ или идентификатор.
    format!("{index}. {protocol}")
}

fn source_url(source: &str) -> Result<Url> {
    ensure!(
        source.len() <= URL_LIMIT,
        "Слишком длинный HTTPS-адрес подписки"
    );
    ensure!(
        !source
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\'),
        "Некорректный HTTPS-адрес подписки"
    );
    let authority = source
        .split_once("://")
        .map_or("", |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let url = Url::parse(source).map_err(|_| anyhow!("Некорректный HTTPS-адрес подписки"))?;
    ensure!(
        !authority.is_empty()
            && !authority.contains('@')
            && url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.port() != Some(0),
        "Требуется HTTPS-адрес подписки без логина, пароля и фрагмента"
    );
    ensure!(
        url.host_str().and_then(public_host).is_some(),
        "Адрес подписки должен быть публичным"
    );
    Ok(url)
}

fn download(url: &Url) -> Result<String> {
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .max_redirects_will_error(true)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(12)))
        .timeout_resolve(Some(Duration::from_secs(4)))
        .timeout_connect(Some(Duration::from_secs(5)))
        .build();
    let agent = ureq::Agent::with_parts(
        config,
        DefaultConnector::default(),
        PublicResolver::default(),
    );
    let mut response = agent
        .get(url.as_str())
        .call()
        .map_err(|error| match error {
            ureq::Error::TooManyRedirects => {
                anyhow!("Ссылка подписки перенаправляет на другой адрес")
            }
            ureq::Error::Timeout(_) => anyhow!("Сервер подписки не ответил вовремя"),
            ureq::Error::HostNotFound => anyhow!("Не найден публичный адрес сервера подписки"),
            _ => anyhow!("Не удалось загрузить подписку по HTTPS"),
        })?;
    ensure!(
        response.status().is_success(),
        "Сервер подписки вернул ошибку HTTP {}",
        response.status().as_u16()
    );
    let bytes = response
        .body_mut()
        .with_config()
        .limit(INPUT_LIMIT as u64)
        .read_to_vec()
        .map_err(|error| match error {
            ureq::Error::BodyExceedsLimit(_) => anyhow!(TOO_LARGE),
            ureq::Error::Timeout(_) => anyhow!("Сервер подписки не ответил вовремя"),
            _ => anyhow!("Не удалось прочитать подписку"),
        })?;
    String::from_utf8(bytes).map_err(|_| anyhow!("Подписка должна быть текстом UTF-8 или Base64"))
}

#[derive(Debug, Default)]
struct PublicResolver(DefaultResolver);

impl Resolver for PublicResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri
            .host()
            .and_then(public_host)
            .ok_or(ureq::Error::HostNotFound)?;
        let addresses = if host.parse::<IpAddr>().is_ok() {
            self.0.resolve(uri, config, timeout)?
        } else {
            // В запросе DNS используется полное имя. Для TLS и HTTP клиент
            // продолжает использовать исходный адрес; сокет получает проверенные IP.
            let port = uri.port_u16().unwrap_or(443);
            let query = format!("https://{}.:{port}/", host.trim_end_matches('.'))
                .parse::<Uri>()
                .map_err(|_| ureq::Error::HostNotFound)?;
            self.0.resolve(&query, config, timeout)?
        };
        public_addresses(addresses)
    }
}

fn public_addresses(
    addresses: ResolvedSocketAddrs,
) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
    if addresses.is_empty() || addresses.iter().any(|address| !public_ip(address.ip())) {
        return Err(ureq::Error::HostNotFound);
    }
    Ok(addresses)
}

fn public_host(raw: &str) -> Option<String> {
    let valid_ip = |ip| public_ip(ip).then(|| ip.to_string());
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return valid_ip(ip);
    }
    match Host::parse(raw).ok()? {
        Host::Ipv4(ip) => valid_ip(ip.into()),
        Host::Ipv6(ip) => valid_ip(ip.into()),
        Host::Domain(name) => {
            let name = name.strip_suffix('.').unwrap_or(&name);
            let local = [
                "localhost",
                "local",
                "localdomain",
                "lan",
                "internal",
                "home",
                "home.arpa",
                "corp",
                "ts.net",
                "onion",
                "alt",
                "test",
                "invalid",
                "example",
            ];
            let labels_valid = name.contains('.')
                && name.len() <= 253
                && name.split('.').all(|part| {
                    !part.is_empty()
                        && part.len() <= 63
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            let local_name = local.iter().any(|suffix| {
                name == *suffix
                    || name
                        .strip_suffix(*suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            });
            (labels_valid && !local_name).then(|| name.to_owned())
        }
    }
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => public_ipv4(ip),
        IpAddr::V6(ip) => public_ipv6(ip),
    }
}

fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && a != 0
        && a < 224
        && !(a == 100 && (64..=127).contains(&b))
        && (a, b, c) != (192, 0, 0)
        && (a, b, c) != (192, 88, 99)
        && !(a == 198 && matches!(b, 18 | 19))
}

fn public_ipv6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    (0x2000..=0x3fff).contains(&a)
        && a != 0x2002
        && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8))
        && !(a == 0x3fff && b < 0x1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    const TROJAN: &str = "trojan://sample-credential@relay.example.com:443#sample-title";
    const VLESS: &str =
        "vless://11111111-2222-3333-4444-555555555555@relay.example.com:443?security=tls";
    const HY2: &str = "hy2://sample-password@relay.example.com:443?sni=relay.example.com&pubkey-sha256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D";

    #[test]
    fn reads_plain_and_wrapped_base64_with_the_same_order_and_no_duplicates() {
        let input = format!(
            "\u{feff}{TROJAN}\r\nss://unsupported\r\n{VLESS}\n{HY2}\nhttp://proxy.example.com:8080\n{}\n",
            TROJAN.replace("sample-title", "other-title")
        );
        let expected = vec![TROJAN, VLESS, HY2, "http://proxy.example.com:8080"];
        let base64 = STANDARD.encode(&input);
        let wrapped: String = base64
            .as_bytes()
            .chunks(34)
            .map(|line| format!("{}\n", std::str::from_utf8(line).unwrap()))
            .collect();
        for variation in [input.clone(), wrapped, URL_SAFE_NO_PAD.encode(&input)] {
            let (source, links) = import(&variation).unwrap();
            assert!(source.is_none());
            assert_eq!(links, expected);
        }
    }

    #[test]
    fn limits_size_and_number_of_unique_servers() {
        let fifty_duplicates = (0..50)
            .map(|i| format!("{TROJAN}-{i}\n"))
            .collect::<String>();
        let accepted = (0..SERVER_LIMIT)
            .map(|i| format!("trojan://pw@relay-{i}.example.com:443\n"))
            .collect::<String>();
        assert_eq!(
            import(&(accepted.clone() + &fifty_duplicates))
                .unwrap_err()
                .to_string(),
            "Подписка содержит больше 64 серверов"
        );
        assert_eq!(import(&accepted).unwrap().1.len(), SERVER_LIMIT);
        assert_eq!(import(&fifty_duplicates).unwrap().1.len(), 1);
        assert_eq!(
            import(&"A".repeat(INPUT_LIMIT + 1))
                .unwrap_err()
                .to_string(),
            TOO_LARGE
        );
    }

    #[test]
    fn rejects_nonpublic_or_key_bearing_sources_and_keeps_token_queries() {
        for source in [
            "http://public.example.com/sub",
            "https://127.0.0.1/sub",
            "https://0x7f000001/sub",
            "https://2130706433/sub",
            "https://169.254.169.254/sub",
            "https://100.100.100.200/sub",
            "https://[::ffff:127.0.0.1]/sub",
            "https://[fe80::1]/sub",
            "https://[64:ff9b::7f00:1]/sub",
            "https://router.home.arpa./sub",
            "https://public.localhost./sub",
            "https://files.local/sub",
            "https://host/sub",
            "https://secret@public.example.com/sub",
            "https://@public.example.com/sub",
            "https://public.example.com/sub#secret",
            "https://public.example.com:0/sub",
            "https:///public.example.com/sub",
        ] {
            assert!(source_url(source).is_err(), "{source}");
        }
        assert_eq!(
            source_url("https://public.example.com:8443/sub?token=sample")
                .unwrap()
                .port(),
            Some(8443)
        );
        assert!(source_url("https://[2606:4700::1111]/sub").is_ok());
    }

    #[test]
    fn resolver_rejects_mixed_public_and_private_answers() {
        let resolver = PublicResolver::default();
        let mut addresses = resolver.empty();
        addresses.push("8.8.8.8:443".parse().unwrap());
        assert!(public_addresses(addresses.clone()).is_ok());
        addresses.push("127.0.0.1:443".parse().unwrap());
        assert!(matches!(
            public_addresses(addresses),
            Err(ureq::Error::HostNotFound)
        ));
    }

    #[test]
    fn validates_outbounds_and_keeps_private_data_out_of_labels_and_errors() {
        assert_eq!(outbound(TROJAN).unwrap()["type"], "trojan");
        assert_eq!(outbound(VLESS).unwrap()["type"], "vless");
        assert_eq!(outbound(HY2).unwrap()["type"], "hysteria2");
        assert_eq!(
            outbound("socks5://relay.example.com:1080").unwrap()["type"],
            "socks"
        );
        assert_eq!(
            outbound("https://sample-user:sample-secret@relay.example.com:8443").unwrap()["tls"]["enabled"],
            true
        );
        assert_eq!(label(TROJAN, 1), "1. Trojan");
        assert_eq!(label(HY2, 64), "64. Hysteria2");
        for link in [
            "trojan://secret@127.0.0.1:443",
            "trojan://secret@0177.0.0.1:443",
            "trojan://secret@relay.example.com:0",
            "trojan://secret@relay.example.com:443?allowInsecure=1",
            "hy2://secret@relay.example.com:443?sni=relay.example.com&insecure=1",
            "socks://secret@relay.example.com:1080",
            "http://secret@relay.example.com:8080",
            "https://relay.example.com/secret",
            "trojan://secret@relay.example.com:443?type=secret",
        ] {
            let error = outbound(link).unwrap_err().to_string();
            assert!(!error.contains("secret"));
        }
    }
}
