//! Обезличенная диагностика состояния Hop, локальных портов и ошибок `sing-box`.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use chrono::Local;

use crate::core::Shared;
use crate::hy2;
use crate::pac::PORT_PAC;
use crate::proxy_link::ProxyLink;
use crate::settings::{ExitSetting, Servers};
use crate::singbox_config::PORT_CLASH;
use crate::state::{ExitCheck, ExitKind, ProbeResult, Verdict};
use crate::trojan::TcpLink;

const PORT_TIMEOUT: Duration = Duration::from_millis(150);
const MAX_LOG_TAIL_BYTES: u64 = 64 * 1024;
const MAX_ERROR_LINES: usize = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortStatus {
    pub label: &'static str,
    pub port: u16,
    pub open: bool,
}

#[derive(Clone, Debug, Default)]
pub struct RedactSecrets {
    exact: Vec<String>,
    hosts: Vec<String>,
    home_dirs: Vec<String>,
}

impl RedactSecrets {
    pub fn with_subscription(mut self, paths: &crate::CorePaths) -> Self {
        let (exact, hosts) = crate::subscription::redactions(paths);
        self.exact.extend(exact);
        self.hosts.extend(hosts);
        self
    }

    pub fn with_smart_dns(mut self, dns: &crate::settings::SmartDns) -> Self {
        if let Some(raw) = &dns.custom_url {
            self.exact.insert(0, raw.clone());
            if let Ok(url) = dns.endpoint() {
                if let Some(host) = url.host_str() {
                    self.hosts.push(host.into());
                }
                self.exact.push(url.path().to_owned());
            }
        }
        self
    }

    pub fn from_runtime(servers: &Servers, clash_secret: &str) -> Self {
        let mut exact = HashSet::new();
        let mut hosts = HashSet::new();

        if clash_secret.chars().count() >= 4 {
            exact.insert(clash_secret.to_string());
        }

        for own in servers.own.iter().chain(&servers.fallback) {
            let link = own.link.trim();
            if !link.is_empty() {
                exact.insert(link.to_string());
            }
            insert_name_if_specific(&mut exact, &own.name);
            if let Ok(tcp) = TcpLink::parse(link) {
                insert_host(&mut hosts, tcp.host());
                match tcp {
                    TcpLink::Vless(v) => {
                        if !v.uuid.is_empty() {
                            exact.insert(v.uuid);
                        }
                        match &v.security {
                            crate::vless::Security::Reality { pbk, sid } => {
                                if pbk.chars().count() >= 4 {
                                    exact.insert(pbk.clone());
                                }
                                if let Some(s) = sid
                                    && s.chars().count() >= 4
                                {
                                    exact.insert(s.clone());
                                }
                            }
                            crate::vless::Security::Tls { .. } => {
                                insert_host(&mut hosts, &v.sni);
                            }
                        }
                        if let Some(n) = v.name {
                            insert_name_if_specific(&mut exact, &n);
                        }
                    }
                    TcpLink::Trojan(t) => {
                        insert_host(&mut hosts, &t.sni);
                        if t.password.chars().count() >= 4 {
                            exact.insert(t.password);
                        }
                        if let Some(n) = t.name {
                            insert_name_if_specific(&mut exact, &n);
                        }
                    }
                }
            }
        }

        if let Some(udp) = &servers.own_udp {
            let link = udp.link.trim();
            if !link.is_empty() {
                exact.insert(link.to_string());
            }
            insert_name_if_specific(&mut exact, &udp.name);
            if let Ok(h) = hy2::parse(link) {
                insert_host(&mut hosts, &h.host);
                insert_host(&mut hosts, &h.sni);
                if h.password.chars().count() >= 4 {
                    exact.insert(h.password);
                }
                if let Some(op) = h.obfs_password
                    && op.chars().count() >= 4
                {
                    exact.insert(op);
                }
                for pk in h.pubkeys {
                    if pk.chars().count() >= 4 {
                        exact.insert(pk);
                    }
                }
                if let Some(n) = h.name {
                    insert_name_if_specific(&mut exact, &n);
                }
            }
        }

        if let Some(proxy) = &servers.proxy {
            let link = proxy.link.trim();
            if !link.is_empty() {
                exact.insert(link.to_string());
            }
            insert_name_if_specific(&mut exact, &proxy.name);
            if let Ok(p) = ProxyLink::parse(link) {
                if !p.is_loopback_or_local() {
                    insert_host(&mut hosts, &p.host);
                }
                if let Some(ref sni) = p.sni
                    && !p.is_loopback_or_local()
                {
                    insert_host(&mut hosts, sni);
                }
                if let Some(u) = p.username
                    && u.chars().count() >= 4
                {
                    exact.insert(u);
                }
                if let Some(pw) = p.password
                    && pw.chars().count() >= 4
                {
                    exact.insert(pw);
                }
                if let Some(n) = p.name {
                    insert_name_if_specific(&mut exact, &n);
                }
            }
        }

        let mut home_dirs = HashSet::new();
        for var in ["USERPROFILE", "HOME"] {
            if let Ok(val) = std::env::var(var) {
                let trimmed = val.trim().trim_end_matches(['/', '\\']);
                if !trimmed.is_empty() {
                    home_dirs.insert(trimmed.to_string());
                    home_dirs.insert(trimmed.replace('\\', "/"));
                    home_dirs.insert(trimmed.replace('\\', "\\\\"));
                }
            }
        }

        let mut exact: Vec<String> = exact.into_iter().collect();
        exact.sort_by_key(|s| std::cmp::Reverse(s.len()));

        let mut hosts: Vec<String> = hosts.into_iter().collect();
        hosts.sort_by_key(|s| std::cmp::Reverse(s.len()));

        let mut home_dirs: Vec<String> = home_dirs.into_iter().collect();
        home_dirs.sort_by_key(|s| std::cmp::Reverse(s.len()));

        Self {
            exact,
            hosts,
            home_dirs,
        }
    }
}

fn insert_host(hosts: &mut HashSet<String>, host: &str) {
    let h = host.trim();
    if h.is_empty()
        || h.eq_ignore_ascii_case("localhost")
        || h == "127.0.0.1"
        || h == "::1"
    {
        return;
    }
    hosts.insert(h.to_string());
}

fn insert_name_if_specific(exact: &mut HashSet<String>, name: &str) {
    let trimmed = name.trim();
    if trimmed.chars().count() < 4 || is_common_word(trimmed) {
        return;
    }
    exact.insert(trimmed.to_string());
}

fn is_common_word(s: &str) -> bool {
    matches!(
        s.to_lowercase().as_str(),
        "server"
            | "сервер"
            | "proxy"
            | "прокси"
            | "home"
            | "work"
            | "test"
            | "main"
            | "default"
            | "node"
            | "vless"
            | "trojan"
            | "hysteria"
            | "hysteria2"
            | "reality"
            | "local"
            | "localhost"
            | "sing-box"
            | "auto"
            | "direct"
            | "claude"
            | "openai"
            | "antigravity"
            | "custom"
            | "error"
            | "warn"
            | "info"
            | "open"
            | "closed"
    )
}

/// Проверяет список локальных портов на `127.0.0.1` параллельно с таймаутом 150 мс.
pub fn check_ports(main_port: u16, antigravity_port: u16, proxy_check_port: u16) -> Vec<PortStatus> {
    let specs: [(&'static str, u16); 7] = [
        ("Основной прокси", main_port),
        ("Antigravity", antigravity_port),
        ("Clash API", PORT_CLASH),
        ("PAC-сервер", PORT_PAC),
        ("Проверка TCP (own)", ExitKind::Own.check_port()),
        ("Проверка UDP (own-udp)", ExitKind::OwnUdp.check_port()),
        ("Проверка прокси (proxy)", proxy_check_port),
    ];

    thread::scope(|s| {
        let handles: Vec<_> = specs
            .iter()
            .map(|&(label, port)| {
                s.spawn(move || {
                    let addr = SocketAddr::from(([127, 0, 0, 1], port));
                    let open = TcpStream::connect_timeout(&addr, PORT_TIMEOUT).is_ok();
                    PortStatus { label, port, open }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect()
    })
}

/// Удаляет ANSI escape-последовательности (`\x1b[...`, OSC `\x1b]...`) и `\r`.
pub fn strip_ansi(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b {
            if i + 1 < b.len() && b[i + 1] == b'[' {
                i += 2;
                while i < b.len() && (0x20..=0x3F).contains(&b[i]) {
                    i += 1;
                }
                if i < b.len() && (0x40..=0x7E).contains(&b[i]) {
                    i += 1;
                }
                continue;
            }
            if i + 1 < b.len() && b[i + 1] == b']' {
                i += 2;
                while i < b.len() {
                    if b[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if b[i] == 0x1b && i + 1 < b.len() && b[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            i += 1;
            if i < b.len() {
                i += 1;
            }
            continue;
        }
        if b[i] != b'\r' {
            out.push(b[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Читает хвост файла (до `max_bytes`), выравнивая начало по границе строки/UTF-8.
pub fn read_tail_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let truncated = len > max_bytes;
    if truncated {
        file.seek(SeekFrom::Start(len - max_bytes)).ok()?;
    }
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    let slice = if truncated {
        let pos = buf.iter().position(|&b| b == b'\n')?;
        &buf[pos + 1..]
    } else {
        &buf[..]
    };
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn is_singbox_error_line(line: &str) -> bool {
    const TOKENS: &[&str] = &[
        "error",
        "fatal",
        "warn",
        "panic:",
        "failed",
        "timeout",
        "refused",
        "tls:",
        "bind:",
    ];
    let lower = line.to_ascii_lowercase();
    TOKENS.iter().any(|tok| lower.contains(tok))
}

fn last_n_lines(lines: Vec<String>, n: usize) -> Vec<String> {
    let start = lines.len().saturating_sub(n);
    lines.into_iter().skip(start).collect()
}

pub fn collect_singbox_log_errors(path: &Path) -> Vec<String> {
    let Some(raw) = read_tail_utf8(path, MAX_LOG_TAIL_BYTES) else {
        return Vec::new();
    };
    let clean = strip_ansi(&raw);
    let lines: Vec<String> = clean
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && is_singbox_error_line(l))
        .map(str::to_string)
        .collect();
    last_n_lines(lines, MAX_ERROR_LINES)
}

pub fn collect_singbox_stderr_errors(path: &Path) -> Vec<String> {
    let Some(raw) = read_tail_utf8(path, MAX_LOG_TAIL_BYTES) else {
        return Vec::new();
    };
    let clean = strip_ansi(&raw);
    let lines: Vec<String> = clean
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    last_n_lines(lines, MAX_ERROR_LINES)
}

/// Двухуровневое обезличивание текста отчёта и логов.
pub fn sanitize_text(input: &str, secrets: &RedactSecrets) -> String {
    let mut s = input.to_string();

    // Уровень 1: известные секреты, ссылки, хосты и домашний каталог пользователя.
    for home in &secrets.home_dirs {
        s = replace_ascii_case_insensitive(&s, home, "<HOME>", false);
    }
    for secret in &secrets.exact {
        if !secret.is_empty() {
            s = s.replace(secret.as_str(), "[REDACTED]");
        }
    }
    for host in &secrets.hosts {
        s = replace_ascii_case_insensitive(&s, host, "[REDACTED]", true);
    }

    // Уровень 2: универсальная очистка.
    s = redact_proxy_links(&s);
    s = redact_url_userinfo(&s);
    s = redact_bearer(&s);
    s = redact_kv_and_json(&s);
    s = redact_uuids(&s);
    s = redact_nonlocal_ips(&s);
    s = redact_user_paths(&s);
    s
}

fn is_host_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn replace_ascii_case_insensitive(
    input: &str,
    needle: &str,
    replacement: &str,
    check_host_boundaries: bool,
) -> String {
    if needle.is_empty() || input.len() < needle.len() {
        return input.to_string();
    }
    let hay = input.as_bytes();
    let ndl = needle.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last = 0;
    while i + ndl.len() <= hay.len() {
        if hay[i..i + ndl.len()].eq_ignore_ascii_case(ndl) {
            let ok = if check_host_boundaries {
                let left_ok = i == 0 || !is_host_char(hay[i - 1]);
                let right_ok =
                    i + ndl.len() == hay.len() || !is_host_char(hay[i + ndl.len()]);
                left_ok && right_ok
            } else {
                true
            };
            if ok {
                out.push_str(&input[last..i]);
                out.push_str(replacement);
                i += ndl.len();
                last = i;
                continue;
            }
        }
        // Находим следующую границу символа UTF-8.
        i += 1;
        while i < hay.len() && (hay[i] & 0xC0) == 0x80 {
            i += 1;
        }
    }
    out.push_str(&input[last..]);
    out
}

fn redact_proxy_links(input: &str) -> String {
    const SCHEMES: &[&str] = &[
        "hysteria2://",
        "hy2://",
        "vless://",
        "trojan://",
        "vmess://",
        "tuic://",
        "ssr://",
        "ss://",
    ];
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last = 0;

    while i < b.len() {
        let left_ok = i == 0 || (!b[i - 1].is_ascii_alphanumeric() && b[i - 1] != b'-' && b[i - 1] != b'_');
        let matched = if left_ok {
            SCHEMES.iter().find(|&&sc| {
                i + sc.len() <= b.len() && b[i..i + sc.len()].eq_ignore_ascii_case(sc.as_bytes())
            })
        } else {
            None
        };
        if let Some(&sc) = matched {
            let mut end = i + sc.len();
            while end < b.len()
                && !b[end].is_ascii_whitespace()
                && !matches!(b[end], b'"' | b'\'' | b'`' | b'<' | b'>' | b')' | b'}')
            {
                end += 1;
            }
            out.push_str(&input[last..i]);
            out.push_str(sc);
            out.push_str("[REDACTED]");
            i = end;
            last = i;
            continue;
        }
        i += 1;
        while i < b.len() && (b[i] & 0xC0) == 0x80 {
            i += 1;
        }
    }
    out.push_str(&input[last..]);
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last = 0;

    while i + 3 <= b.len() {
        if &b[i..i + 3] == b"://" {
            let auth_start = i + 3;
            let mut k = auth_start;
            let mut at_pos = None;
            while k < b.len()
                && !b[k].is_ascii_whitespace()
                && !matches!(b[k], b'/' | b'?' | b'#' | b'"' | b'\'' | b'`' | b'<' | b'>')
            {
                if b[k] == b'@' {
                    at_pos = Some(k);
                    break;
                }
                k += 1;
            }
            if let Some(at) = at_pos
                && at > auth_start
            {
                out.push_str(&input[last..auth_start]);
                out.push_str("[REDACTED]");
                last = at;
                i = at + 1;
                continue;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    out.push_str(&input[last..]);
    out
}

fn redact_bearer(input: &str) -> String {
    const PREFIX: &[u8] = b"bearer";
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last = 0;

    while i + PREFIX.len() < b.len() {
        let left_ok = i == 0 || (!b[i - 1].is_ascii_alphanumeric() && b[i - 1] != b'_');
        if left_ok && b[i..i + PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
            let mut j = i + PREFIX.len();
            if j < b.len() && matches!(b[j], b' ' | b'\t') {
                while j < b.len() && matches!(b[j], b' ' | b'\t') {
                    j += 1;
                }
                let tok_start = j;
                while j < b.len()
                    && !b[j].is_ascii_whitespace()
                    && !matches!(b[j], b'"' | b'\'' | b'`' | b',' | b';' | b'}' | b')' | b']' | b'>')
                {
                    j += 1;
                }
                if j > tok_start {
                    out.push_str(&input[last..tok_start]);
                    out.push_str("[REDACTED]");
                    last = j;
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
        while i < b.len() && (b[i] & 0xC0) == 0x80 {
            i += 1;
        }
    }
    out.push_str(&input[last..]);
    out
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

/// Сканирует значение в кавычках; при обрыве строки/файла маскирует до конца строки (`closed = false`).
fn scan_quoted_or_eol(
    b: &[u8],
    open_pos: usize,
    quote: u8,
    escaped_quote: bool,
) -> (usize, usize, bool) {
    let mut k = open_pos + if escaped_quote { 2 } else { 1 };
    let val_start = k;
    while k < b.len() {
        if matches!(b[k], b'\r' | b'\n') {
            return (val_start, k, false);
        }
        if escaped_quote {
            if b[k] == b'\\' && k + 1 < b.len() && b[k + 1] == quote {
                return (val_start, k, true);
            }
            if b[k] == b'\\' && k + 1 < b.len() {
                k += 2;
                continue;
            }
        } else {
            if b[k] == b'\\' && k + 1 < b.len() {
                k += 2;
                continue;
            }
            if b[k] == quote {
                return (val_start, k, true);
            }
        }
        k += 1;
    }
    (val_start, k, false)
}

fn redact_kv_and_json(input: &str) -> String {
    const KEYS: &[&str] = &[
        "certificate_public_key_sha256",
        "pubkey-sha256",
        "obfs-password",
        "obfs_password",
        "public_key",
        "short_id",
        "password",
        "secret",
        "server",
        "token",
        "auth",
        "uuid",
        "pbk",
        "sid",
    ];
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last = 0;

    while i < b.len() {
        // 1. JSON ключ: `"key": ...` или `\"key\": ...`
        let escaped_json = i + 1 < b.len() && b[i] == b'\\' && b[i + 1] == b'"';
        let plain_json = !escaped_json && b[i] == b'"';
        if escaped_json || plain_json {
            let q_len = if escaped_json { 2 } else { 1 };
            let key_start = i + q_len;
            if let Some(&key) = KEYS.iter().find(|&&k| {
                let end = key_start + k.len();
                end + q_len <= b.len()
                    && b[key_start..end].eq_ignore_ascii_case(k.as_bytes())
                    && ((escaped_json && b[end] == b'\\' && b[end + 1] == b'"')
                        || (!escaped_json && b[end] == b'"'))
            }) {
                let mut p = key_start + key.len() + q_len;
                while p < b.len() && matches!(b[p], b' ' | b'\t') {
                    p += 1;
                }
                if p < b.len() && b[p] == b':' {
                    p += 1;
                    while p < b.len() && matches!(b[p], b' ' | b'\t') {
                        p += 1;
                    }
                    let val_escaped = p + 1 < b.len() && b[p] == b'\\' && b[p + 1] == b'"';
                    let val_plain = !val_escaped && p < b.len() && b[p] == b'"';
                    if val_escaped || val_plain {
                        let (vs, ve, closed) = scan_quoted_or_eol(b, p, b'"', val_escaped);
                        out.push_str(&input[last..vs]);
                        out.push_str("[REDACTED]");
                        last = ve;
                        i = if closed {
                            ve + if val_escaped { 2 } else { 1 }
                        } else {
                            ve
                        };
                        continue;
                    }
                    if p < b.len() && b[p] == b'[' {
                        let arr_start = p + 1;
                        let mut k = arr_start;
                        let mut in_str = false;
                        let mut found_end = None;
                        while k < b.len() {
                            if in_str {
                                if b[k] == b'\\' && k + 1 < b.len() {
                                    k += 2;
                                    continue;
                                }
                                if b[k] == b'"' {
                                    in_str = false;
                                }
                            } else {
                                if b[k] == b'"' {
                                    in_str = true;
                                } else if b[k] == b']' {
                                    found_end = Some(k);
                                    break;
                                }
                            }
                            k += 1;
                        }
                        if let Some(arr_end) = found_end {
                            out.push_str(&input[last..arr_start]);
                            if escaped_json {
                                out.push_str(r#"\"[REDACTED]\""#);
                            } else {
                                out.push_str("\"[REDACTED]\"");
                            }
                            last = arr_end;
                            i = arr_end + 1;
                            continue;
                        }
                        out.push_str(&input[last..arr_start]);
                        out.push_str("[REDACTED]");
                        last = k;
                        i = k;
                        continue;
                    }
                }
            }
        }

        // 2. Формат key=value
        let left_ok = i == 0 || !is_key_char(b[i - 1]);
        if left_ok
            && let Some(&key) = KEYS.iter().find(|&&k| {
                i + k.len() < b.len() && b[i..i + k.len()].eq_ignore_ascii_case(k.as_bytes())
            })
        {
            let mut p = i + key.len();
            while p < b.len() && matches!(b[p], b' ' | b'\t') {
                p += 1;
            }
            if p < b.len() && b[p] == b'=' {
                p += 1;
                while p < b.len() && matches!(b[p], b' ' | b'\t') {
                    p += 1;
                }
                if p < b.len() && matches!(b[p], b'"' | b'\'') {
                    let q = b[p];
                    let (vs, ve, closed) = scan_quoted_or_eol(b, p, q, false);
                    out.push_str(&input[last..vs]);
                    out.push_str("[REDACTED]");
                    last = ve;
                    i = if closed { ve + 1 } else { ve };
                    continue;
                } else {
                    let vs = p;
                    while p < b.len()
                        && !b[p].is_ascii_whitespace()
                        && !matches!(
                            b[p],
                            b'&' | b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'' | b'<' | b'>'
                        )
                    {
                        p += 1;
                    }
                    if p > vs {
                        out.push_str(&input[last..vs]);
                        out.push_str("[REDACTED]");
                        last = p;
                        i = p;
                        continue;
                    }
                }
            }
        }

        i += 1;
        while i < b.len() && (b[i] & 0xC0) == 0x80 {
            i += 1;
        }
    }
    out.push_str(&input[last..]);
    out
}

fn is_uuid_at(b: &[u8], i: usize) -> bool {
    if i + 36 > b.len() {
        return false;
    }
    if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'-') {
        return false;
    }
    if i + 36 < b.len() && (b[i + 36].is_ascii_alphanumeric() || b[i + 36] == b'-') {
        return false;
    }
    for (offset, &ch) in b[i..i + 36].iter().enumerate() {
        let is_dash = matches!(offset, 8 | 13 | 18 | 23);
        if is_dash {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn redact_uuids(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last = 0;
    while i + 36 <= b.len() {
        if is_uuid_at(b, i) {
            out.push_str(&input[last..i]);
            out.push_str("[REDACTED]");
            i += 36;
            last = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&input[last..]);
    out
}

fn is_ip_boundary(b: u8) -> bool {
    !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'-' | b'_')
}

fn is_ipv6_boundary(b: u8) -> bool {
    !b.is_ascii_alphanumeric() && !matches!(b, b':' | b'.' | b'-' | b'_')
}

fn redact_nonlocal_ips(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last = 0;

    while i < b.len() {
        // IPv6 в квадратных скобках: `[2001:db8::1]`
        if b[i] == b'[' {
            let mut k = i + 1;
            let mut close = None;
            while k < b.len() && k - (i + 1) <= 46 {
                if matches!(b[k], b'\r' | b'\n' | b' ' | b'\t') {
                    break;
                }
                if b[k] == b']' {
                    close = Some(k);
                    break;
                }
                k += 1;
            }
            if let Some(end) = close {
                let inner = &input[i + 1..end];
                if inner.contains(':')
                    && let Ok(ip) = inner.parse::<Ipv6Addr>()
                    && !ip.is_loopback()
                    && !ip.is_unspecified()
                {
                    out.push_str(&input[last..i]);
                    out.push_str("[REDACTED_IP]");
                    i = end + 1;
                    last = i;
                    continue;
                }
            }
        }

        // Голый IPv6 без скобок: `2001:db8::1` или `::ffff:192.0.2.1`
        if (b[i].is_ascii_hexdigit() || b[i] == b':') && (i == 0 || is_ipv6_boundary(b[i - 1])) {
            let mut k = i;
            let mut colons = 0usize;
            while k < b.len()
                && k - i <= 45
                && (b[k].is_ascii_hexdigit() || b[k] == b':' || b[k] == b'.')
            {
                if b[k] == b':' {
                    colons += 1;
                }
                k += 1;
            }
            if colons >= 2
                && (k == b.len() || is_ipv6_boundary(b[k]))
                && let Ok(ip) = input[i..k].parse::<Ipv6Addr>()
            {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    out.push_str(&input[last..i]);
                    out.push_str("[REDACTED_IP]");
                    i = k;
                    last = i;
                    continue;
                }
                i = k;
                continue;
            }
        }

        // IPv4: `a.b.c.d`
        if b[i].is_ascii_digit() && (i == 0 || is_ip_boundary(b[i - 1])) {
            let mut k = i;
            while k < b.len() && k - i <= 15 && (b[k].is_ascii_digit() || b[k] == b'.') {
                k += 1;
            }
            if (k == b.len() || is_ip_boundary(b[k]))
                && let Ok(ip) = input[i..k].parse::<Ipv4Addr>()
            {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    out.push_str(&input[last..i]);
                    out.push_str("[REDACTED_IP]");
                    i = k;
                    last = i;
                    continue;
                }
                i = k;
                continue;
            }
        }

        i += 1;
        while i < b.len() && (b[i] & 0xC0) == 0x80 {
            i += 1;
        }
    }
    out.push_str(&input[last..]);
    out
}

fn is_path_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

fn is_username_end(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'/' | b'\\' | b'"' | b'\'' | b'`' | b':' | b'<' | b'>' | b',' | b';' | b')' | b']' | b'}'
        )
}

fn redact_user_paths(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut last = 0;

    while i < b.len() {
        // Windows: `C:\Users\<name>`, `C:\\Users\\<name>`, `C:/Users/<name>`
        if i + 8 < b.len()
            && b[i].is_ascii_alphabetic()
            && b[i + 1] == b':'
            && is_path_sep(b[i + 2])
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
        {
            let mut p = i + 3;
            if b[i + 2] == b'\\' && p < b.len() && b[p] == b'\\' {
                p += 1;
            }
            if p + 5 < b.len() && b[p..p + 5].eq_ignore_ascii_case(b"users") {
                p += 5;
                if p < b.len() && is_path_sep(b[p]) {
                    if b[p] == b'\\' && p + 1 < b.len() && b[p + 1] == b'\\' {
                        p += 2;
                    } else {
                        p += 1;
                    }
                    let u_start = p;
                    while p < b.len() && !is_username_end(b[p]) {
                        p += 1;
                    }
                    if p > u_start {
                        out.push_str(&input[last..i]);
                        out.push_str("<HOME>");
                        last = p;
                        i = p;
                        continue;
                    }
                }
            }
        }

        // Unix / macOS: `/Users/<name>` или `/home/<name>`
        if b[i] == b'/'
            && (i == 0
                || b[i - 1].is_ascii_whitespace()
                || matches!(b[i - 1], b'"' | b'\'' | b'=' | b'(' | b'[' | b':' | b',' | b';'))
        {
            let prefix_len = if i + 6 < b.len() && b[i + 1..i + 7].eq_ignore_ascii_case(b"users/") {
                Some(7)
            } else if i + 5 < b.len() && b[i + 1..i + 6].eq_ignore_ascii_case(b"home/") {
                Some(6)
            } else {
                None
            };
            if let Some(plen) = prefix_len {
                let mut p = i + plen;
                let u_start = p;
                while p < b.len() && !is_username_end(b[p]) {
                    p += 1;
                }
                if p > u_start {
                    out.push_str(&input[last..i]);
                    out.push_str("<HOME>");
                    last = p;
                    i = p;
                    continue;
                }
            }
        }

        i += 1;
        while i < b.len() && (b[i] & 0xC0) == 0x80 {
            i += 1;
        }
    }
    out.push_str(&input[last..]);
    out
}

fn format_verdict(p: ProbeResult) -> String {
    match (p.verdict, p.latency_ms) {
        (Verdict::Allows, Some(ms)) => format!("OK ({ms} мс)"),
        (Verdict::Allows, None) => "OK".into(),
        (Verdict::Blocked, _) => "заблокирован (403)".into(),
        (Verdict::Error(c), _) => format!("ошибка HTTP {c}"),
        (Verdict::NoConnection, _) => "нет связи".into(),
    }
}

fn format_check_summary(c: Option<ExitCheck>) -> String {
    let Some(c) = c else {
        return "не проверялся".into();
    };
    let mut parts = Vec::new();
    for (name, probe) in [
        ("Anthropic", c.anthropic),
        ("OpenAI", c.openai),
        ("Antigravity HTTP", c.antigravity),
    ] {
        if let Some(p) = probe {
            parts.push(format!("{name}: {}", format_verdict(p)));
        }
    }
    if parts.is_empty() {
        "нет активных целей".into()
    } else {
        parts.join(", ")
    }
}

/// Формирует обезличенный диагностический отчёт по состоянию Hop и `sing-box`.
pub fn build_report(shared: &Shared) -> String {
    let snap = shared.state.snapshot();
    let settings = shared.settings.lock().unwrap().clone();
    let servers = shared.servers.lock().unwrap().clone();
    let secrets = RedactSecrets::from_runtime(&servers, &shared.secret).with_smart_dns(&settings.smart_dns).with_subscription(&shared.paths);

    let mut ports = check_ports(
        settings.main_port,
        settings.antigravity_port,
        shared.proxy_check_port.load(Ordering::SeqCst),
    );
    if snap.fallback_name.is_some() {
        let port = ExitKind::Fallback.check_port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let open = TcpStream::connect_timeout(&addr, PORT_TIMEOUT).is_ok();
        ports.push(PortStatus { label: "Проверка резерва (fallback)", port, open });
    }
    let stderr_errs = collect_singbox_stderr_errors(&shared.paths.sing_box_stderr_log());
    let log_errs = collect_singbox_log_errors(&shared.paths.sing_box_log());

    let app_version = shared.platform.app_version();
    let arch = std::env::consts::ARCH;
    let os_version = shared.platform.os_version();
    let now = Local::now().format("%Y-%m-%d %H:%M:%S %:z");

    let sb_status = if snap.singbox.ready {
        "запущен (ready)"
    } else {
        "остановлен"
    };
    let mode_str = match snap.setting {
        ExitSetting::Auto => "Авто",
        ExitSetting::Own => "TCP (own)",
        ExitSetting::OwnUdp => "UDP (own-udp)",
        ExitSetting::Proxy => "Прокси (proxy)",
    };
    let current_exit = match snap.current {
        Some(ExitKind::Own) => "TCP (own)",
        Some(ExitKind::OwnUdp) => "UDP (own-udp)",
        Some(ExitKind::Fallback) => "Резерв (fallback)",
        Some(ExitKind::Proxy) => "Прокси (proxy)",
        None => "не выбран",
    };
    let tcp_configured = if servers.own.is_some() { "настроен" } else { "не задан" };
    let udp_configured = if servers.own_udp.is_some() { "настроен" } else { "не задан" };
    let proxy_configured = if servers.proxy.is_some() { "настроен" } else { "не задан" };
    let magicdns_configured = if settings.smart_dns.enabled { "включён" } else { "выключен" };

    let sysproxy_status = if !shared.platform.supports_sysproxy() {
        "не поддерживается на этой ОС".to_string()
    } else {
        let enabled = if settings.system_proxy { "включён" } else { "выключен" };
        let applied = if shared.platform.sysproxy_is_applied() {
            "применён"
        } else {
            "не применён"
        };
        format!("{enabled} в настройках, в системе: {applied}")
    };

    let pac_status = if !shared.platform.needs_pac_server() {
        "не требуется"
    } else if shared.pac_up.load(Ordering::SeqCst) {
        "запущен"
    } else {
        "не запущен"
    };

    let dns_status = if !shared.platform.supports_dns_sni() {
        "не используется"
    } else if shared.dns_in_up.load(Ordering::SeqCst) {
        "включён (127.0.0.2:53)"
    } else {
        "не запущен (127.0.0.2:53 занят)"
    };

    let sni_status = if !shared.platform.supports_dns_sni() {
        "не используется"
    } else if shared.sni_up.load(Ordering::SeqCst) {
        "запущен (127.0.0.2:443)"
    } else {
        "не запущен (127.0.0.2:443 занят)"
    };

    let ads_state = if settings.ads_block { "вкл" } else { "выкл" };
    let ads_file = if crate::ads::valid(&shared.paths, &shared.paths.ads_ruleset()) {
        "ads.srs валиден"
    } else {
        "ads.srs отсутствует"
    };

    let update_status = match &snap.available_update {
        Some(u) => format!("доступна {} ({})", u.version, u.tag),
        None => "нет (или не проверялось)".to_string(),
    };

    let mut out = String::new();
    out.push_str("=== Диагностика Hop ===\n");
    out.push_str(&format!("Версия Hop: {app_version} ({arch})\n"));
    out.push_str(&format!("ОС: {os_version}\n"));
    out.push_str(&format!("Время формирования: {now}\n\n"));

    out.push_str("--- Состояние ---\n");
    out.push_str(&format!("sing-box: {sb_status}\n"));
    out.push_str(&format!("Режим выбора: {mode_str}\n"));
    out.push_str(&format!("Активный выход: {current_exit}\n"));
    out.push_str(&format!("TCP-сервер: {tcp_configured}\n"));
    out.push_str(&format!("UDP-сервер: {udp_configured}\n"));
    out.push_str(&format!("Сторонний прокси: {proxy_configured}\n"));
    out.push_str(&format!("Smart DNS в настройках: {magicdns_configured}\n"));
    if servers.own.is_some() {
        out.push_str(&format!("Проверка TCP: {}\n", format_check_summary(snap.own_check)));
    }
    if servers.own_udp.is_some() {
        out.push_str(&format!(
            "Проверка UDP: {}\n",
            format_check_summary(snap.own_udp_check)
        ));
    }
    if snap.fallback_name.is_some() {
        out.push_str(&format!("Проверка резерва: {}\n", format_check_summary(snap.fallback_check)));
    }
    if servers.proxy.is_some() {
        out.push_str(&format!(
            "Проверка прокси: {}\n",
            format_check_summary(snap.proxy_check)
        ));
    }
    out.push_str(&format!("Системный прокси: {sysproxy_status}\n"));
    out.push_str(&format!("PAC-сервер: {pac_status}\n"));
    out.push_str(&format!("DNS Hop: {dns_status}\n"));
    out.push_str(&format!("SNI-пересыльщик: {sni_status}\n"));
    out.push_str(&format!("Блокировка рекламы: {ads_state} ({ads_file})\n"));
    out.push_str(&format!("Обновление: {update_status}\n\n"));

    out.push_str("--- Локальные порты (127.0.0.1) ---\n");
    for p in ports {
        let st = if p.open { "слушает" } else { "закрыт" };
        out.push_str(&format!("{}: {} — {st}\n", p.label, p.port));
    }
    out.push('\n');

    out.push_str("--- Последние ошибки sing-box ---\n");
    let mut has_errors = false;
    if let Some(err) = &snap.config_error {
        has_errors = true;
        out.push_str(&format!(
            "Ошибка конфигурации: {}\n",
            sanitize_text(err, &secrets)
        ));
    }
    if let Some(err) = &snap.singbox.error {
        has_errors = true;
        out.push_str(&format!(
            "Ошибка процесса sing-box: {}\n",
            sanitize_text(err, &secrets)
        ));
    }
    if !stderr_errs.is_empty() {
        has_errors = true;
        out.push_str("sing-box.stderr.log:\n");
        for line in stderr_errs {
            out.push_str(&format!("  {}\n", sanitize_text(&line, &secrets)));
        }
    }
    if !log_errs.is_empty() {
        has_errors = true;
        out.push_str("sing-box.log:\n");
        for line in log_errs {
            out.push_str(&format!("  {}\n", sanitize_text(&line, &secrets)));
        }
    }
    if !has_errors {
        out.push_str("Ошибок sing-box не найдено.\n");
    }

    sanitize_text(&out, &secrets)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
    use std::sync::{Arc, Mutex, OnceLock};

    use anyhow::Result;

    use super::*;
    use crate::core::{Platform, SingBoxController};
    use crate::paths::CorePaths;
    use crate::settings::{CheckTargets, OwnServer, Settings};
    use crate::state::{Snapshot, State};

    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "hop-diag-test-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn hides_custom_doh_host_and_path() {
        let dns = crate::settings::SmartDns {
            custom_url: Some("https://my.dns.example:8443/personal-id/query".into()),
            ..Default::default()
        };
        let secrets = RedactSecrets::default().with_smart_dns(&dns);
        let result = sanitize_text("https://my.dns.example:8443/personal-id/query my.dns.example /personal-id/query", &secrets);
        assert!(!result.contains("personal-id") && !result.contains("my.dns.example"));
    }

    #[test]
    fn sanitizes_all_server_links_and_tokens() {
        let links = [
            "hysteria2://superpass@198.51.100.10:8443/?sni=cdn.example.org&obfs=salamander&obfs-password=obfsSecret&pubkey-sha256=deadbeef#MyNode",
            "hy2://p2@host.example.com:443/?sni=s.com&insecure=1",
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.5:443?security=reality&pbk=PubKeyBase64Here&sid=a1b2c3d4&sni=www.microsoft.com#SecretNode",
            "trojan://trPass123@trojan.example.net:443?sni=trojan.example.net",
            "vmess://eyJhZGQiOiIxLjIuMy40In0=",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:8388#node",
            "ssr://bG9jYWxob3N0OjgwODA6b3JpZ2lu",
            "tuic://uuid:pass@tuic.example.com:443",
        ];
        let secrets = RedactSecrets::default();
        for link in links {
            let input = format!("bad link: {link} end");
            let out = sanitize_text(&input, &secrets);
            let scheme = link.split("://").next().unwrap();
            assert_eq!(out, format!("bad link: {scheme}://[REDACTED] end"));
        }
    }

    #[test]
    fn sanitizes_secrets_json_errors_hosts_and_user_paths() {
        let servers = Servers {
            own: Some(OwnServer {
                link: "vless://11111111-2222-3333-4444-555555555555@198.51.100.77:443?security=reality&pbk=MyPublicKey12345&sid=deadbeef&sni=www.microsoft.com#AlphaServer".into(),
                name: "AlphaServer".into(),
            }),
            own_udp: Some(OwnServer {
                link: "hysteria2://Hy2Pass999@udp.secret-node.example:8443/?sni=example.org&obfs=salamander&obfs-password=ObfsPass888&pubkey-sha256=CertHashXYZ123#Server".into(),
                name: "Server".into(),
            }),
            proxy: None,
            fallback: None,
        };
        let secrets = RedactSecrets::from_runtime(&servers, "clashApiSecret999");

        let raw = concat!(
            "sing-box check: FATAL[0000] C:\\Users\\alice\\AppData\\Local\\Hop\\config\\sing-box.json ",
            "/home/bob/.config/hop/sing-box.json ",
            "Authorization: Bearer clashApiSecret999 ",
            "Authorization: Bearer otherToken123 ",
            "http://admin:topsecret@127.0.0.1:8080/api ",
            "dial tcp 198.51.100.77:443 & udp.secret-node.example:8443 ",
            "node AlphaServer and generic Server ",
            "params: pbk=MyPublicKey12345&sid=ab&obfs-password=ObfsPass888&password=rawpass ",
            r#"json: {"type":"vless","server":"198.51.100.77","server_port":443,"uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","tls":{"reality":{"public_key":"PubKey99","short_id":"12ab"},"certificate_public_key_sha256":["CertHashXYZ123","AnotherHash"]}}"#,
        );

        let clean = sanitize_text(raw, &secrets);
        for forbidden in [
            "alice",
            "bob",
            "clashApiSecret999",
            "otherToken123",
            "admin:topsecret",
            "topsecret",
            "198.51.100.77",
            "udp.secret-node.example",
            "AlphaServer",
            "MyPublicKey12345",
            "ObfsPass888",
            "rawpass",
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "PubKey99",
            "12ab",
            "CertHashXYZ123",
            "AnotherHash",
            "sid=ab",
        ] {
            assert!(!clean.contains(forbidden), "leaked {forbidden} in: {clean}");
        }
        // Общее слово "Server" и технические поля вроде "server_port":443 не ломаются.
        assert!(clean.contains("generic Server"));
        assert!(clean.contains(r#""server_port":443"#));
        assert!(clean.contains("<HOME>"));

        // Оборванные строки и сторонние/DNS-резолвленные IP из журналов не утекают,
        // а localhost (127.0.0.1) сохраняется.
        let edge = concat!(
            "dial tcp 192.0.2.55:443: i/o timeout; ",
            "dial tcp [2001:db8::42]:443: refused; ",
            "bare ipv6 2001:db8::99 and local ::1; ",
            "listen 127.0.0.1:1400; ",
            "password=\"cutPass999\n",
            r#"{"token":"cutToken888"#,
        );
        let clean_edge = sanitize_text(edge, &secrets);
        for forbidden in ["192.0.2.55", "2001:db8::42", "2001:db8::99", "cutPass999", "cutToken888"] {
            assert!(!clean_edge.contains(forbidden), "leaked {forbidden} in: {clean_edge}");
        }
        assert!(clean_edge.contains("127.0.0.1:1400"));
        assert!(clean_edge.contains("local ::1"));
        assert!(clean_edge.contains("[REDACTED_IP]"));

        // Длинный и многострочный JSON-массив с многобайтовым UTF-8 > 4096 байт не паникует и не раскрывает хвост.
        let big_pad = "б".repeat(4200);
        let big_json = format!(
            "{{\"certificate_public_key_sha256\":[\n  \"{big_pad}\",\n  \"TailSecretKey\"\n]}}"
        );
        let clean_big = sanitize_text(&big_json, &secrets);
        assert!(!clean_big.contains("TailSecretKey"));
    }

    #[test]
    fn collects_errors_and_strips_ansi() {
        let dir = temp_dir("logs");
        let sb_log = dir.join("sing-box.log");
        let sb_stderr = dir.join("sing-box.stderr.log");

        let mut log_content = String::new();
        log_content.push_str("\x1b[32mINFO\x1b[0m[0000] started ok\n");
        for i in 0..20 {
            log_content.push_str(&format!(
                "\x1b[31mERROR\x1b[0m[{i:04}] dial tcp 1.2.3.4:443 failed: timeout\n"
            ));
        }
        log_content.push_str("WARN[0021] tls: handshake failed\n");
        fs::write(&sb_log, log_content).unwrap();

        let mut stderr_content = String::new();
        for i in 0..18 {
            stderr_content.push_str(&format!("\x1b[1;33mpanic: err {i}\x1b[0m\r\n"));
        }
        stderr_content.push_str("   \n");
        fs::write(&sb_stderr, stderr_content).unwrap();

        let errs = collect_singbox_log_errors(&sb_log);
        assert_eq!(errs.len(), 15);
        assert!(!errs.iter().any(|l| l.contains('\x1b')));
        assert!(!errs.iter().any(|l| l.contains("started ok")));
        assert!(errs.last().unwrap().contains("tls: handshake failed"));

        let stderr_errs = collect_singbox_stderr_errors(&sb_stderr);
        assert_eq!(stderr_errs.len(), 15);
        assert_eq!(stderr_errs.first().unwrap(), "panic: err 3");
        assert_eq!(stderr_errs.last().unwrap(), "panic: err 17");

        let _ = fs::remove_dir_all(&dir);
    }

    struct DummyCtrl;
    impl SingBoxController for DummyCtrl {
        fn set_ports(&self, _ports: Vec<u16>) {}
        fn restart(&self) {}
        fn pause(&self) {}
        fn stop(&self) {}
    }

    struct DummyPlatform;
    impl Platform for DummyPlatform {
        fn start_supervisor(
            &self,
            _paths: CorePaths,
            _state: Arc<State>,
            _blocked: bool,
            _ports: Vec<u16>,
            _on_ready: Box<dyn Fn() + Send + Sync>,
        ) -> Result<Arc<dyn SingBoxController>> {
            Ok(Arc::new(DummyCtrl))
        }
    }

    #[test]
    fn build_report_on_temp_dir_and_no_errors_message() {
        let dir = temp_dir("report");
        let paths = CorePaths::with_data_and_bin(&dir, "sing-box");
        fs::create_dir_all(paths.logs()).unwrap();
        fs::create_dir_all(paths.config()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open_port = listener.local_addr().unwrap().port();

        let mut settings = Settings::default();
        settings.main_port = open_port;

        let servers = Servers {
            own: Some(OwnServer {
                link: "trojan://SuperSecretPw@secret.vpn.example:443?sni=secret.vpn.example#MyPrivateNode".into(),
                name: "MyPrivateNode".into(),
            }),
            own_udp: None,
            proxy: None,
            fallback: None,
        };

        let mut snap = Snapshot::new(
            ExitSetting::Auto,
            CheckTargets::default(),
            Some("MyPrivateNode".into()),
            None,
        );
        snap.current = Some(ExitKind::Own);
        snap.singbox.ready = true;

        let shared = Shared {
            paths: paths.clone(),
            platform: Arc::new(DummyPlatform),
            state: Arc::new(State::new(snap)),
            secret: "ClashSecretToken123".into(),
            settings: Mutex::new(settings),
            servers: Mutex::new(servers),
            switch_lock: Mutex::new(()),
            server_lock: Mutex::new(()),
            sysproxy_lock: Mutex::new(()),
            unconfirmed: AtomicBool::new(false),
            bound_iface: Mutex::new(None),
            bound_net_sig: Mutex::new(None),
            proxy_check_port: std::sync::atomic::AtomicU16::new(ExitKind::Proxy.check_port()),
            pac_up: AtomicBool::new(false),
            pac_body: Arc::new(Mutex::new(String::new())),
            dns_in_up: AtomicBool::new(false),
            sni_up: AtomicBool::new(false),
            custom_domains: Arc::new(Mutex::new(Vec::new())),
            proxy_all_google: Arc::new(AtomicBool::new(false)),
            smart_google: Arc::new(AtomicBool::new(false)),
            sni_main_port: Arc::new(std::sync::atomic::AtomicU16::new(1400)),
            sni_antigravity_port: Arc::new(std::sync::atomic::AtomicU16::new(1414)),
            supervisor: OnceLock::new(),
            config_gen: AtomicU64::new(1),
            net_gen: AtomicU64::new(1),
        };

        let report_clean = build_report(&shared);
        assert!(report_clean.contains("Ошибок sing-box не найдено."));
        assert!(report_clean.contains(&format!("Основной прокси: {open_port} — слушает")));
        assert!(report_clean.contains("TCP-сервер: настроен"));
        assert!(report_clean.contains("UDP-сервер: не задан"));
        assert!(report_clean.contains("Сторонний прокси: не задан"));
        assert!(report_clean.contains("DNS Hop:"));
        assert!(report_clean.contains("SNI-пересыльщик:"));
        assert!(report_clean.contains("Блокировка рекламы: выкл (ads.srs отсутствует)"));
        assert!(!report_clean.contains("MyPrivateNode"));
        assert!(!report_clean.contains("SuperSecretPw"));
        assert!(!report_clean.contains("secret.vpn.example"));
        assert!(!report_clean.contains("ClashSecretToken123"));

        // Теперь с ошибками в sing-box.log
        fs::write(
            paths.sing_box_log(),
            "ERROR[0001] dial tcp secret.vpn.example:443 failed: trojan://SuperSecretPw@secret.vpn.example:443\n",
        )
        .unwrap();
        let report_with_err = build_report(&shared);
        assert!(!report_with_err.contains("Ошибок sing-box не найдено."));
        assert!(report_with_err.contains("sing-box.log:"));
        assert!(!report_with_err.contains("SuperSecretPw"));
        assert!(!report_with_err.contains("secret.vpn.example"));

        drop(listener);
        let _ = fs::remove_dir_all(&dir);
    }
}
