//! Пересыльщик для DNS-подмены: 127.0.0.2:443.
//!
//! DNS Hop (sing-box, 127.0.0.2:53) отвечает на проксируемые домены адресом 127.0.0.2. Программа, которая
//! не слушает системный прокси (например, часть приложения Claude), приходит сюда с обычным TLS.
//! Читаем ClientHello, берём имя сервера (SNI), пускаем только разрешённые домены и отдаём
//! соединение в sing-box через CONNECT на основной порт или порт Antigravity.
//! TLS не расшифровывается: байты ClientHello пересылаются как есть.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::applog::log;
use crate::singbox_config::{
    ANTHROPIC, ANTIGRAVITY_DIRECT_GOOGLEAPIS, ANTIGRAVITY_SUFFIXES, LOCAL_IP, OPENAI,
    antigravity_exact_hosts, google_dns_bypass, google_domains,
};

pub const PORT_SNI: u16 = 443;
/// Предел на размер ClientHello вместе с заголовками записей.
const MAX_HELLO: usize = 32 * 1024;
const MAX_CONNS: usize = 512;

static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

type ActiveConns = Arc<Mutex<HashMap<u64, Vec<TcpStream>>>>;

/// Запущенный SNI-пересыльщик; закрывает сокеты и поток при `stop()` или `Drop`.
pub struct SniServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    conns: ActiveConns,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl SniServer {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        {
            let mut map = self.conns.lock().unwrap();
            for (_, streams) in map.drain() {
                for s in streams {
                    let _ = s.shutdown(Shutdown::Both);
                }
            }
        }
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}

impl Drop for SniServer {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ConnGuard {
    id: u64,
    conns: ActiveConns,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.conns.lock().unwrap().remove(&self.id);
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Поднимает пересыльщик на `127.0.0.2:443`. None — адрес занят.
pub fn start(
    main_port: Arc<AtomicU16>,
    custom_domains: Arc<Mutex<Vec<String>>>,
    proxy_all_google: Arc<AtomicBool>,
) -> Option<SniServer> {
    start_on(LOCAL_IP, PORT_SNI, main_port, custom_domains, proxy_all_google)
}

/// Поднимает пересыльщик на указанном адресе и порту (`0` — любой свободный порт).
pub fn start_on(
    ip: &str,
    port: u16,
    main_port: Arc<AtomicU16>,
    custom_domains: Arc<Mutex<Vec<String>>>,
    proxy_all_google: Arc<AtomicBool>,
) -> Option<SniServer> {
    start_on_with_ports(
        ip,
        port,
        main_port.clone(),
        main_port,
        custom_domains,
        proxy_all_google,
        Arc::new(AtomicBool::new(false)),
    )
}

pub(crate) fn start_with_ports(
    main_port: Arc<AtomicU16>,
    antigravity_port: Arc<AtomicU16>,
    custom_domains: Arc<Mutex<Vec<String>>>,
    proxy_all_google: Arc<AtomicBool>,
    antigravity_magicdns: Arc<AtomicBool>,
) -> Option<SniServer> {
    start_on_with_ports(
        LOCAL_IP,
        PORT_SNI,
        main_port,
        antigravity_port,
        custom_domains,
        proxy_all_google,
        antigravity_magicdns,
    )
}

fn start_on_with_ports(
    ip: &str,
    port: u16,
    main_port: Arc<AtomicU16>,
    antigravity_port: Arc<AtomicU16>,
    custom_domains: Arc<Mutex<Vec<String>>>,
    proxy_all_google: Arc<AtomicBool>,
    antigravity_magicdns: Arc<AtomicBool>,
) -> Option<SniServer> {
    let listener = match TcpListener::bind((ip, port)) {
        Ok(l) => l,
        Err(e) => {
            log(format!("подмена DNS: {ip}:{port} не занять: {e}"));
            return None;
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        log(format!("подмена DNS: не удалось настроить сокет: {e}"));
        return None;
    }
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => {
            log(format!("подмена DNS: local_addr: {e}"));
            return None;
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let conns: ActiveConns = Arc::new(Mutex::new(HashMap::new()));
    let conns2 = conns.clone();

    let handle = std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((s, _)) => {
                    if stop2.load(Ordering::SeqCst) {
                        let _ = s.shutdown(Shutdown::Both);
                        break;
                    }
                    if ACTIVE.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
                        ACTIVE.fetch_sub(1, Ordering::SeqCst);
                        let _ = s.shutdown(Shutdown::Both);
                        continue;
                    }
                    let _ = s.set_nonblocking(false);
                    let id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
                    if let Ok(sc) = s.try_clone() {
                        conns2.lock().unwrap().insert(id, vec![sc]);
                    } else {
                        conns2.lock().unwrap().insert(id, Vec::new());
                    }
                    let domains = custom_domains.clone();
                    let main_p = main_port.clone();
                    let antigravity_p = antigravity_port.clone();
                    let all_google = proxy_all_google.clone();
                    let magic = antigravity_magicdns.clone();
                    let conns_c = conns2.clone();
                    let stop_c = stop2.clone();
                    std::thread::spawn(move || {
                        let _guard = ConnGuard { id, conns: conns_c.clone() };
                        if stop_c.load(Ordering::SeqCst) {
                            let _ = s.shutdown(Shutdown::Both);
                            return;
                        }
                        let route = |host: &str| {
                            let domains = domains.lock().unwrap();
                            if magic.load(Ordering::Relaxed) && host == crate::singbox_config::GOOGLE_USERINFO {
                                return Some(antigravity_p.load(Ordering::Relaxed));
                            }
                            upstream_port(
                                host,
                                &domains,
                                all_google.load(Ordering::Relaxed),
                                main_p.load(Ordering::Relaxed),
                                antigravity_p.load(Ordering::Relaxed),
                            )
                        };
                        if let Err(e) = handle(s, route, id, &conns_c, &stop_c)
                            && !stop_c.load(Ordering::SeqCst)
                        {
                            log(format!("подмена DNS: {e}"));
                        }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    if stop2.load(Ordering::SeqCst) {
                        break;
                    }
                    log(format!("подмена DNS: accept: {e}"));
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    Some(SniServer {
        addr,
        stop,
        conns,
        thread: Mutex::new(Some(handle)),
    })
}

/// Чтение с общим сроком: каждый `read` получает только остаток времени.
struct Deadline<'a> {
    s: &'a TcpStream,
    until: Instant,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "ClientHello не пришёл за 10 с",
            ));
        }
        self.s.set_read_timeout(Some(left))?;
        (&*self.s).read(buf)
    }
}

/// Копирует в одну сторону. Конец потока — закрыть запись у получателя;
/// ошибка — закрыть оба сокета целиком, чтобы встречный поток не остался висеть.
fn pump(mut from: TcpStream, mut to: TcpStream) {
    match io::copy(&mut from, &mut to) {
        Ok(_) => {
            let _ = to.shutdown(Shutdown::Write);
        }
        Err(_) => {
            let _ = from.shutdown(Shutdown::Both);
            let _ = to.shutdown(Shutdown::Both);
        }
    }
}

fn handle(
    client: TcpStream,
    route: impl FnOnce(&str) -> Option<u16>,
    conn_id: u64,
    conns: &ActiveConns,
    stop: &AtomicBool,
) -> io::Result<()> {
    let hello = read_client_hello(&mut Deadline {
        s: &client,
        until: Instant::now() + Duration::from_secs(10),
    })?;
    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }
    let host = match parse_sni(&hello) {
        Some(h) => h,
        None => return Err(io::Error::other("нет имени сервера в ClientHello")),
    };
    let Some(port) = route(&host) else {
        return Err(io::Error::other(format!(
            "{host}: не разрешённый домен, закрыто"
        )));
    };

    let mut up = TcpStream::connect_timeout(
        &([127, 0, 0, 1], port).into(),
        Duration::from_secs(5),
    )?;
    if let Ok(uc) = up.try_clone() {
        let mut map = conns.lock().unwrap();
        if let Some(list) = map.get_mut(&conn_id) {
            list.push(uc);
        }
    }
    if stop.load(Ordering::SeqCst) {
        let _ = up.shutdown(Shutdown::Both);
        return Ok(());
    }
    up.set_read_timeout(Some(Duration::from_secs(15)))?;
    up.write_all(
        format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
    )?;
    read_connect_reply(&mut up).map_err(|e| io::Error::other(format!("{host}: {e}")))?;
    up.write_all(&hello)?;

    client.set_read_timeout(None)?;
    up.set_read_timeout(None)?;
    let _ = client.set_nodelay(true);
    let _ = up.set_nodelay(true);
    let (c2, u2) = (client.try_clone()?, up.try_clone()?);
    let t = std::thread::spawn(move || pump(u2, c2));
    pump(client, up);
    let _ = t.join();
    Ok(())
}

/// Читает TLS-записи рукопожатия, пока не наберётся всё сообщение ClientHello.
/// Возвращает сырые байты (для пересылки); разбор — в `parse_sni`.
fn read_client_hello(s: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(2048);
    let mut hs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr)?;
        if hdr[0] != 0x16 {
            return Err(io::Error::other("не TLS"));
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len == 0 || raw.len() + 5 + len > MAX_HELLO {
            return Err(io::Error::other("ClientHello неверной длины"));
        }
        let mut body = vec![0u8; len];
        s.read_exact(&mut body)?;
        raw.extend_from_slice(&hdr);
        raw.extend_from_slice(&body);
        hs.extend_from_slice(&body);
        if hs.len() >= 4 {
            if hs[0] != 0x01 {
                return Err(io::Error::other("первое сообщение не ClientHello"));
            }
            let need =
                4 + ((hs[1] as usize) << 16 | (hs[2] as usize) << 8 | hs[3] as usize);
            if need > MAX_HELLO {
                return Err(io::Error::other("ClientHello слишком большой"));
            }
            if hs.len() >= need {
                return Ok(raw);
            }
        }
    }
}

/// Имя сервера из ClientHello, собранного из записей (`raw` — с заголовками записей).
pub(crate) fn parse_sni(raw: &[u8]) -> Option<String> {
    let mut hs = Vec::new();
    let mut i = 0;
    while i + 5 <= raw.len() {
        let len = u16::from_be_bytes([raw[i + 3], raw[i + 4]]) as usize;
        hs.extend_from_slice(raw.get(i + 5..i + 5 + len)?);
        i += 5 + len;
    }
    let mut r = Reader { b: &hs, p: 0 };
    if r.u8()? != 0x01 {
        return None;
    }
    let body_len = r.u24()?;
    let mut r = Reader {
        b: r.take(body_len)?,
        p: 0,
    };
    r.take(2 + 32)?;
    let n = r.u8()? as usize;
    r.take(n)?;
    let n = r.u16()? as usize;
    r.take(n)?;
    let n = r.u8()? as usize;
    r.take(n)?;
    let n = r.u16()? as usize;
    let mut ext = Reader {
        b: r.take(n)?,
        p: 0,
    };
    while ext.p < ext.b.len() {
        let typ = ext.u16()?;
        let n = ext.u16()? as usize;
        let data = ext.take(n)?;
        if typ != 0 {
            continue;
        }
        let mut list = Reader { b: data, p: 0 };
        let n = list.u16()? as usize;
        let mut list = Reader {
            b: list.take(n)?,
            p: 0,
        };
        while list.p < list.b.len() {
            let kind = list.u8()?;
            let n = list.u16()? as usize;
            let name = list.take(n)?;
            if kind == 0 {
                return clean_host(name);
            }
        }
        return None;
    }
    None
}

/// Только [a-z0-9.-], до 253 символов, без пустых меток; в нижний регистр.
fn clean_host(name: &[u8]) -> Option<String> {
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let s = std::str::from_utf8(name).ok()?.to_ascii_lowercase();
    let s = s.strip_suffix('.').unwrap_or(&s).to_string();
    let ok = s
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
        && s.split('.').all(|l| !l.is_empty() && l.len() <= 63);
    ok.then_some(s)
}

fn matches_any_suffix<'a>(host: &str, suffixes: impl IntoIterator<Item = &'a str>) -> bool {
    suffixes
        .into_iter()
        .any(|d| host == d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.')))
}

fn upstream_port(
    host: &str,
    custom: &[String],
    proxy_all_google: bool,
    main_port: u16,
    antigravity_port: u16,
) -> Option<u16> {
    if proxy_all_google && google_domains().matches(host) {
        return (!google_dns_bypass(host)).then_some(antigravity_port);
    }
    if matches_any_suffix(host, ANTIGRAVITY_DIRECT_GOOGLEAPIS.iter().copied()) {
        return None;
    }
    if antigravity_exact_hosts().contains(host)
        || matches_any_suffix(host, ANTIGRAVITY_SUFFIXES.iter().copied())
    {
        return Some(antigravity_port);
    }
    matches_any_suffix(
        host,
        ANTHROPIC
            .iter()
            .chain(OPENAI)
            .copied()
            .chain(custom.iter().map(String::as_str)),
    )
    .then_some(main_port)
}

/// Ждёт ответ прокси на CONNECT: строка статуса 200 и пустая строка.
fn read_connect_reply(s: &mut impl Read) -> io::Result<()> {
    let mut buf = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 4096 {
            return Err(io::Error::other("слишком длинный ответ прокси"));
        }
        if s.read(&mut b)? == 0 {
            return Err(io::Error::other("прокси закрыл соединение"));
        }
        buf.push(b[0]);
    }
    let line = buf.split(|&c| c == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let mut parts = line.split_whitespace();
    let _ver = parts.next();
    if parts.next() == Some("200") {
        Ok(())
    } else {
        Err(io::Error::other(format!("прокси ответил: {}", line.trim())))
    }
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.p.checked_add(n)?;
        let s = self.b.get(self.p..end)?;
        self.p = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.take(2)?;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        let s = self.take(3)?;
        Some((s[0] as usize) << 16 | (s[1] as usize) << 8 | s[2] as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Минимальный ClientHello с SNI, разрезанный на записи по `split` байт.
    fn hello(host: &str, split: usize) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sni = vec![];
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        let mut ext = vec![0x00, 0x0a, 0x00, 0x02, 0x00, 0x1d];
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(32);
        body.extend_from_slice(&[1u8; 32]);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut raw = vec![];
        for chunk in hs.chunks(split) {
            raw.extend_from_slice(&[0x16, 0x03, 0x01]);
            raw.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            raw.extend_from_slice(chunk);
        }
        raw
    }

    #[test]
    fn sni_one_and_many_records() {
        for split in [4096, 50, 7] {
            let raw = hello("API.Anthropic.com", split);
            let got = read_client_hello(&mut raw.as_slice()).unwrap();
            assert_eq!(got, raw);
            assert_eq!(parse_sni(&got).as_deref(), Some("api.anthropic.com"));
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(read_client_hello(&mut &b"GET / HTTP/1.1\r\n\r\n"[..]).is_err());
        let mut raw = hello("claude.ai", 4096);
        raw.truncate(raw.len() - 3);
        assert!(read_client_hello(&mut raw.as_slice()).is_err());
        assert!(parse_sni(&raw).is_none());
        assert!(clean_host(b"bad host").is_none());
        assert!(clean_host(b"a..b").is_none());
        assert_eq!(clean_host(b"claude.ai.").as_deref(), Some("claude.ai"));
    }

    #[test]
    fn sni_routes_allowlisted_hosts_without_all_google() {
        let custom = vec!["cursor.sh".to_owned(), "maps.googleapis.com".to_owned()];
        for host in ["claude.ai", "a-cdn.claude.ai", "chatgpt.com", "api.cursor.sh"] {
            assert_eq!(
                upstream_port(host, &custom, false, 1500, 1514),
                Some(1500),
                "{host}"
            );
        }
        for host in [
            "antigravity.google",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.sandbox.googleapis.com",
            "jetski-webchannel.googleapis.com",
            "foo.cloudcode-pa.googleapis.com",
            "accounts.google.com",
            "accounts.google.co.uk",
            "myaccount.google.com",
        ] {
            assert_eq!(
                upstream_port(host, &custom, false, 1500, 1514),
                Some(1514),
                "{host}"
            );
        }
        for host in [
            "drive.googleapis.com",
            "maps.googleapis.com",
            "translate.googleapis.com",
            "update.googleapis.com",
            "storage.googleapis.com",
            "accounts.google.com.example.org",
            "mail.google.com",
            "notclaude.ai",
            "ya.ru",
            "claude.ai.evil.com",
        ] {
            assert_eq!(
                upstream_port(host, &custom, false, 1500, 1514),
                None,
                "{host}"
            );
        }
    }

    #[test]
    fn all_google_sni_admits_only_matching_names_and_existing_routes() {
        let custom = vec!["cursor.sh".to_owned(), "time.google.com".to_owned()];
        for host in [
            "drive.googleapis.com",
            "mail.google.com",
            "www.google.co.uk",
            "fonts.gstatic.com",
            "i.ytimg.com",
            "r1.googlevideo.com",
            "OHTTP-Relay-SafeBrowsing-Chrome.Google.Fastly-Edge.Com.",
        ] {
            let host = parse_sni(&hello(host, 50)).unwrap();
            assert_eq!(
                upstream_port(&host, &custom, true, 1500, 1514),
                Some(1514),
                "{host}"
            );
        }
        for host in ["api.cursor.sh", "claude.ai", "chatgpt.com"] {
            assert_eq!(
                upstream_port(host, &custom, true, 1500, 1514),
                Some(1500),
                "{host}"
            );
        }
        for host in [
            "notgoogle.com",
            "google.co.uk.example.org",
            "example.app",
            "ya.ru",
            "smtp.gmail.com",
            "pop.googlemail.com",
            "alt1.aspmx.l.google.com",
            "time.google.com",
            "alt8-mtalk.google.com",
        ] {
            assert_eq!(
                upstream_port(host, &custom, true, 1500, 1514),
                None,
                "{host}"
            );
        }
    }

    #[test]
    fn connect_reply() {
        assert!(read_connect_reply(&mut &b"HTTP/1.1 200 Connection established\r\n\r\n"[..]).is_ok());
        assert!(read_connect_reply(&mut &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..]).is_err());
        assert!(read_connect_reply(&mut &b"HTTP/1.1 200"[..]).is_err());
    }

    #[test]
    fn sni_server_starts_and_stops_cleanly() {
        let main_port = Arc::new(AtomicU16::new(1400));
        let custom = Arc::new(Mutex::new(Vec::new()));
        let srv = start_on("127.0.0.1", 0, main_port, custom, Arc::new(AtomicBool::new(false)))
            .expect("bind free port");
        let addr = srv.addr();

        // Подключаемся и отправляем не-TLS, сервер не падает и закрывает соединение.
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let mut buf = [0u8; 16];
        let _ = s.read(&mut buf);
        drop(s);

        // Оставляем "зависшее" соединение без данных и проверяем, что stop() не зависает.
        let _hanging = TcpStream::connect(addr).unwrap();
        srv.stop();
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err());
    }

    #[test]
    fn sni_connects_to_current_upstream_ports() {
        let main = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let antigravity = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let new_antigravity = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let antigravity_port = Arc::new(AtomicU16::new(antigravity.local_addr().unwrap().port()));
        let all_google = Arc::new(AtomicBool::new(false));
        let srv = start_on_with_ports(
            "127.0.0.1",
            0,
            Arc::new(AtomicU16::new(main.local_addr().unwrap().port())),
            antigravity_port.clone(),
            Arc::new(Mutex::new(Vec::new())),
            all_google.clone(),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("bind free port");

        let assert_connect = |host: &str, listener: &TcpListener| {
            listener.set_nonblocking(true).unwrap();
            let mut client = TcpStream::connect(srv.addr()).unwrap();
            client.write_all(&hello(host, 50)).unwrap();
            let until = Instant::now() + Duration::from_secs(3);
            let upstream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("{host}: no CONNECT on expected listener: {e}"),
                }
            };
            upstream.set_nonblocking(false).unwrap();
            let expected = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
            let mut request = vec![0; expected.len()];
            Deadline {
                s: &upstream,
                until,
            }
            .read_exact(&mut request)
            .unwrap();
            assert_eq!(request.as_slice(), expected.as_bytes());
        };

        assert_connect("claude.ai", &main);
        assert_connect("accounts.google.com", &antigravity);

        antigravity_port.store(
            new_antigravity.local_addr().unwrap().port(),
            Ordering::SeqCst,
        );
        all_google.store(true, Ordering::SeqCst);
        assert_connect("accounts.google.com", &new_antigravity);
        assert_connect("drive.googleapis.com", &new_antigravity);
    }
}
