//! Фоновая проверка обновлений Hop через GitHub Releases API.

use std::cmp::Ordering;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Result, bail};
use serde::Deserialize;

use crate::applog::log;
use crate::core::Shared;
use crate::state::Notice;

pub const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/dimafaller-en/hop/releases/latest";
pub const RELEASES_PAGE_URL: &str =
    "https://github.com/dimafaller-en/hop/releases/latest";

const INITIAL_DELAY: Duration = Duration::from_secs(10);
const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub version: String,
    pub tag: String,
    pub url: String,
}

pub enum Msg {
    CheckNow,
    Stop,
}

#[derive(Debug, PartialEq, Eq)]
struct SemVer<'a> {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<Vec<&'a str>>,
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn parse_semver(raw: &str) -> Option<SemVer<'_>> {
    let s = raw.trim().strip_prefix(['v', 'V']).unwrap_or(raw.trim());
    if s.is_empty() {
        return None;
    }
    let without_build = match s.split_once('+') {
        Some((left, build)) => {
            if build.is_empty() || build.split('.').any(|id| !is_valid_ident(id)) {
                return None;
            }
            left
        }
        None => s,
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => {
            if p.is_empty() {
                return None;
            }
            let ids: Vec<&str> = p.split('.').collect();
            if ids.iter().any(|id| {
                !is_valid_ident(id)
                    || (id.bytes().all(|b| b.is_ascii_digit())
                        && id.len() > 1
                        && id.starts_with('0'))
            }) {
                return None;
            }
            (c, Some(ids))
        }
        None => (without_build, None),
    };

    let mut parts = core.split('.');
    let major = parse_num(parts.next()?)?;
    let minor = parse_num(parts.next()?)?;
    let patch = match parts.next() {
        Some(p) => parse_num(p)?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }

    Some(SemVer { major, minor, patch, pre })
}

fn parse_num(s: &str) -> Option<u64> {
    if s.is_empty()
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<u64>().ok()
}

fn cmp_pre_id(a: &str, b: &str) -> Ordering {
    match (parse_num(a), parse_num(b)) {
        (Some(na), Some(nb)) => na.cmp(&nb),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

fn cmp_semver(a: &SemVer<'_>, b: &SemVer<'_>) -> Ordering {
    (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| match (&a.pre, &b.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(pa), Some(pb)) => {
                for (ia, ib) in pa.iter().zip(pb.iter()) {
                    let ord = cmp_pre_id(ia, ib);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                pa.len().cmp(&pb.len())
            }
        })
}

/// Возвращает `true`, если `latest` новее `current` по SemVer.
pub fn is_newer(latest: &str, current: &str) -> bool {
    let (Some(l), Some(c)) = (parse_semver(latest), parse_semver(current)) else {
        return false;
    };
    cmp_semver(&l, &c) == Ordering::Greater
}

/// Принимает только `https://github.com/dimafaller-en/hop/...` (регистронезависимо к пути owner/repo),
/// иначе возвращает безопасный `RELEASES_PAGE_URL`.
pub fn sanitize_release_url(raw: &str) -> String {
    let Ok(u) = url::Url::parse(raw.trim()) else {
        return RELEASES_PAGE_URL.to_string();
    };
    if u.scheme() != "https"
        || u.host_str() != Some("github.com")
        || u.port().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return RELEASES_PAGE_URL.to_string();
    }
    let path_lower = u.path().to_ascii_lowercase();
    if path_lower == "/dimafaller-en/hop" || path_lower.starts_with("/dimafaller-en/hop/") {
        u.into()
    } else {
        RELEASES_PAGE_URL.to_string()
    }
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: Option<String>,
    html_url: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// Разбирает JSON ответа GitHub Releases API; возвращает `Some(UpdateInfo)` только для стабильного
/// релиза новее `current_version`.
pub fn parse_release_json(raw: &str, current_version: &str) -> Result<Option<UpdateInfo>> {
    let rel: GithubRelease = serde_json::from_str(raw)?;
    if rel.draft || rel.prerelease {
        return Ok(None);
    }
    let tag = rel
        .tag_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("в ответе релиза отсутствует tag_name"))?;
    let Some(sv) = parse_semver(tag) else {
        return Ok(None);
    };
    if sv.pre.is_some() || !is_newer(tag, current_version) {
        return Ok(None);
    }
    let version = tag.trim_start_matches(['v', 'V']).to_string();
    let url = sanitize_release_url(rel.html_url.as_deref().unwrap_or(""));
    Ok(Some(UpdateInfo {
        version,
        tag: tag.to_string(),
        url,
    }))
}

pub fn check_latest(current_version: &str) -> Result<Option<UpdateInfo>> {
    fetch_release(LATEST_RELEASE_API, current_version)
}

fn fetch_release(api_url: &str, current_version: &str) -> Result<Option<UpdateInfo>> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(HTTP_TIMEOUT))
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent
        .get(api_url)
        .header("User-Agent", &format!("Hop/{current_version}"))
        .header("Accept", "application/vnd.github+json")
        .call()?;
    let code = resp.status().as_u16();
    if code != 200 {
        bail!("HTTP {code} при проверке обновлений");
    }
    let body = resp
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .read_to_string()?;
    parse_release_json(&body, current_version)
}

pub struct UpdaterHandle {
    tx: Sender<Msg>,
    stop: Arc<AtomicBool>,
    _thread: Option<JoinHandle<()>>,
}

impl UpdaterHandle {
    pub fn check_now(&self) {
        let _ = self.tx.send(Msg::CheckNow);
    }

    /// Немедленно сигнализирует останов без ожидания активного HTTP-запроса.
    pub fn signal_stop(&mut self) {
        self.stop.store(true, AtomicOrdering::SeqCst);
        let _ = self.tx.send(Msg::Stop);
        self._thread.take();
    }
}

pub fn spawn(shared: Arc<Shared>) -> UpdaterHandle {
    let (tx, rx) = channel();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let h = thread::spawn(move || run(&shared, rx, &stop2));
    UpdaterHandle {
        tx,
        stop,
        _thread: Some(h),
    }
}

fn run(shared: &Shared, rx: Receiver<Msg>, stop: &AtomicBool) {
    let mut wait = INITIAL_DELAY;
    let mut notified_tag: Option<String> = None;

    loop {
        if stop.load(AtomicOrdering::SeqCst) {
            return;
        }
        match rx.recv_timeout(wait) {
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            Ok(Msg::CheckNow) | Err(RecvTimeoutError::Timeout) => {}
        }
        loop {
            match rx.try_recv() {
                Ok(Msg::Stop) | Err(TryRecvError::Disconnected) => return,
                Ok(Msg::CheckNow) => continue,
                Err(TryRecvError::Empty) => break,
            }
        }
        if stop.load(AtomicOrdering::SeqCst) {
            return;
        }

        let current_version = shared.platform.app_version().to_string();
        let res = check_latest(&current_version);
        if stop.load(AtomicOrdering::SeqCst) {
            return;
        }
        match res {
            Ok(Some(info)) => {
                shared.state.update(|s| {
                    s.available_update = Some(info.clone());
                });
                log(format!(
                    "доступно обновление Hop: {} ({})",
                    info.version, info.url
                ));
                if notified_tag.as_deref() != Some(info.tag.as_str()) {
                    notified_tag = Some(info.tag.clone());
                    shared.state.notify(Notice::UpdateAvailable(info));
                }
            }
            Ok(None) => {
                notified_tag = None;
                shared.state.update(|s| {
                    s.available_update = None;
                });
            }
            Err(e) => {
                log(format!("проверка обновлений: {e}"));
            }
        }

        wait = CHECK_INTERVAL;
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn semver_comparison() {
        assert!(is_newer("v1.0.1", "1.0.0"));
        assert!(is_newer("V1.2.0", "v1.0.9"));
        assert!(is_newer("1.2", "1.1.9"));
        assert!(is_newer("1.2.1", "1.2"));
        assert!(!is_newer("1.2", "1.2.0"));
        assert!(!is_newer("v1.0.0", "1.0.0"));
        assert!(!is_newer("0.9.9", "1.0.0"));

        // build metadata игнорируется
        assert!(!is_newer("1.0.0+build.42", "1.0.0+build.1"));
        assert!(is_newer("1.0.1+20260101", "1.0.0+99999999"));

        // pre-release старее финального релиза
        assert!(is_newer("1.2.0", "1.2.0-rc.1"));
        assert!(!is_newer("1.2.0-rc.1", "1.2.0"));
        assert!(is_newer("1.2.1-alpha.1", "1.2.0"));
        assert!(is_newer("1.2.0-alpha.2", "1.2.0-alpha.1"));
        assert!(is_newer("1.2.0-beta", "1.2.0-1"));
        assert!(!is_newer("1.2.0-alpha+001", "1.2.0-alpha+002"));

        // некорректные строки
        assert!(!is_newer("", "1.0.0"));
        assert!(!is_newer("latest", "1.0.0"));
        assert!(!is_newer("1.0.1", "dev"));
        assert!(!is_newer("1.0.0-", "0.9.0"));
        assert!(!is_newer("v01.2.0", "1.0.0"));
        assert!(!is_newer("v1.02.0", "1.0.0"));
        assert!(!is_newer("v1.2.0+", "1.0.0"));
        assert!(!is_newer("v1.2.0+build..1", "1.0.0"));
        assert!(!is_newer("v1.2.0-01", "1.0.0"));
    }

    #[test]
    fn release_json_parsing_and_url_validation() {
        let newer = r#"{
            "tag_name": "v1.2.0",
            "html_url": "https://github.com/DimaFaller-EN/Hop/releases/tag/v1.2.0",
            "draft": false,
            "prerelease": false
        }"#;
        let info = parse_release_json(newer, "1.0.0").unwrap().unwrap();
        assert_eq!(
            info,
            UpdateInfo {
                version: "1.2.0".into(),
                tag: "v1.2.0".into(),
                url: "https://github.com/DimaFaller-EN/Hop/releases/tag/v1.2.0".into(),
            }
        );

        // та же и более старая версия
        assert_eq!(parse_release_json(newer, "1.2.0").unwrap(), None);
        assert_eq!(parse_release_json(newer, "1.3.0").unwrap(), None);

        // draft и prerelease игнорируются
        let draft = r#"{
            "tag_name": "v2.0.0",
            "html_url": "https://github.com/dimafaller-en/hop/releases/tag/v2.0.0",
            "draft": true,
            "prerelease": false
        }"#;
        assert_eq!(parse_release_json(draft, "1.0.0").unwrap(), None);

        let pre = r#"{
            "tag_name": "v2.0.0-rc.1",
            "html_url": "https://github.com/dimafaller-en/hop/releases/tag/v2.0.0-rc.1",
            "draft": false,
            "prerelease": true
        }"#;
        assert_eq!(parse_release_json(pre, "1.0.0").unwrap(), None);

        let pre_tag_only = r#"{
            "tag_name": "v2.0.0-rc.1",
            "html_url": "https://github.com/dimafaller-en/hop/releases/tag/v2.0.0-rc.1",
            "draft": false,
            "prerelease": false
        }"#;
        assert_eq!(parse_release_json(pre_tag_only, "1.0.0").unwrap(), None);

        // подменённый html_url заменяется на RELEASES_PAGE_URL
        for evil_url in [
            "https://evil.example/hop/v2.0.0",
            "http://github.com/dimafaller-en/hop/releases/tag/v2.0.0",
            "https://github.com/other/hop/releases/tag/v2.0.0",
            "https://github.com/dimafaller-en/hop-fake/releases/tag/v2.0.0",
            "https://github.com/dimafaller-en/hop/../other/repo",
            "https://user@github.com/dimafaller-en/hop/releases/tag/v2.0.0",
        ] {
            let raw = serde_json::json!({
                "tag_name": "v2.0.0",
                "html_url": evil_url,
                "draft": false,
                "prerelease": false,
            })
            .to_string();
            let parsed = parse_release_json(&raw, "1.0.0").unwrap().unwrap();
            assert_eq!(parsed.url, RELEASES_PAGE_URL, "url={evil_url}");
        }
    }

    #[test]
    fn http_mock_fetches_and_checks_status() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") || raw.len() >= 16_384 {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&raw);
                let req_lower = req.to_ascii_lowercase();
                assert!(req_lower.contains("user-agent: hop/1.0.0"));
                assert!(req_lower.contains("accept: application/vnd.github+json"));

                if idx == 0 {
                    let body = r#"{"tag_name":"v1.1.0","html_url":"https://github.com/dimafaller-en/hop/releases/tag/v1.1.0","draft":false,"prerelease":false}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else {
                    let body = "not found";
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                }
            }
        });

        let url = format!("http://{addr}/releases/latest");
        let got = fetch_release(&url, "1.0.0").unwrap().unwrap();
        assert_eq!(got.version, "1.1.0");
        assert_eq!(got.tag, "v1.1.0");
        assert_eq!(
            got.url,
            "https://github.com/dimafaller-en/hop/releases/tag/v1.1.0"
        );

        let err = fetch_release(&url, "1.0.0").unwrap_err();
        assert!(err.to_string().contains("404"));

        server.join().unwrap();
    }
}
