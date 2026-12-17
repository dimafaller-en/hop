//! Общие команды подписки для CLI, TUI и демона.

use std::borrow::Cow;
use std::fmt;
#[cfg(target_os = "linux")]
use std::io::Read;

use anyhow::{Result, bail};
use hop_core::subscription::{Choices, Status};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
pub(crate) const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Claude,
    Codex,
    Antigravity,
}

impl Service {
    pub(crate) const ALL: [Self; 3] = [Self::Claude, Self::Codex, Self::Antigravity];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::Codex => "Codex",
            Self::Antigravity => "Antigravity",
        }
    }

    pub(crate) fn choice(self, choices: &Choices) -> &str {
        match self {
            Self::Claude => &choices.claude,
            Self::Codex => &choices.codex,
            Self::Antigravity => &choices.antigravity,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn set(self, choices: &mut Choices, value: String) {
        match self {
            Self::Claude => choices.claude = value,
            Self::Codex => choices.codex = value,
            Self::Antigravity => choices.antigravity = value,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Source(pub String);

impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Source([скрыт])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    All,
    Service(Service),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "data", rename_all = "snake_case")]
pub enum Action {
    Status,
    Import(Source),
    Set { target: Target, route: String },
    Refresh,
    Check,
    Clear,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub status: Status,
    pub imported: Option<usize>,
}

pub(crate) fn valid_route(route: &str) -> bool {
    matches!(route, "off" | "auto")
        || route
            .parse::<usize>()
            .is_ok_and(|n| n > 0 && n.to_string() == route)
}

pub(crate) fn report_with_servers(status: &Status) -> Cow<'_, str> {
    if !status.servers.is_empty()
        && Service::ALL
            .iter()
            .all(|service| service.choice(&status.choices) == "off")
    {
        Cow::Owned(format!(
            "{}\n\nСерверы подписки\n{}",
            status.report.trim_end(),
            status.servers.join("\n")
        ))
    } else {
        Cow::Borrowed(&status.report)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn read_source(input: impl Read) -> Result<Source> {
    let mut bytes = Vec::new();
    input
        .take((MAX_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SOURCE_BYTES {
        bail!("Источник подписки слишком большой (максимум 2 МБ)");
    }
    let text = String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("Ожидается текст в UTF-8"))?;
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("Источник подписки пуст");
    }
    Ok(Source(trimmed.to_owned()))
}

#[cfg(target_os = "linux")]
pub(crate) fn request(paths: &crate::paths::LinuxPaths, action: Action) -> Result<Reply> {
    use crate::ipc::{Request, Response, unix::send_request};

    match send_request(&paths.socket_path(), &Request::Subscription(action)).map_err(|_| {
        anyhow::anyhow!("Демон Hop не ответил. Проверьте его состояние командой hop status.")
    })? {
        Response::Subscription(reply) => Ok(reply),
        Response::Error(error) => bail!("{error}"),
        _ => bail!("Не удалось получить состояние подписки"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_route_has_canonical_spelling() {
        for valid in ["off", "auto", "1", "150"] {
            assert!(valid_route(valid));
        }
        for invalid in ["", "0", "01", "-1", "+1", " 1", "https://example.org/token"] {
            assert!(!valid_route(invalid));
        }
    }

    #[test]
    fn subscription_source_is_redacted_in_debug_output() {
        let action = Action::Import(Source("https://example.org/secret-token".into()));
        assert!(!format!("{action:?}").contains("secret-token"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reader_accepts_text_with_bom_and_bounds_input() {
        assert_eq!(
            read_source("\u{feff} value\n".as_bytes()).unwrap(),
            Source("value".into())
        );
        assert!(read_source(&[0xff][..]).is_err());
        assert!(read_source(&vec![b'x'; MAX_SOURCE_BYTES + 1][..]).is_err());
    }
}
