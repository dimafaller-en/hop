//! Тексты, задержки и значок трея по снимку состояния ядра.

use hop::checker::exit_name;
use hop::state::{ExitCheck, ExitKind, Level, ProbeResult, Snapshot, Verdict};
use tray_icon::Icon;

#[path = "../assets/icon_mask.rs"]
mod icon_mask;

pub fn exit_label(snap: &Snapshot, k: ExitKind) -> String {
    match k {
        ExitKind::Own => match &snap.own_name {
            Some(n) => format!("TCP · {n}"),
            None => exit_name(k).to_string(),
        },
        ExitKind::OwnUdp => match &snap.own_udp_name {
            Some(n) => format!("UDP · {n}"),
            None => exit_name(k).to_string(),
        },
    }
}

pub fn probe_status(p: Option<ProbeResult>) -> String {
    match p {
        None => "…".to_string(),
        Some(ProbeResult { verdict: Verdict::Allows, latency_ms: Some(ms) }) => format!("{ms} мс"),
        Some(ProbeResult { verdict: Verdict::Allows, latency_ms: None }) => "ок".to_string(),
        Some(ProbeResult { verdict: Verdict::Blocked, .. }) => "блок 403".to_string(),
        Some(ProbeResult { verdict: Verdict::Error(c), .. }) => format!("ошибка {c}"),
        Some(ProbeResult { verdict: Verdict::NoConnection, .. }) => "нет связи".to_string(),
    }
}

fn mark(p: Option<ProbeResult>) -> &'static str {
    match p {
        Some(r) if r.ok() => "✓",
        Some(_) => "✗",
        None => "?",
    }
}

fn cut(s: &str, max_utf16: usize) -> String {
    if s.encode_utf16().count() <= max_utf16 {
        return s.to_string();
    }
    let mut out = String::new();
    let mut units = 0usize;
    let limit = max_utf16.saturating_sub(1);
    for ch in s.chars() {
        let len = ch.len_utf16();
        if units + len > limit {
            break;
        }
        out.push(ch);
        units += len;
    }
    out.push('…');
    out
}

pub fn current_check(snap: &Snapshot) -> Option<ExitCheck> {
    snap.current.and_then(|c| snap.check_of(c))
}

/// Заголовок статуса в меню трея.
pub fn now_text(snap: &Snapshot) -> String {
    if !snap.has_any() {
        return "Сервер не добавлен".to_string();
    }
    let down = snap.error().is_some() || current_check(snap).is_some_and(|c| !c.good());
    let dot = match snap.level() {
        Level::Green => "●",
        Level::Yellow => "●",
        Level::Red => "●",
        Level::Gray => "○",
    };
    let time = snap
        .checked_at
        .map(|t| format!(" · {}", t.format("%H:%M")))
        .unwrap_or_default();
    match snap.current {
        Some(k) if !down => format!("{dot} {}{time}", exit_label(snap, k)),
        _ => format!("{dot} Нет связи{time}"),
    }
}

/// Строка конкретного сервиса в контекстном меню трея.
pub fn service_line(name: &str, enabled: bool, p: Option<ProbeResult>) -> String {
    if !enabled {
        return format!("{name}: выкл");
    }
    format!("{name}  {}  {}", mark(p), probe_status(p))
}

/// Строка ошибки (или подсказки, если сервер не добавлен).
pub fn sub_line(snap: &Snapshot) -> Option<String> {
    if let Some(e) = snap.error() {
        return Some(cut(e, 96));
    }
    if !snap.has_any() {
        return Some("Откройте «Настройки…» и вставьте ссылку".to_string());
    }
    None
}

/// Подсказка значка, не длиннее 127 UTF-16 единиц.
pub fn tooltip(snap: &Snapshot) -> String {
    let t = if let Some(e) = snap.error() {
        format!("Hop · {e}")
    } else if !snap.has_any() {
        "Hop · сервер не добавлен".to_string()
    } else {
        match (snap.current, current_check(snap), snap.checked_at) {
            (Some(k), Some(c), Some(t)) => {
                let mut items = Vec::new();
                if snap.targets.anthropic {
                    items.push(format!("Anthropic {}", mark(c.anthropic)));
                }
                if snap.targets.openai {
                    items.push(format!("OpenAI {}", mark(c.openai)));
                }
                if snap.targets.antigravity {
                    items.push(format!("AG {}", mark(c.antigravity)));
                }
                format!("Hop · {} · {} · {}", exit_label(snap, k), items.join(" · "), t.format("%H:%M"))
            }
            _ => "Hop · запуск…".to_string(),
        }
    };
    cut(&t, 127)
}

pub fn icon(level: Level) -> Icon {
    let (r, g, b) = match level {
        Level::Gray => (128, 128, 128),
        Level::Green => (46, 160, 67),
        Level::Yellow => (232, 178, 16),
        Level::Red => (215, 50, 50),
    };
    let rgba = icon_rgba(r, g, b);
    Icon::from_rgba(rgba, icon_mask::SIZE, icon_mask::SIZE).expect("icon")
}

/// RGBA 32×32: цвет уровня, альфа из маски зайца.
fn icon_rgba(r: u8, g: u8, b: u8) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(icon_mask::MASK.len() * 4);
    for a in icon_mask::MASK {
        rgba.extend_from_slice(&[r, g, b, a]);
    }
    rgba
}

#[cfg(test)]
mod tests {
    use super::*;
    use hop::settings::{CheckTargets, ExitSetting};

    #[test]
    fn icon_for_every_level() {
        for l in [Level::Gray, Level::Green, Level::Yellow, Level::Red] {
            let _ = icon(l);
        }
    }

    #[test]
    fn empty_state_texts() {
        let s = Snapshot::new(ExitSetting::Auto, CheckTargets::default(), None, None);
        assert_eq!(s.level(), Level::Gray);
        assert_eq!(now_text(&s), "Сервер не добавлен");
        assert!(sub_line(&s).unwrap().contains("Настройки"));
        assert!(tooltip(&s).contains("сервер не добавлен"));
    }

    #[test]
    fn icon_alpha_from_mask() {
        let px = icon_rgba(46, 160, 67);
        assert_eq!(px.len(), 32 * 32 * 4);
        assert_eq!(px[3], 0, "угол прозрачный");
        let max = px.chunks(4).map(|p| p[3]).max().unwrap();
        assert_eq!(max, 255, "тело зайца непрозрачное");
        assert!(px.chunks(4).any(|p| p[3] == 255 && p[..3] == [46, 160, 67]));
    }
}
