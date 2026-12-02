//! Копирование текста в буфер обмена Linux (`wl-copy`, `xclip`, `xsel`, fallback `OSC 52`).

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Результат копирования в буфер обмена.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClipboardOutcome {
    Copied(&'static str),
    Osc52Sent,
    Failed(String),
}

/// Кодирует байты в стандартный Base64 (RFC 4648) без внешних зависимостей.
pub fn base64_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[(triple >> 18) & 0x3F] as char);
        out.push(B64_ALPHABET[(triple >> 12) & 0x3F] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[(triple >> 6) & 0x3F] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[triple & 0x3F] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Формирует OSC 52 последовательность для терминала (с DCS passthrough для `tmux` и `screen`).
pub fn format_osc52(text: &str, in_tmux: bool, in_screen: bool) -> String {
    let b64 = base64_encode(text.as_bytes());
    if in_tmux {
        format!("\x1bPtmux;\x1b\x1b]52;c;{b64}\x07\x1b\\")
    } else if in_screen {
        format!("\x1bP\x1b]52;c;{b64}\x07\x1b\\")
    } else {
        format!("\x1b]52;c;{b64}\x07")
    }
}

/// Копирует `text` в буфер обмена: `wl-copy` -> `xclip` -> `xsel` -> `OSC 52`.
pub fn copy_text(text: &str) -> ClipboardOutcome {
    #[cfg(target_os = "linux")]
    {
        linux_impl::copy_text_linux(text)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = text;
        ClipboardOutcome::Failed("буфер обмена Linux поддерживается только на Linux".into())
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::env;
    use std::fs::OpenOptions;
    use std::io::{self, Write};
    use std::process::{Command, Stdio};

    use super::{ClipboardOutcome, format_osc52};

    fn has_nonempty_env(name: &str) -> bool {
        env::var_os(name).is_some_and(|v| !v.is_empty())
    }

    fn run_clipboard_tool(bin: &str, args: &[&str], text: &str) -> Result<(), String> {
        let mut child = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("{bin}: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("{bin} stdin: {e}"))?;
        }

        let status = child.wait().map_err(|e| format!("{bin} wait: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{bin} завершился с кодом {:?}", status.code()))
        }
    }

    fn write_osc52(seq: &str) -> io::Result<()> {
        if let Ok(mut tty) = OpenOptions::new().write(true).open("/dev/tty") {
            tty.write_all(seq.as_bytes())?;
            return tty.flush();
        }
        let mut out = io::stdout().lock();
        out.write_all(seq.as_bytes())?;
        out.flush()
    }

    pub fn copy_text_linux(text: &str) -> ClipboardOutcome {
        if has_nonempty_env("WAYLAND_DISPLAY")
            && run_clipboard_tool("wl-copy", &[], text).is_ok()
        {
            return ClipboardOutcome::Copied("wl-copy");
        }

        if has_nonempty_env("DISPLAY") {
            if run_clipboard_tool("xclip", &["-selection", "clipboard"], text).is_ok() {
                return ClipboardOutcome::Copied("xclip");
            }
            if run_clipboard_tool("xsel", &["--clipboard", "--input"], text).is_ok() {
                return ClipboardOutcome::Copied("xsel");
            }
        }

        let in_tmux = has_nonempty_env("TMUX");
        let in_screen = !in_tmux && has_nonempty_env("STY");
        let seq = format_osc52(text, in_tmux, in_screen);
        match write_osc52(&seq) {
            Ok(()) => ClipboardOutcome::Osc52Sent,
            Err(e) => ClipboardOutcome::Failed(format!("не удалось отправить OSC 52: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encodes_standard_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode("привет".as_bytes()), "0L/RgNC40LLQtdGC");
    }

    #[test]
    fn formats_osc52_for_plain_tmux_and_screen() {
        let plain = format_osc52("hello", false, false);
        assert_eq!(plain, "\x1b]52;c;aGVsbG8=\x07");

        let tmux = format_osc52("hello", true, false);
        assert_eq!(tmux, "\x1bPtmux;\x1b\x1b]52;c;aGVsbG8=\x07\x1b\\");

        let screen = format_osc52("hello", false, true);
        assert_eq!(screen, "\x1bP\x1b]52;c;aGVsbG8=\x07\x1b\\");
    }
}
