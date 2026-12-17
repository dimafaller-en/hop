//! Общий модуль копирования текста в буфер обмена Windows.

use std::time::Duration;

use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, HWND_MESSAGE, WINDOW_EX_STYLE, WINDOW_STYLE,
};
use windows::core::w;

const CF_UNICODETEXT_FMT: u32 = 13;
const MAX_READ_BYTES: usize = 4 * 1024 * 1024;

struct TempWindow(Option<HWND>);

impl Drop for TempWindow {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            unsafe {
                let _ = DestroyWindow(h);
            }
        }
    }
}

struct ClipboardGuard;

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

/// Читает текст без изменения буфера обмена. Может ждать отложенной выдачи данных.
pub fn read_text() -> Option<String> {
    unsafe {
        OpenClipboard(None).ok()?;
        let _guard = ClipboardGuard;
        let memory = HGLOBAL(GetClipboardData(CF_UNICODETEXT_FMT).ok()?.0);
        let size = GlobalSize(memory);
        if !(2..=MAX_READ_BYTES).contains(&size) {
            return None;
        }
        let ptr = GlobalLock(memory).cast::<u16>();
        if ptr.is_null() {
            return None;
        }
        let text = std::slice::from_raw_parts(ptr, size / 2);
        let result = text.iter().position(|&ch| ch == 0)
            .and_then(|end| String::from_utf16(&text[..end]).ok());
        let _ = GlobalUnlock(memory);
        result
    }
}

/// Скопировать текст в буфер обмена Windows (UTF-16, переводы строк нормализованы к `\r\n`).
/// Если `hwnd` не передан, создаёт временное message-only окно (`HWND_MESSAGE`) на время операции.
pub fn copy_text(hwnd: Option<HWND>, text: &str) -> bool {
    let normalized = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let wtext: Vec<u16> = normalized.encode_utf16().chain(std::iter::once(0)).collect();
    let Some(bytes) = wtext.len().checked_mul(size_of::<u16>()) else {
        return false;
    };

    unsafe {
        let temp = if hwnd.is_none() {
            TempWindow(
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("STATIC"),
                    w!(""),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    Some(HWND_MESSAGE),
                    None,
                    None,
                    None,
                )
                .ok(),
            )
        } else {
            TempWindow(None)
        };
        let owner = match hwnd {
            Some(h) => Some(h),
            None => match temp.0 {
                Some(h) => Some(h),
                None => return false,
            },
        };

        let mut opened = false;
        for attempt in 0..3 {
            if OpenClipboard(owner).is_ok() {
                opened = true;
                break;
            }
            if attempt < 2 {
                std::thread::sleep(Duration::from_millis(15));
            }
        }
        if !opened {
            return false;
        }
        let _guard = ClipboardGuard;

        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, bytes) else {
            return false;
        };
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            let _ = GlobalFree(Some(hmem));
            return false;
        }
        std::ptr::copy_nonoverlapping(wtext.as_ptr(), ptr, wtext.len());
        let _ = GlobalUnlock(hmem);

        if EmptyClipboard().is_err() {
            let _ = GlobalFree(Some(hmem));
            return false;
        }
        if SetClipboardData(CF_UNICODETEXT_FMT, Some(HANDLE(hmem.0))).is_err() {
            let _ = GlobalFree(Some(hmem));
            return false;
        }

        true
    }
}
