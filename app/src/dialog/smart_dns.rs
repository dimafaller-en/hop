use hop_core::settings::SmartDns;
use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

use super::{child, get_text, is_checked, set_text, BM_SETCHECK_MSG};

const ENABLED: i32 = 101;
const MAGICDNS: i32 = 102;
const CUSTOM: i32 = 103;
const URL_LABEL: i32 = 104;
const URL: i32 = 105;
const GOOGLE: i32 = 106;
const OPENAI: i32 = 107;
const CLAUDE: i32 = 108;
const ERROR: i32 = 109;

pub(super) fn button_label(dns: &SmartDns) -> &'static str {
    if !dns.enabled {
        "Smart DNS — выключен…"
    } else if dns.custom_url.is_some() {
        "Smart DNS — свой сервер…"
    } else {
        "Smart DNS — MagicDNS…"
    }
}

// Пустой шаблон диалога с DWORD-выравниванием. Три нуля после заголовка
// обозначают отсутствие меню, собственного класса окна и начального заголовка.
#[repr(C, align(4))]
struct DialogTemplate {
    header: DLGTEMPLATE,
    menu_class_title: [u16; 3],
}

pub(super) unsafe fn edit(
    owner: HWND,
    mut dns: SmartDns,
) -> windows::core::Result<Option<SmartDns>> {
    unsafe {
        let template = DialogTemplate {
            header: DLGTEMPLATE {
                style: (WS_POPUP | WS_CAPTION | WS_SYSMENU).0 | (DS_MODALFRAME | DS_CENTER) as u32,
                cx: 292,
                cy: 188,
                ..Default::default()
            },
            menu_class_title: [0; 3],
        };
        let instance = GetModuleHandleW(None)?;
        let result = DialogBoxIndirectParamW(
            Some(instance.into()),
            &template.header,
            Some(owner),
            Some(dialog_proc),
            LPARAM(std::ptr::from_mut(&mut dns) as isize),
        );
        match result {
            -1 => Err(windows::core::Error::from_thread()),
            result if result == IDOK.0 as isize => Ok(Some(dns)),
            _ => Ok(None),
        }
    }
}

unsafe fn build_form(hwnd: HWND, dns: &SmartDns) {
    unsafe {
        set_text(hwnd, "Smart DNS");
        let control = |class: PCWSTR, text: &str, style, ex, (x, y, width, height), id| {
            let mut rect = RECT {
                left: x,
                top: y,
                right: x + width,
                bottom: y + height,
            };
            let _ = MapDialogRect(hwnd, &mut rect);
            child(
                hwnd,
                class,
                text,
                style,
                ex,
                (
                    rect.left,
                    rect.top,
                    rect.right - rect.left,
                    rect.bottom - rect.top,
                ),
                id,
            )
        };
        let check_style = WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32;
        let radio_style = BS_AUTORADIOBUTTON as u32;
        let custom_selected = dns.custom_url.is_some();
        let enabled = control(
            w!("BUTTON"), "Включить Smart DNS", check_style, 0, (8, 7, 276, 12), ENABLED,
        );
        control(w!("STATIC"), "DNS-сервер", 0, 0, (8, 27, 276, 10), -1);
        let magic = control(
            w!("BUTTON"),
            "MagicDNS (готовый)",
            radio_style | WS_GROUP.0 | if custom_selected { 0 } else { WS_TABSTOP.0 },
            0,
            (8, 39, 130, 12),
            MAGICDNS,
        );
        let custom = control(
            w!("BUTTON"),
            "Свой сервер",
            radio_style | if custom_selected { WS_TABSTOP.0 } else { 0 },
            0,
            (146, 39, 134, 12),
            CUSTOM,
        );
        let url_label = control(
            w!("STATIC"), "Адрес DNS через HTTPS", WS_GROUP.0, 0, (8, 55, 276, 10), URL_LABEL,
        );
        let url = control(
            w!("EDIT"),
            dns.custom_url.as_deref().unwrap_or_default(),
            WS_TABSTOP.0 | ES_AUTOHSCROLL as u32,
            WS_EX_CLIENTEDGE.0,
            (8, 66, 276, 14),
            URL,
        );
        control(w!("STATIC"), "Сервисы Smart DNS", 0, 0, (8, 90, 276, 10), -1);
        let google = control(
            w!("BUTTON"), "Google", check_style, 0, (8, 102, 70, 12), GOOGLE,
        );
        let openai = control(
            w!("BUTTON"), "OpenAI / ChatGPT", check_style, 0, (87, 102, 112, 12), OPENAI,
        );
        let claude = control(
            w!("BUTTON"), "Claude", check_style, 0, (207, 102, 77, 12), CLAUDE,
        );
        control(
            w!("STATIC"),
            "Для YouTube Smart DNS используется только при входе через Google.",
            0,
            0,
            (8, 118, 276, 18),
            -1,
        );
        control(w!("STATIC"), "", 0, 0, (8, 138, 276, 27), ERROR);
        control(
            w!("BUTTON"), "ОК", WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32, 0, (176, 166, 50, 15), IDOK.0,
        );
        control(
            w!("BUTTON"), "Отмена", WS_TABSTOP.0 | BS_PUSHBUTTON as u32, 0, (234, 166, 50, 15), IDCANCEL.0,
        );
        for (hwnd, checked) in [
            (enabled, dns.enabled),
            (magic, !custom_selected),
            (custom, custom_selected),
            (google, dns.google),
            (openai, dns.openai),
            (claude, dns.claude),
        ] {
            SendMessageW(hwnd, BM_SETCHECK_MSG, Some(WPARAM(usize::from(checked))), None);
        }
        let _ = EnableWindow(url, custom_selected);
        let _ = EnableWindow(url_label, custom_selected);
        SendMessageW(hwnd, DM_SETDEFID, Some(WPARAM(IDOK.0 as usize)), None);
        let _ = SetFocus(Some(enabled));
    }
}

unsafe fn item(hwnd: HWND, id: i32) -> HWND {
    unsafe { GetDlgItem(Some(hwnd), id).unwrap_or_default() }
}

unsafe extern "system" fn dialog_proc(hwnd: HWND, message: u32, wp: WPARAM, lp: LPARAM) -> isize {
    unsafe {
        match message {
            WM_INITDIALOG => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, lp.0);
                build_form(hwnd, &*(lp.0 as *const SmartDns));
                0
            }
            WM_CLOSE => {
                let _ = EndDialog(hwnd, IDCANCEL.0 as isize);
                1
            }
            WM_COMMAND => {
                let id = (wp.0 & 0xffff) as i32;
                let code = (wp.0 >> 16) & 0xffff;
                if id == URL && code == EN_CHANGE as usize {
                    set_text(item(hwnd, ERROR), "");
                    return 1;
                }
                if code != BN_CLICKED as usize {
                    return 0;
                }
                let url = item(hwnd, URL);
                let custom = is_checked(item(hwnd, CUSTOM));
                match id {
                    id if id == IDOK.0 => {
                        let cfg = SmartDns {
                            enabled: is_checked(item(hwnd, ENABLED)),
                            custom_url: custom.then(|| get_text(url).trim().to_owned()),
                            google: is_checked(item(hwnd, GOOGLE)),
                            openai: is_checked(item(hwnd, OPENAI)),
                            claude: is_checked(item(hwnd, CLAUDE)),
                        };
                        match cfg.validate() {
                            Ok(()) => {
                                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut SmartDns;
                                *ptr = cfg;
                                let _ = EndDialog(hwnd, IDOK.0 as isize);
                            }
                            Err(error) => {
                                set_text(item(hwnd, ERROR), &error.to_string());
                                let target = if cfg.enabled && !(cfg.google || cfg.openai || cfg.claude) {
                                    item(hwnd, GOOGLE)
                                } else {
                                    url
                                };
                                let _ = SetFocus(Some(target));
                            }
                        }
                    }
                    id if id == IDCANCEL.0 => {
                        let _ = EndDialog(hwnd, IDCANCEL.0 as isize);
                    }
                    MAGICDNS | CUSTOM => {
                        let _ = EnableWindow(url, custom);
                        let _ = EnableWindow(item(hwnd, URL_LABEL), custom);
                        set_text(item(hwnd, ERROR), "");
                    }
                    ENABLED | GOOGLE | OPENAI | CLAUDE => set_text(item(hwnd, ERROR), ""),
                    _ => return 0,
                }
                1
            }
            _ => 0,
        }
    }
}
