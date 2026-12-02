//! Журнал приложения: logs/hop.log, строки `2026-01-01 12:00:00 сообщение`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

static FILE: Mutex<Option<File>> = Mutex::new(None);

const MAX_BYTES: u64 = 5 * 1024 * 1024;

/// Если файл больше 5 МБ — переименовать в `.old` (одна копия).
pub fn rotate_if_big(path: &Path) {
    if let Ok(meta) = fs::metadata(path)
        && meta.len() > MAX_BYTES
    {
        let mut old = path.as_os_str().to_owned();
        old.push(".old");
        let _ = fs::remove_file(&old);
        if fs::rename(path, &old).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&old, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

pub fn init(path: &Path) {
    if let Some(dir) = path.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let _ = fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
        }
        #[cfg(not(unix))]
        let _ = fs::create_dir_all(dir);
    }
    rotate_if_big(path);
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(f) = opts.open(path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        *FILE.lock().unwrap() = Some(f);
    }
}

pub fn log(msg: impl AsRef<str>) {
    let line = format!(
        "{} {}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        msg.as_ref()
    );
    #[cfg(debug_assertions)]
    print!("{line}");
    if let Some(f) = FILE.lock().unwrap().as_mut() {
        let _ = f.write_all(line.as_bytes());
    }
}
