use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/hop.res");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os != "windows" {
        return;
    }
    match env.as_str() {
        "msvc" => {
            let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
            println!("cargo:rustc-link-arg-bins={dir}/assets/hop.res");
        }
        // GNU ld не читает .res: windres превращает его в COFF-объект.
        "gnu" => {
            let out = std::env::var("OUT_DIR").unwrap();
            let obj = format!("{out}/hop_res.o");
            let mut ok = false;
            for tool in ["x86_64-w64-mingw32-windres", "windres"] {
                if Command::new(tool)
                    .args(["-i", "assets/hop.res", "-O", "coff", "-o", &obj])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {
                    ok = true;
                    break;
                }
            }
            if ok {
                println!("cargo:rustc-link-arg-bins={obj}");
            } else {
                println!("cargo:warning=windres не найден или упал: exe соберётся без значка");
            }
        }
        _ => {}
    }
}
