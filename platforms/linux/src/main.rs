//! Точка входа CLI/TUI/демона `hop` для Linux.

fn main() {
    if let Err(err) = hop_linux::cli::run() {
        eprintln!("hop: {err:#}");
        std::process::exit(1);
    }
}
