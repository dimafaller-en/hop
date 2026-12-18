# Участие в разработке Hop

Мы рады контрибьюторам с Windows, macOS, Linux и мобильных платформ. Ниже — правила работы с репозиторием, версионирование и стандарты упаковки релизов под каждую ОС.

## 1. Быстрый старт

- **Cargo workspace (`hop-core/`, `app/` и `platforms/linux/`):** Rust, edition 2024. Из корня репозитория:
  ```powershell
  # Windows (весь workspace и клиент Hop.exe)
  cargo test --workspace --locked
  cargo build --release -p hop --locked

  # Linux (кросс-платформенное ядро hop-core и демон/TUI hop-linux)
  cargo test -p hop-core --locked
  cargo test -p hop-linux --locked
  cargo build --release -p hop-linux --locked

  # macOS (только кросс-платформенное ядро hop-core)
  cargo test -p hop-core --locked
  cargo build --release -p hop-core --locked
  ```
- **Другие платформы (macOS, Linux, iOS, Android):** перед началом работы обязательно прочитайте [PORTING.md](PORTING.md) — там описаны порты (`1400`, `1414`, `1402`, `1403`, `1411`, `1412`, `1413`, `1415`), форматы ссылок, маршрутизация `sing-box 1.14+` и схемы `settings.json` / `servers.json` / `.hop` v2.

## 2. Структура репозитория для новых платформ

- `hop-core/` — общее кросс-платформенное ядро на Rust (`hy2.rs`, `vless.rs`, `trojan.rs`, `proxy_link.rs`, `singbox_config.rs`, `settings.rs`, `profile.rs`, `subscription.rs`, `magic.rs`, `checker.rs`, `diag.rs`, `ag_diag.rs`, `pac.rs`, `sni.rs`, `ads.rs`, `state.rs`, `applog.rs`, `paths.rs`, `core.rs`, `updater.rs`).
- `app/` — текущее Windows-приложение на Rust и платформенная обвязка.
- `platforms/linux/` — нативный Linux-клиент `hop-linux` (фоновый демон, TUI, CLI и упаковка).
- `scripts/` — общие скрипты (серверный `setup-vps.sh`, консольный `hop-unix.sh`, упаковка релизов).
- Новые нативные клиенты размещайте в `platforms/<os>/` (например, `platforms/macos/`, `platforms/ios/`, `platforms/android/`), чтобы сборка и зависимости одной ОС не мешали другим.
- Кросс-платформенное ядро `hop-core` (`hop-core/src/`) старайтесь переиспользовать напрямую или строго соблюдать его контракты.

## 3. Как предлагать изменения (PR)

1. Создайте ветку от `main` с понятным именем (`feat/...`, `fix/...`, `docs/...`, `platform/macos-...`).
2. Один PR — одна законченная задача.
3. Не включайте в PR личные конфиги, ключи и ссылки на свои серверы (`config/`, `logs/`, `*.bak*`).
4. Убедитесь, что в GitHub Actions проходит workflow **CI** (`.github/workflows/ci.yml`).
5. Для изменений в `hop-core/` и `app/` проверьте локально: на Windows — `cargo test --workspace --locked` и `cargo build --release -p hop --locked`; на macOS и Linux — `cargo test -p hop-core --locked` и `cargo build --release -p hop-core --locked`. Для правок в `scripts/*.sh` проверьте синтаксис через `bash -n`.

## 4. Версионирование и релизы

Проект использует семантическое версионирование (**SemVer**): `vMAJOR.MINOR.PATCH` (например, `v1.5.0`, `v1.5.1`).

- Перед выпуском версии обновляется `version` в `app/Cargo.toml`, `hop-core/Cargo.toml`, `platforms/linux/Cargo.toml` и `pkgver` в `platforms/linux/packaging/aur/PKGBUILD` (и версии остальных нативных клиентов, когда они появятся).
- Релиз собирается автоматически workflow `.github/workflows/release.yml` при пуше Git-тега `v*`:
  ```bash
  git tag v1.5.1
  git push origin v1.5.1
  ```
- В каждый релиз обязательно прикладывается `SHA256SUMS.txt`.

## 5. Формат упаковки по платформам

Чтобы пользователям было удобно ставить Hop на любой ОС, придерживаемся следующих форматов в GitHub Releases:

| Платформа | Основной формат | Дополнительно | Примечания |
| --- | --- | --- | --- |
| **Windows (x64)** | `Hop-Setup-x64.exe` (инсталлятор) | `Hop-Windows-x64.zip` (portable) | Инсталлятор ставит в `%LOCALAPPDATA%\Programs\Hop` (или `Program Files`), создаёт ярлыки и деинсталлятор; portable-режим уже поддерживается в `app/src/paths.rs`. |
| **macOS** | `Hop-macOS.dmg` (Universal или `arm64`/`x64`) | — | Внутри `.app` bundle (`Hop.app`) вместе с бинарником `sing-box` в `Contents/MacOS/` и приложением-агентом в строке меню (`MenuBarExtra` / `NSStatusBar`). |
| **Linux (x64)** | `Hop-Linux-x86_64.tar.gz` (универсальный архив с `install.sh`) | `hop_<ver>_amd64.deb`, AUR (`hop-bin`) | В архив и `.deb` входят бинарник `hop`, `.desktop`-файл, иконка и `systemd --user` сервис; `PKGBUILD` лежит в `platforms/linux/packaging/aur/`. |
| **iOS / Android** | TestFlight / App Store / `.apk` | — | Через `sing-box` `tun` inbound (`NEPacketTunnelProvider` на iOS, `VpnService` на Android). |
