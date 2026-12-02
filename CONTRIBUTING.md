# Участие в разработке Hop

Мы рады контрибьюторам с Windows, macOS, Linux и мобильных платформ. Ниже — правила работы с репозиторием, версионирование и стандарты упаковки релизов под каждую ОС.

## 1. Быстрый старт

- **Windows-приложение:** исходники в `app/` (Rust, edition 2024).
  ```powershell
  cd app
  cargo test --locked
  cargo build --release --locked
  ```
- **Другие платформы (macOS, Linux, iOS, Android):** перед началом работы обязательно прочитайте [PORTING.md](PORTING.md) — там описаны порты (`1400`, `1414`, `1402`, `1403`, `1411`, `1413`), форматы ссылок, маршрутизация `sing-box 1.14+` и схемы `settings.json` / `servers.json`.

## 2. Структура репозитория для новых платформ

- `app/` — текущее Windows-приложение на Rust.
- `scripts/` — общие скрипты (серверный `setup-vps.sh`, консольный `hop-unix.sh`, упаковка релизов).
- Новые нативные клиенты размещайте в `platforms/<os>/` (например, `platforms/macos/`, `platforms/linux/`, `platforms/ios/`, `platforms/android/`), чтобы сборка и зависимости одной ОС не мешали другим.
- Кросс-платформенные модули Rust (`hy2.rs`, `vless.rs`, `trojan.rs`, `singbox_config.rs`, `settings.rs`, `checker.rs`) старайтесь переиспользовать или строго соблюдать их контракты.

## 3. Как предлагать изменения (PR)

1. Создайте ветку от `main` с понятным именем (`feat/...`, `fix/...`, `docs/...`, `platform/macos-...`).
2. Один PR — одна законченная задача.
3. Не включайте в PR личные конфиги, ключи и ссылки на свои серверы (`config/`, `logs/`, `*.bak*`).
4. Убедитесь, что в GitHub Actions проходит workflow **CI** (`.github/workflows/ci.yml`).
5. Для изменений в `app/` проверьте локально `cargo test --locked`, а для правок в `scripts/*.sh` — синтаксис через `bash -n`.

## 4. Версионирование и релизы

Проект использует семантическое версионирование (**SemVer**): `vMAJOR.MINOR.PATCH` (например, `v1.0.0`, `v1.1.0`, `v1.1.1`).

- Перед выпуском версии обновляется `version` в `app/Cargo.toml` (и версии нативных клиентов, когда они появятся).
- Релиз собирается автоматически workflow `.github/workflows/release.yml` при пуше Git-тега `v*`:
  ```bash
  git tag v1.1.0
  git push origin v1.1.0
  ```
- В каждый релиз обязательно прикладывается `SHA256SUMS.txt`.

## 5. Формат упаковки по платформам

Чтобы пользователям было удобно ставить Hop на любой ОС, придерживаемся следующих форматов в GitHub Releases:

| Платформа | Основной формат | Дополнительно | Примечания |
| --- | --- | --- | --- |
| **Windows (x64)** | `Hop-Setup-x64.exe` (инсталлятор) | `Hop-Windows-x64.zip` (portable) | Инсталлятор ставит в `%LOCALAPPDATA%\Programs\Hop` (или `Program Files`), создаёт ярлыки и деинсталлятор; portable-режим уже поддерживается в `app/src/paths.rs`. |
| **macOS** | `Hop-macOS.dmg` (Universal или `arm64`/`x64`) | — | Внутри `.app` bundle (`Hop.app`) вместе с бинарником `sing-box` в `Contents/MacOS/` и приложением-агентом в строке меню (`MenuBarExtra` / `NSStatusBar`). |
| **Linux (x64)** | `Hop-x86_64.AppImage` | `hop_<ver>_amd64.deb` | `.AppImage` работает на любом дистрибутиве без установки; `.deb` удобен для Debian/Ubuntu (с `.desktop`-файлом, иконкой и `systemd --user` сервисом). |
| **iOS / Android** | TestFlight / App Store / `.apk` | — | Через `sing-box` `tun` inbound (`NEPacketTunnelProvider` на iOS, `VpnService` на Android). |
