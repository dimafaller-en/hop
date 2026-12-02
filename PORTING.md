# Гайд для разработчиков: портирование Hop на другие платформы

Этот документ описывает архитектуру, контракты и протоколы **Hop**, чтобы можно было сделать нативные приложения под macOS, Linux, iOS или Android, совместимые с серверами из [SERVER-SETUP.md](SERVER-SETUP.md) и конфигурацией Windows-версии.

## 1. Что уже есть в репозитории

Репозиторий устроен как Cargo workspace из двух крейтов: кросс-платформенного ядра `hop-core/` и Windows-клиента `app/`.

- **`hop-core/src/` (Rust, edition 2024)** — переиспользуемое ядро без UI и ОС-специфики:
  - Парсеры ссылок: `hy2.rs`, `vless.rs`, `trojan.rs`.
  - Генератор конфигурации `sing-box`: `singbox_config.rs`.
  - Настройки, валидация портов и переносимые профили `.hop`: `settings.rs`, `profile.rs` (`HopProfile`, `ImportOutcome`).
  - Проверка выходов и автопереключение через Clash API: `checker.rs`.
  - Прозрачный SNI-пересыльщик (`127.0.0.2:443`) для DNS-подмены: `sni.rs`.
  - Фоновое обновление и проверка списка блокировки рекламы (`config/ads.srs`): `ads.rs`.
  - Логика PAC-файла (`proxy.pac`), состояние, пути и журнал: `pac.rs`, `state.rs`, `paths.rs` (`CorePaths`), `applog.rs`.
  - Оркестратор ядра и платформенные абстракции: `core.rs` (`Core` и трейты `Platform` / `SingBoxController`).
- **`hop-core/tests/singbox_check.rs`** — интеграционный тест проверки сгенерированного конфига через `sing-box check`.
- **`app/src/` (Rust, edition 2024)** — только Windows-клиент и платформенная обвязка (под замену на вашей ОС):
  - Windows UI: `main.rs`, `view.rs`, `dialog.rs`, `popover.rs`, `logview.rs`.
  - Платформенные модули: `netif.rs` (выбор физического интерфейса), `sysproxy.rs` (системный прокси / PAC), `autorun.rs` (автозапуск), `supervisor.rs` (запуск процесса `sing-box`), `paths.rs` (пути Windows-клиента), `platform.rs` (реализация трейтов ядра для Windows).
- **`scripts/hop-unix.sh`** — рабочая консольная реализация для macOS (`launchd`) и Linux (`systemd --user`), на которую можно опираться при работе с путями, службами и запуском `sing-box`.

Если вы пишете нативный Rust-клиент под macOS или Linux, можно подключить крейт `hop-core` и запускать ядро через `hop_core::Core::start(CorePaths, Arc<dyn Platform>)` или использовать отдельные модули (`hy2`, `vless`, `trojan`, `settings`, `singbox_config`, `checker`, `pac`) напрямую.

### Карта файлов (куда смотреть при разработке)

| Подсистема | Файл в репозитории |
| --- | --- |
| Парсинг `hysteria2://`, `vless://`, `trojan://` | `hop-core/src/hy2.rs`, `hop-core/src/vless.rs`, `hop-core/src/trojan.rs` |
| Генерация `sing-box.json` и списки доменов | `hop-core/src/singbox_config.rs` |
| Интеграционная проверка конфига через `sing-box check` | `hop-core/tests/singbox_check.rs` |
| Настройки, пресеты и валидация портов | `hop-core/src/settings.rs` |
| Экспорт и импорт переносимых профилей `.hop` | `hop-core/src/profile.rs` |
| Проверка выходов и Clash API (`PUT /proxies/{group}`) | `hop-core/src/checker.rs` |
| SNI-пересыльщик для DNS-подмены (`127.0.0.2:443`) | `hop-core/src/sni.rs` |
| Блокировка рекламы (`config/ads.srs`, `sing-geosite`) | `hop-core/src/ads.rs` |
| Логика PAC-файла (`proxy.pac`) | `hop-core/src/pac.rs` |
| Состояние, журнал и пути ядра (`CorePaths`) | `hop-core/src/state.rs`, `hop-core/src/applog.rs`, `hop-core/src/paths.rs` |
| Ядро `Core` и трейты `Platform` / `SingBoxController` | `hop-core/src/core.rs` |
| Консольный эталон для macOS / Linux | `scripts/hop-unix.sh` |
| Windows-клиент и платформенная обвязка (не переносить на другие ОС) | `app/src/main.rs`, `view.rs`, `dialog.rs`, `popover.rs`, `logview.rs`, `netif.rs`, `sysproxy.rs`, `autorun.rs`, `supervisor.rs`, `paths.rs`, `platform.rs` |

## 2. Поддерживаемые форматы серверных ссылок

Приложение принимает две независимые ссылки:

1. **UDP-сервер (приоритетный):** `hysteria2://` или `hy2://`
   - Параметры: `sni`, `obfs=salamander` + `obfs-password`, `pubkey-sha256` (pinning сертификата) либо `insecure=1`.
2. **TCP-сервер (запасной):** `vless://` или `trojan://`
   - `vless://`: `security=reality` (`pbk`, `sid`, `sni`, `fp`, `flow=xtls-rprx-vision`) и `security=tls`; транспорты `tcp`, `ws` (`path`, `host`), `grpc` (`serviceName`).
   - `trojan://`: `security=tls`; транспорты `tcp`, `ws`, `grpc`.

> **Важно про цепочку RU → West:** клиентское приложение **всегда подключается только к одному входному серверу** по выданной ссылке. Пересылка трафика с российского ретранслятора на западный выходной VPS полностью настроена на стороне сервера (`scripts/setup-vps.sh`) — реализовывать multi-hop цепочку в клиенте не нужно.

## 3. Архитектура локального прокси (`sing-box`)

Hop управляет одним процессом `sing-box` (в проекте используется `1.14.4`) и перед запуском проверяет сгенерированный конфиг командой `sing-box check -c <config>`.

> **Важно для генерации конфига:** в `sing-box 1.14+` изменился формат полей `dns`, `sniff` (через `route.rules` action `sniff`, а не в `inbounds`) и `route.default_domain_resolver`. Не используйте устаревший синтаксис `sing-box 1.8/1.10` — берите точную структуру JSON из `hop-core/src/singbox_config.rs` и проверяйте результат через `sing-box check` (пример в `hop-core/tests/singbox_check.rs`).

### Порты по умолчанию

| Порт | Назначение | Тип в `sing-box` |
| --- | --- | --- |
| `1400` | Основной прокси (`main_port`) для ИИ-сервисов, пресетов и своих доменов | `mixed` (HTTP + SOCKS5) на `127.0.0.1` |
| `1414` | Прокси для Google Antigravity (`antigravity_port`, с расширенным набором Google-доменов) | `mixed` на `127.0.0.1` |
| `1402` | Clash API (`external_controller` на `127.0.0.1:1402` с Bearer-секретом) | Clash API |
| `1403` | Локальный PAC-сервер (`http://127.0.0.1:1403/proxy.pac`, если нужен на платформе) | HTTP-сервер приложения |
| `1411` | Выделенный вход для проверки TCP-сервера (`Own`) | `mixed` на `127.0.0.1` |
| `1412` | Выделенный вход для проверки стороннего прокси (`Proxy`, при занятости подбирается свободный порт) | `mixed` на `127.0.0.1` |
| `1413` | Выделенный вход для проверки UDP-сервера (`OwnUdp`) | `mixed` на `127.0.0.1` |

Порты `1402`, `1403`, `1411`, `1412` и `1413` зарезервированы — пользователь не должен назначать их как `main_port` или `antigravity_port`.

### Селекторы и маршрутизация

- В `sing-box` создаются четыре `selector`-группы: `claude`, `codex`, `antigravity`, `custom`.
- Доступные outbound-теги: `own-udp` (Hysteria2), `own` (VLESS/Trojan), `proxy` (универсальный локальный HTTP/SOCKS-прокси стороннего VPN), `direct`.
- Правила маршрутизации (`route.rules`):
  - Домены Anthropic (`anthropic.com`, `claude.ai`, `claude.com`, `claudeusercontent.com`, `clau.de`, `claude.site`) → `claude`.
  - Домены OpenAI (`openai.com`, `chatgpt.com`, `oaistatic.com`, `oaiusercontent.com`) → `codex`.
  - Домены Antigravity (`antigravity.google`, `antigravity.google.com`, `aicode.googleapis.com`, `businessaicode.googleapis.com`, `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com`, а также общие Google-домены только для `inbound: antigravity`) → `antigravity`.
  - Выбранные пресеты (`gemini`, `dev_ai`, `design`) и `custom_domains` → `custom`.
  - Остальной трафик → `direct` (включая локальные/приватные адреса).
- Входящие порты проверки `1411`, `1412` и `1413` маршрутизируются напрямую в `own`, `proxy` и `own-udp` соответственно, чтобы проверять каждый выход независимо от текущего активного выбора.

## 4. Проверка выходов и автопереключение

Логика из `hop-core/src/checker.rs`:

1. **Пробы сервисов** выполняются параллельно через локальный HTTP-прокси проверяемого выхода (`127.0.0.1:1411` или `127.0.0.1:1413`) с таймаутом 10 секунд и без редиректов:
   - **Anthropic:** `GET https://api.anthropic.com/v1/messages`
   - **OpenAI:** `GET https://api.openai.com/v1/models`
   - **Antigravity:** `GET https://cloudcode-pa.googleapis.com/`
2. **Классификация ответа:**
   - HTTP `200`, `400`, `401`, `404`, `405` → сервис доступен (`Allows`, замеряется задержка в мс).
   - HTTP `403` → выходной сервер в неподдерживаемой стране или заблокирован (`Blocked`).
   - Сетевая ошибка / таймаут → нет связи (`NoConnection`).
3. **Автопереключение в режиме `auto`:**
   - Приоритет выходов: UDP (`own-udp`) → TCP (`own`) → сторонний прокси (`proxy`).
   - Если приоритетный выход не отвечает два цикла подряд, селекторы переключаются на следующий годный выход через Clash API без перезапуска `sing-box`:
     ```http
     PUT http://127.0.0.1:1402/proxies/{group}
     Authorization: Bearer <secret>
     Content-Type: application/json

     {"name": "own"}
     ```
   - Как только более приоритетный выход снова начинает отвечать, селекторы возвращаются к нему.
   - Для немедленной реакции на смену сети и пробуждение ОС платформенный слой вызывает `Core::notify_network_change()` и `Core::notify_wake()`.

## 5. Платформенные особенности при портировании

- **macOS:**
  - Для трея — `NSStatusBar` / SwiftUI `MenuBarExtra` (или `tray-icon` на Rust).
  - Для системного прокси — `networksetup -setautoproxyurl` (PAC) или `-setwebproxy` / `-setsecurewebproxy` для активных сетевых сервисов, с сохранением и восстановлением исходных настроек при выходе.
  - Для запуска `sing-box` в фоне — дочерний процесс приложения или `launchd` (`LaunchAgents`, как в `scripts/hop-unix.sh`).
- **Linux:**
  - Эталонный клиент поверх `hop-core` находится в `platforms/linux/` (пакет `hop-linux`, бинарник `hop`): терминальный TUI на `ratatui`, CLI, фоновый демон с IPC по Unix-сокету (`systemd --user` и fallback на `setsid` + PID/lock), системный прокси (`gsettings` / `~/.config/hop/proxy.env`), копирование в буфер обмена (`wl-copy` / `xclip` / `xsel` / `OSC 52`) и упаковка (`.tar.gz`, `.deb`, AUR `hop-bin`).
  - В окружениях рабочего стола системный прокси настраивается через `gsettings` (`org.gnome.system.proxy`) или через `HTTP_PROXY` / `HTTPS_PROXY` для CLI.
  - Для трея в GUI-клиенте — StatusNotifierItem (`libayatana-appindicator` / `ksni`).
- **iOS и Android:**
  - Системный PAC для мобильных приложений ненадёжен — нужен `tun` inbound `sing-box` внутри `NEPacketTunnelProvider` (iOS `NetworkExtension`) или `VpnService` (Android).
  - Все правила `route` в `sing-box` при этом сохраняются: через `own-udp` / `own` идут только ИИ-домены, пресеты и `custom_domains`, а весь остальной трафик уходит в `direct` (с `auto_route` / исключением собственного процесса из VPN-туннеля).
- **Обход стороннего TUN-VPN:**
  - Если на устройстве одновременно запущен другой VPN, в outbound'ах `sing-box` нужно указывать физический сетевой интерфейс (`bind_interface` / `default_interface`), чтобы трафик до вашего VPS не заворачивался в чужой туннель.

## 6. Формат `config/settings.json`

Для совместимости конфигурации между платформами используйте ту же схему настроек:

```json
{
  "exit": "auto",
  "check_interval_sec": 60,
  "system_proxy": true,
  "main_port": 1400,
  "antigravity_port": 1414,
  "presets": {
    "gemini": false,
    "dev_ai": false,
    "design": false
  },
  "custom_domains": [],
  "check_targets": {
    "anthropic": true,
    "openai": true,
    "antigravity": true
  },
  "ads_block": false,
  "ads_allow": [
    "metrika.yandex.ru",
    "analytics.google.com",
    "ads.vk.com",
    "ads.yandex.ru"
  ],
  "dns_server": "common.dot.dns.yandex.net",
  "dns_bootstrap": "77.88.8.8"
}
```

- `ads_block` — включение блокировки рекламы в локальном DNS `sing-box` по списку `config/ads.srs` (по умолчанию `false`).
- `ads_allow` — список суффиксов доменов-исключений, которые не блокируются при активной антирекламе.
- `dns_server` и `dns_bootstrap` — опциональные поля для переопределения DoH-сервера и его bootstrap IP (если не заданы, используются `common.dot.dns.yandex.net` и `77.88.8.8`).

## 7. Формат `config/servers.json`

Ссылки на серверы хранятся отдельно от `settings.json` (оба поля опциональны; если удалены оба — `sing-box` останавливается):

```json
{
  "own": {
    "link": "vless://...",
    "name": "MyVPS-TCP"
  },
  "own_udp": {
    "link": "hysteria2://...",
    "name": "MyVPS-UDP"
  }
}
```

## 8. Переносимый профиль `.hop`

Для переноса конфигурации между Windows и Linux используется единый JSON-формат `.hop` (`hop-core/src/profile.rs`):

- Заголовок: `"format": "hop-config"`, `"version": 1`, опциональный `"exported_at"` (RFC 3339).
- `"settings"` — структура `Settings` (порты, пресеты, `custom_domains`, `ads_allow`, `check_targets`, `ads_block`, `system_proxy`, `exit`).
- `"servers"` (опционально) — `Servers` (`own`, `own_udp`, `proxy`). Если поле отсутствует, при импорте текущие серверы сохраняются. На Unix файл записывается атомарно с правами `0o600`.
- **Windows:** кнопки **«Экспорт…»** и **«Импорт…»** в окне настроек (`Core::export_profile_to`, `Core::import_profile_from`).
- **Linux:** команды `hop export <файл.hop> [--no-servers]` и `hop import <файл.hop>` (работают как через IPC работающего демона `export_profile` / `import_profile`, так и оффлайн), а также действия `[e]` и `[i]` на экране настроек TUI.
