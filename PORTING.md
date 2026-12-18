# Гайд для разработчиков: портирование Hop на другие платформы

Этот документ описывает архитектуру, контракты и протоколы **Hop**, чтобы можно было сделать нативные приложения под macOS, Linux, iOS или Android, совместимые с серверами из [SERVER-SETUP.md](SERVER-SETUP.md) и конфигурацией Windows-версии.

## 1. Что уже есть в репозитории

Репозиторий устроен как Cargo workspace из трёх крейтов: кросс-платформенного ядра `hop-core/`, Windows-клиента `app/` и Linux-клиента `platforms/linux/` (`hop-linux`).

- **`hop-core/src/` (Rust, edition 2024)** — переиспользуемое ядро без UI и ОС-специфики:
  - Парсеры ссылок: `hy2.rs`, `vless.rs`, `trojan.rs`, `proxy_link.rs`.
  - Генератор конфигурации `sing-box` и списки доменов Google: `singbox_config.rs`, `google_domains.txt`.
  - Настройки, валидация портов, Smart DNS и переносимые профили `.hop` v2: `settings.rs` (`SmartDns`, `proxy_all_google`, `Servers`), `profile.rs` (`HopProfile`, `ImportOutcome`, `PROFILE_VERSION = 2`).
  - Подписки, выбор сервера для каждого сервиса и статистика доступности: `subscription.rs`.
  - Проверка выходов, Smart DNS (MagicDNS / свой DoH) и автопереключение через Clash API: `checker.rs`, `magic.rs`.
  - Диагностика сервисов, сетевых конфликтов и Antigravity: `diag.rs`, `ag_diag.rs`.
  - Прозрачный SNI-пересыльщик (`127.0.0.2:443`) для DNS-подмены: `sni.rs`.
  - Фоновое обновление и проверка списка блокировки рекламы (`config/ads.srs`): `ads.rs`.
  - Логика PAC-файла (`proxy.pac`), состояние, пути, журнал и проверка обновлений: `pac.rs`, `state.rs`, `paths.rs` (`CorePaths`), `applog.rs`, `updater.rs`.
  - Оркестратор ядра и платформенные абстракции: `core.rs` (`Core` и трейты `Platform` / `SingBoxController`).
- **`hop-core/tests/singbox_check.rs`** — интеграционный тест проверки сгенерированного конфига через `sing-box check`.
- **`app/src/` (Rust, edition 2024)** — только Windows-клиент и платформенная обвязка (под замену на вашей ОС):
  - Windows UI: `main.rs`, `view.rs`, `dialog.rs`, `dialog/smart_dns.rs`, `popover.rs`, `logview.rs`, `diagnostics.rs`, `subscriptions.rs`, `clipboard.rs`.
  - Платформенные модули: `netif.rs` (выбор физического интерфейса), `sysproxy.rs` (системный прокси / PAC и восстановление через RunOnce), `syswatch.rs`, `autorun.rs` (автозапуск), `supervisor.rs` (запуск процесса `sing-box`), `ag.rs` и `ag/` (диагностика и запуск Antigravity), `paths.rs` (пути Windows-клиента), `platform.rs` (реализация трейтов ядра для Windows).
- **`platforms/linux/src/` (Rust, edition 2024)** — эталонный Linux-клиент `hop` (`daemon.rs`, `ipc.rs`, `tui.rs`, `cli.rs`, `subscription.rs`, `conflicts.rs`, `sysproxy.rs`, `syswatch.rs`, `netif.rs`, `clipboard.rs`, `service.rs`, `migrate.rs`).
- **`scripts/hop-unix.sh`** — рабочая консольная реализация для macOS (`launchd`) и Linux (`systemd --user`), на которую можно опираться при работе с путями, службами и запуском `sing-box`.

Если вы пишете нативный Rust-клиент под macOS или Linux, можно подключить крейт `hop-core` и запускать ядро через `hop_core::Core::start(CorePaths, Arc<dyn Platform>)` или использовать отдельные модули (`hy2`, `vless`, `trojan`, `settings`, `singbox_config`, `checker`, `pac`) напрямую.

### Карта файлов (куда смотреть при разработке)

| Подсистема | Файл в репозитории |
| --- | --- |
| Парсинг `hysteria2://`, `vless://`, `trojan://` и прокси-ссылок | `hop-core/src/hy2.rs`, `hop-core/src/vless.rs`, `hop-core/src/trojan.rs`, `hop-core/src/proxy_link.rs` |
| Генерация `sing-box.json` и списки доменов | `hop-core/src/singbox_config.rs`, `hop-core/src/google_domains.txt` |
| Интеграционная проверка конфига через `sing-box check` | `hop-core/tests/singbox_check.rs` |
| Настройки, Smart DNS, пресеты и валидация портов | `hop-core/src/settings.rs` |
| Экспорт и импорт переносимых профилей `.hop` v2 | `hop-core/src/profile.rs` |
| Подписки, выбор сервера по сервису и статистика доступности | `hop-core/src/subscription.rs` |
| Проверка выходов, Smart DNS и Clash API (`PUT /proxies/{group}`) | `hop-core/src/checker.rs`, `hop-core/src/magic.rs` |
| Диагностика сервисов, сетевых конфликтов и Antigravity | `hop-core/src/diag.rs`, `hop-core/src/ag_diag.rs` |
| SNI-пересыльщик для DNS-подмены (`127.0.0.2:443`) | `hop-core/src/sni.rs` |
| Блокировка рекламы (`config/ads.srs`, `sing-geosite`) | `hop-core/src/ads.rs` |
| Логика PAC-файла (`proxy.pac`) | `hop-core/src/pac.rs` |
| Состояние, журнал, пути ядра и обновления | `hop-core/src/state.rs`, `hop-core/src/applog.rs`, `hop-core/src/paths.rs`, `hop-core/src/updater.rs` |
| Ядро `Core` и трейты `Platform` / `SingBoxController` | `hop-core/src/core.rs` |
| Эталонный Linux-клиент (демон, TUI, CLI) | `platforms/linux/src/` |
| Консольный эталон для macOS / Linux | `scripts/hop-unix.sh` |
| Windows-клиент и платформенная обвязка (не переносить на другие ОС) | `app/src/` |

## 2. Поддерживаемые форматы серверных ссылок

Приложение принимает две независимые ссылки:

1. **UDP-сервер (приоритетный):** `hysteria2://` или `hy2://`
   - Параметры: `sni`, `obfs=salamander` + `obfs-password`, `pubkey-sha256` (pinning сертификата) либо `insecure=1`.
2. **TCP-сервер (запасной):** `vless://` или `trojan://`
   - `vless://`: `security=reality` (`pbk`, `sid`, `sni`, `fp`, `flow=xtls-rprx-vision`) и `security=tls`; транспорты `tcp`, `ws` (`path`, `host`), `grpc` (`serviceName`).
   - `trojan://`: `security=tls`; транспорты `tcp`, `ws`, `grpc`.

> **Важно про цепочку RU → West:** клиентское приложение **всегда подключается только к одному входному серверу** по выданной ссылке. Пересылка трафика с российского ретранслятора на западный выходной VPS полностью настроена на стороне сервера (`scripts/setup-vps.sh`) — реализовывать multi-hop цепочку в клиенте не нужно.

## 3. Архитектура локального прокси (`sing-box`)

Hop управляет одним процессом `sing-box` (в проекте используется `1.14.9`) и перед запуском проверяет сгенерированный конфиг командой `sing-box check -c <config>`.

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
| `1415` | Выделенный вход для проверки резервного TCP-сервера (`Fallback`, `chk-fallback`) | `mixed` на `127.0.0.1` |

Порты `1402`, `1403`, `1411`, `1412`, `1413` и `1415` зарезервированы — пользователь не должен назначать их как `main_port` или `antigravity_port`.

### Селекторы и маршрутизация

- В `sing-box` создаются четыре `selector`-группы (`claude`, `codex`, `antigravity`, `custom`), а при включённом Smart DNS — также отдельный `selector` для строгого маршрута только через собственные UDP и TCP (`own-udp` / `own`).
- Доступные outbound-теги: `own-udp` (Hysteria2), `own` (VLESS/Trojan), `fallback` (локальный резервный TCP-сервер для «Авто»), `proxy` (универсальный локальный HTTP/SOCKS-прокси стороннего VPN), серверы подписки (отдельно для каждого сервиса), `direct`.
- Правила маршрутизации (`route.rules`):
  - Домены Anthropic (`anthropic.com`, `claude.ai`, `claude.com`, `claudeusercontent.com`, `clau.de`, `claude.site`) → `claude`.
  - Домены OpenAI (`openai.com`, `chatgpt.com`, `oaistatic.com`, `oaiusercontent.com`) → `codex`.
  - Домены Antigravity (`antigravity.google`, `antigravity.google.com`, `aicode.googleapis.com`, `businessaicode.googleapis.com`, `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com`, а также общие Google-домены только для `inbound: antigravity`) → `antigravity`.
  - При `proxy_all_google: true` — все известные домены Google (`google_domains.txt`), включая Поиск, Gmail и YouTube, направляются через Hop.
  - При включённом `smart_dns` (MagicDNS `https://dns.magicdns.ru/dns-query` или свой DoH): DoH-запросы и соединения с выбранными сервисами на порту `443` идут через собственные выходы (`own-udp` / `own`); YouTube исключён, кроме входа через `accounts.youtube.com`. Если выбран Google, домены Google на портах, отличных от `443`, и подключения Antigravity по публичному IP без имени сервера на порту `1414` также остаются строго на собственных UDP и TCP (при недоступности обоих — ошибка, без ухода в `direct`, сторонний прокси, подписку или `fallback`).
  - Выбранные пресеты (`gemini`, `dev_ai`, `design`) и `custom_domains` → `custom`.
  - Остальной трафик → `direct` (включая локальные/приватные адреса).
- Входящие порты проверки `1411`, `1412`, `1413` и `1415` маршрутизируются напрямую в `own`, `proxy`, `own-udp` и `fallback` соответственно, чтобы проверять каждый выход независимо от текущего активного выбора.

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
  "proxy_all_google": false,
  "smart_dns": {
    "enabled": false,
    "custom_url": null,
    "google": true,
    "openai": false,
    "claude": false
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

- `proxy_all_google` — направляет через Hop все известные домены Google (Поиск, Gmail, YouTube и региональные адреса; по умолчанию `false`).
- `smart_dns` — выборочный Smart DNS (`custom_url: null` означает MagicDNS `https://dns.magicdns.ru/dns-query`). Старое локальное поле `antigravity_magicdns: true` автоматически мигрируется в Smart DNS только для Google.
- `ads_block` — включение блокировки рекламы в локальном DNS `sing-box` по списку `config/ads.srs` (по умолчанию `false`).
- `ads_allow` — список суффиксов доменов-исключений, которые не блокируются при активной антирекламе.
- `dns_server` и `dns_bootstrap` — опциональные поля для переопределения DoH-сервера и его bootstrap IP (если не заданы, используются `common.dot.dns.yandex.net` и `77.88.8.8`).

## 7. Формат `config/servers.json` и `config/subscription.json`

Ссылки на серверы хранятся отдельно от `settings.json` (все поля опциональны; если удалены `own`, `own_udp` и `proxy` и при этом не активна подписка — `sing-box` останавливается):

```json
{
  "own": {
    "link": "vless://...",
    "name": "MyVPS-TCP"
  },
  "own_udp": {
    "link": "hysteria2://...",
    "name": "MyVPS-UDP"
  },
  "proxy": {
    "link": "socks5://127.0.0.1:10808",
    "name": "LocalVPN"
  },
  "fallback": {
    "link": "vless://...",
    "name": "Backup-TCP"
  }
}
```

- Подписка (HTTPS-адрес или список ссылок до 64 серверов и 2 МиБ) и выбор режима по каждому сервису хранятся локально в `config/subscription.json`, а статистика доступности за сутки — в отдельном файле. В профиль `.hop` подписка, статистика и `fallback` не попадают.

## 8. Переносимый профиль `.hop`

Для переноса конфигурации между Windows и Linux используется единый JSON-формат `.hop` (`hop-core/src/profile.rs`):

- Заголовок: `"format": "hop-config"`, `"version": 2`, опциональный `"exported_at"` (RFC 3339). Профили версии `1` по-прежнему принимаются (но с запретом активного Smart DNS).
- `"settings"` — структура `Settings` (порты, пресеты, `proxy_all_google`, `smart_dns`, `custom_domains`, `ads_allow`, `check_targets`, `ads_block`, `system_proxy`, `exit`).
- `"servers"` (опционально) — `Servers` (`own`, `own_udp`, `proxy`; локальный `fallback` при экспорте сбрасывается в `None`). Если поле отсутствует, при импорте текущие серверы сохраняются. На Unix файл записывается атомарно с правами `0o600`.
- **Windows:** кнопки **«Экспорт…»** и **«Импорт…»** в окне настроек (`Core::export_profile_to`, `Core::import_profile_from`).
- **Linux:** команды `hop export <файл.hop> [--no-servers]` и `hop import <файл.hop> [--allow-custom-dns]` (работают как через IPC работающего демона `export_profile` / `import_profile`, так и оффлайн), а также действия `[e]` и `[i]` на экране настроек TUI.
