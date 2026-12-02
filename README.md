<div align="center">

<img src="app/assets/mascot.png" alt="Маскот Hop" width="220">

# Hop

[![CI](https://github.com/dimafaller-en/hop/actions/workflows/ci.yml/badge.svg)](https://github.com/dimafaller-en/hop/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dimafaller-en/hop?label=release)](https://github.com/dimafaller-en/hop/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64%20%7C%20macOS%20%2F%20Linux%20CLI-0078D4)](PORTING.md)
[![sing-box](https://img.shields.io/badge/sing--box-1.14.4-22c55e)](https://github.com/SagerNet/sing-box)
[![Rust](https://img.shields.io/badge/Rust-edition%202024-orange)](Cargo.toml)

Локальный прокси для Windows, который направляет через ваш сервер только сервисы ИИ (Claude, ChatGPT / Codex, Google Antigravity), выбранные пресеты и указанные вами домены. Остальной трафик идёт напрямую. Приложение работает в системном трее поверх `sing-box` и автоматически переключается между UDP и TCP входами при сбоях.

<img src="app/assets/preview.png" alt="Hop — анимация прыжка" width="520">

</div>

## Как устроена цепочка

Рекомендуемая схема для стабильной работы из РФ (без долгих прямых соединений на запад):

```text
Браузер / Claude / Codex / Antigravity
        │
        ▼ (127.0.0.1:1400, для Antigravity — :1414)
   Hop (sing-box на вашем ПК)
        │  UDP Hysteria2 (основной) / TCP VLESS или Trojan (запасной)
        ▼
  Российский VPS (вход-ретранслятор)
        │  шифрованный туннель
        ▼
   Западный VPS (выход) ──▶ Anthropic / OpenAI / Google / ваши домены
```

Можно начать и с одного западного VPS, а российский вход добавить позже — оба варианта настраиваются скриптом из [SERVER-SETUP.md](SERVER-SETUP.md).

## Что в архиве

- `Hop.exe` — само приложение (значок в трее, карточка управления и окно настроек).
- `bin/sing-box.exe`, `bin/LICENSE` (при наличии — `bin/libcronet.dll`) — движок прокси `sing-box` (GPL-3.0).
- `scripts/setup-vps.sh` — скрипт автоматической настройки вашего VPS (поддерживает и западный выход, и российский ретранслятор).
- `scripts/hop-unix.sh` — консольный скрипт настройки и запуска локального прокси для macOS и Linux (без GUI, на базе `sing-box`).
- `scripts/start-antigravity.ps1` — запуск Google Antigravity IDE / CLI через отдельный порт `1414`.
- `scripts/install-antigravity-launcher.ps1` и `scripts/AntigravityLauncher.cs` — настройка ярлыка Antigravity в меню «Пуск» и на панели задач для запуска через Hop.
- `README.md` и `SERVER-SETUP.md` — инструкции по настройке приложения и серверов.

## Что понадобится заранее

1. **Windows 10 или 11 (64-бит).**
2. **Ссылка на ваш сервер** (арендованный VPS или выданная вам ссылка — если своего сервера ещё нет, в архиве есть скрипт `scripts/setup-vps.sh` и подробная инструкция [SERVER-SETUP.md](SERVER-SETUP.md)):
   - **UDP-сервер — рекомендуется (`hysteria2://` или `hy2://`):** с `sni` и проверкой сертификата по `pubkey-sha256` (или `insecure=1` — отключает проверку сертификата, не рекомендуется); поддерживается `obfs=salamander`.
   - **TCP-сервер — запасной (`vless://` или `trojan://`):** `VLESS` (`security=reality` или `security=tls`, транспорты `tcp`, `ws`, `grpc`) и `Trojan` (`security=tls`, транспорты `tcp`, `ws`, `grpc`).

> **Почему лучше UDP и два сервера:** длинные TCP-соединения к зарубежным серверам часто упираются в ограничения и рвут ответы ИИ. Вход по **UDP (Hysteria2)** работает заметно стабильнее, а **TCP (VLESS / Trojan)** выручает как запасной в сетях, где закрыт UDP. Для максимальной стабильности из РФ рекомендуем связку из двух VPS: **российский входной сервер → западный выходной сервер** — обе части поднимаются скриптом `setup-vps.sh` (по одному запуску на каждый VPS, см. [SERVER-SETUP.md](SERVER-SETUP.md)).

Примеры формата ссылок (адреса и ключи вымышленные):

```text
hysteria2://PASSWORD@example.com:8443/?sni=www.bing.com&obfs=salamander&obfs-password=OBFS_PASS&pubkey-sha256=BASE64_SHA256#MyVPS-UDP
```

```text
vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&pbk=PUBLIC_KEY&sid=a1b2&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#MyVPS-TCP
```

```text
trojan://PASSWORD@example.com:443?type=ws&path=%2Fws&host=cdn.example.com&sni=cdn.example.com#MyVPS-Trojan
```

> Выходной сервер должен находиться в стране, в которой доступны выбранные вами сервисы (Anthropic, OpenAI, Antigravity). Иначе проверка покажет отказ (`✗`) даже при живом соединении.

## Установка и первый запуск

В [GitHub Releases](https://github.com/dimafaller-en/hop/releases) доступны два варианта для Windows (64-бит):

- **Обычная установка (`Hop-Setup-x64.exe`, рекомендуется):** запустите установщик — он поставит Hop в `%LOCALAPPDATA%\Programs\Hop`, создаст ярлык в меню «Пуск», добавит деинсталлятор в «Установка и удаление программ» и при следующих обновлениях сохранит ваши настройки и журналы (`config/` и `logs/`).
- **Portable-версия (`Hop-Windows-x64.zip`):** распакуйте архив целиком в удобную папку, например `C:\Hop` (важно сохранить папку `bin` рядом с `Hop.exe`), и запустите `Hop.exe`.

Дальнейшая настройка одинакова для обоих вариантов:

1. В системном трее (справа внизу, рядом с часами) появится серый значок Hop, и сразу откроется окно **«Настройки Hop»**.
2. Вставьте ссылку `hysteria2://…` в поле **«UDP-сервер — рекомендуется»** и (при желании) `vless://…` или `trojan://…` в поле **«TCP-сервер — запасной»**. Достаточно указать хотя бы один из них, но с обоими работает автопереключение.
3. Нажмите **«Сохранить»**.

Hop проверит конфигурацию через `sing-box`, поднимет локальный прокси и через несколько секунд проверит доступ и задержку (в миллисекундах) до Anthropic, OpenAI и Antigravity. Когда приоритетный выход ответит, значок станет зелёным (если работает запасной — жёлтым).

## Значок в трее

Нажмите левой или правой кнопкой мыши по значку Hop в трее — откроется карточка управления (в стиле Windows 11, с автоматической светлой или тёмной темой): статус и активный выход, пинг каждого сервиса в мс, быстрое переключение **Авто / UDP / TCP**, переключатели системного прокси и автозапуска, кнопки проверки, настроек, журнала и выхода.

| Цвет значка | Значение |
| --- | --- |
| Серый | Сервер ещё не добавлен, идёт запуск или первая проверка |
| Зелёный | Приоритетный выход работает (в «Авто» это UDP), выбранные сервисы отвечают |
| Жёлтый | Приоритетный выход не ответил дважды — трафик временно идёт через запасной |
| Красный | Нет связи ни через один сервер, сервер не пускает по стране или занят порт |

## Настройки: серверы, пресеты, проверки и порты

Откройте **«Настройки…»** из карточки по левому клику или из правого меню трея.

- **UDP-сервер / TCP-сервер** — вставьте новую ссылку, чтобы заменить сервер, или нажмите **«Очистить»** и **«Сохранить»**, чтобы удалить его. Если удалить оба сервера, Hop остановит `sing-box` и вернёт системные настройки прокси Windows.
- **Быстрые наборы доменов** — включают готовые группы одной галочкой:
  - **Gemini / AI Studio** (`gemini.google.com`, `aistudio.google.com`, `makersuite.google.com`, `generativelanguage.googleapis.com`, `alkalimakersuite-pa.clients6.google.com`)
  - **Dev ИИ** (`cursor.sh`, `cursor.com`, `cursor-cdn.com`, `copilot.github.com`, `githubcopilot.com`, `copilot-proxy.githubusercontent.com`)
  - **Дизайн / заметки** (`figma.com`, `notion.so`, `notion.site`, `notion.com`)
- **Свои домены** — дополнительные сайты, которые тоже должны идти через прокси (по одному домену на строку). Поддомены подключаются автоматически.
- **Проверять сервисы** — галочки **Anthropic**, **OpenAI** и **Antigravity** определяют, какие сервисы проверяются каждые 30 секунд и влияют на цвет значка и автопереключение.
- **Основной порт** (по умолчанию `1400`) — локальный HTTP/SOCKS прокси для ИИ-доменов и ваших доменов.
- **Порт Antigravity** (по умолчанию `1414`) — отдельный прокси для Google Antigravity.

> Служебные порты `1402`, `1403`, `1411` и `1413` зарезервированы за Hop — их нельзя указывать как основной или порт Antigravity.

## Как подключить программы

### Браузер (Chrome, Edge, Firefox с системным прокси)

Ничего настраивать не нужно: пока включена галочка **«Системный прокси для ИИ»**, браузеры сами направляют запросы к Claude, ChatGPT, выбранным пресетам и вашим доменам через Hop, а остальные сайты открывают напрямую. При выходе из Hop прежние настройки прокси Windows возвращаются автоматически.

### Claude Code, Codex CLI и другие консольные клиенты

Укажите адрес основного прокси в переменных окружения (если меняли порт в настройках — подставьте свой):

```powershell
$env:HTTP_PROXY  = "http://127.0.0.1:1400"
$env:HTTPS_PROXY = "http://127.0.0.1:1400"
```

### Google Antigravity (IDE и CLI)

Для Antigravity выделен отдельный порт `1414`: через него дополнительно проксируются общие хосты Google (вход в аккаунт, профиль, Gemini API), не затрагивая остальные программы на компьютере.

1. Если Antigravity IDE уже открыта, полностью закройте её.
2. Запустите из папки Hop:

```powershell
.\scripts\start-antigravity.ps1       # Antigravity IDE
.\scripts\start-antigravity.ps1 -Cli  # Antigravity CLI
```

Скрипт сам прочитает порт из `settings.json` (или использует `1414` по умолчанию). При необходимости порт можно передать явно: `.\scripts\start-antigravity.ps1 -Port 1514`.

Чтобы Antigravity запускался через Hop прямо с панели задач или из меню «Пуск», можно один раз выполнить `.\scripts\install-antigravity-launcher.ps1` (при установленном Hop и ярлыке `Hop.lnk` в меню «Пуск»).

## Где хранятся настройки и журнал

- Если папка с `Hop.exe` доступна на запись (например, `C:\Hop`), конфиги и журналы лежат рядом в `config/` и `logs/`.
- Если вы скопировали Hop в защищённую папку вроде `C:\Program Files\Hop`, данные сохраняются в `%LOCALAPPDATA%\Hop\config` и `%LOCALAPPDATA%\Hop\logs`.

Открыть их можно прямо из карточки или меню трея: **«Папка настроек»** и **«Открыть журнал»**.

## macOS и Linux

Само графическое приложение `Hop.exe` работает только на Windows, но в архиве есть скрипт `scripts/hop-unix.sh` — он настраивает точно такой же локальный `sing-box` на macOS (`launchd`) и Linux (`systemd --user`, без `sudo`), с теми же портами `1400` / `1414` и автопереключением между UDP (`hysteria2://`) и TCP (`vless://` TCP/WS/gRPC или `trojan://`).

1. **Установите `sing-box`** (на macOS с Homebrew скрипт поставит его сам):
   - macOS: `brew install sing-box`
   - Linux: `bash <(curl -fsSL https://sing-box.app/install.sh)`
2. **Запустите настройку** (из папки, куда распаковали архив):
   ```bash
   bash ./scripts/hop-unix.sh setup
   ```
   Скрипт спросит ссылки `hysteria2://…` и `vless://…` / `trojan://…` (и при желании ваши домены), проверит конфиг через `sing-box check`, запустит фоновую службу и покажет статус с задержкой до Anthropic, OpenAI и Antigravity.
3. **Подключите Claude Code / Codex CLI** (передавайте переменные нужной команде, чтобы не проксировать остальные утилиты в оболочке):
   ```bash
   HTTP_PROXY="http://127.0.0.1:1400" HTTPS_PROXY="http://127.0.0.1:1400" claude
   ```
4. **Google Antigravity и управление службой:**
   ```bash
   bash ./scripts/hop-unix.sh status               # статус и пинг Anthropic / OpenAI / Antigravity
   bash ./scripts/hop-unix.sh antigravity          # запуск Antigravity IDE через :1414
   bash ./scripts/hop-unix.sh antigravity --cli    # запуск Antigravity CLI (agy)
   bash ./scripts/hop-unix.sh restart              # перезапуск (также start / stop / logs / uninstall)
   ```

Если на macOS/Linux удобнее графический клиент вместо скрипта — ссылки из [SERVER-SETUP.md](SERVER-SETUP.md) стандартные и импортируются в **Hiddify**, **v2rayN** или **Throne**.

## Блокировка рекламы

Hop не вмешивается в системный DNS и сам рекламу не режет. Если нужна блокировка рекламы, используйте любой привычный способ — они не конфликтуют с Hop:
- **В браузере:** расширение **uBlock Origin** (или uBlock Origin Lite).
- **На весь Windows:** пропишите в параметрах сети Windows фильтрующий DNS over HTTPS, например **AdGuard DNS** (`94.140.14.14` / `dns.adguard-dns.com`) или **NextDNS**.

## Частые проблемы

- **«Не найден файл bin\sing-box.exe»** — вы перенесли только `Hop.exe` без папки `bin`. Распакуйте архив целиком.
- **«Порт 1400 занят»** (или `1414`) — порт уже использует другая программа. Поменяйте его в **«Настройки…»** и сохраните.
- **«пока не поддерживается: type=…»** — Hop поддерживает `hysteria2://` (UDP), `vless://` (`tcp`, `ws`, `grpc`; `Reality` / `TLS`) и `trojan://` (`tcp`, `ws`, `grpc`; `TLS`). Для других протоколов попросите у провайдера совместимую ссылку или поднимите свой сервер по [SERVER-SETUP.md](SERVER-SETUP.md).
- **Красный значок и «отказ» / «нет связи»** — откройте **«Открыть журнал»** (`hop.log`): там указано, нет ли соединения с сервером или сервис возвращает `403` (страна выходного сервера не поддерживается). Если один из сервисов вам не нужен, его проверку можно отключить в **«Настройки…»**.
- **Рвутся длинные ответы по TCP** — добавьте UDP-вход (`hysteria2://…`), переключите выход в **«Авто»** и при работе из РФ используйте схему из двух серверов (российский ретранслятор + западный выход).
- **Одновременно включён другой VPN** — Hop автоматически привязывает подключение к вашему серверу к физическому сетевому адаптеру, чтобы обходить системный TUN-VPN. Если другой VPN всё равно перехватывает системный прокси, перезапустите его или отключите галочку «Системный прокси для ИИ» и задавайте `http://127.0.0.1:1400` только нужным программам.

## Сборка из исходников и автосборка релизов

### 1. Сборка приложения (`Hop.exe`)

Понадобится Rust (edition 2024, Windows target). Из корня проекта:

```powershell
cargo test --workspace --locked
cargo build --release -p hop --locked
```

### 2. Упаковка portable-архива (`Hop-Windows-x64.zip`)

Из корня проекта:

```powershell
.\scripts\pack-release.ps1
```

### 3. Сборка установщика (`Hop-Setup-x64.exe`)

Понадобится установленный [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0). Из корня проекта:

```powershell
pwsh .\installer\build.ps1
```

Готовый установщик появится в `installer\out\Hop-Setup-x64.exe` (при желании можно передать `-Version 1.0.0` и `-HopExe .\Hop.exe`).

### Автосборка релизов в GitHub Actions

В репозитории настроен workflow `.github/workflows/release.yml`: при пуше тега `v*` (например, `git tag v1.0.0 && git push origin v1.0.0`) он автоматически прогоняет тесты, собирает `Hop.exe`, скачивает официальный `sing-box` с проверкой SHA-256 и публикует `Hop-Setup-x64.exe`, `Hop-Windows-x64.zip` и `SHA256SUMS.txt` в GitHub Releases.

## Разработка под другие платформы

Архитектура `sing-box`, порты, правила маршрутизации, формат настроек и логика автопереключения для создания нативных клиентов под macOS, Linux, iOS и Android описаны в [PORTING.md](PORTING.md).

## Стикеры для Telegram

В папке [tg-stickers/](tg-stickers/README.md) лежит набор из 8 стикеров с маскотом Hop (512×512 PNG на прозрачном фоне), готовый к загрузке через `@Stickers`.

## Сторонние компоненты

В папку `bin/` входит официальная сборка `sing-box` (лицензия GPL-3.0, см. `bin/LICENSE`).
