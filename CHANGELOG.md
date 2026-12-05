# История изменений (Changelog)

Все заметные изменения проекта **Hop** фиксируются в этом файле. Формат версий — [SemVer](https://semver.org/).

## [1.2.0] — 2026-12-05

В настройках Windows и Linux появился флажок «Все сервисы Google через Hop». Он направляет через прокси Поиск, Gmail, YouTube и другие сервисы Google, включая региональные домены. По умолчанию флажок снят. Выбор сохраняется в настройках и переносится с профилем `.hop`.

## [1.1.0] — 2026-12-03

### Новое
- **Linux-клиент и TUI (`platforms/linux/`, бинарник `hop`):**
  - Фоновый демон `hop daemon` поверх `hop-core` с `flock`-блокировкой, управлением `systemd --user` (`hop.service`) и PID-fallback для дистрибутивов без systemd, а также автомиграцией с `scripts/hop-unix.sh`.
  - TUI-интерфейс (`ratatui` + `crossterm`) для терминала и тайлинговых WM (в т.ч. Omarchy / Hyprland): статус, пинг сервисов, выбор выхода `1..4`, настройки (+ автопоиск стороннего прокси), просмотр журналов, диагностика и интеграция `hop install-desktop` / `hop status --json` / `hop env` / `hop run`.
  - Настройка системного прокси на Linux: GNOME/GTK (`gsettings`) и KDE Plasma (`kioslaverc`) через PAC (`127.0.0.1:1403/proxy.pac`) с резервным копированием и восстановлением, а также `proxy.env` для CLI/WM.
  - Обход стороннего VPN (`ip -4 route get` / `/proc/net/route` + `/sys/class/net/`) и реакция на смену сети и пробуждение ото сна (`ip monitor`, `CLOCK_BOOTTIME`).
  - Релизная упаковка под Linux (`Hop-Linux-x86_64.tar.gz` с `install.sh`, `hop_<ver>_amd64.deb` и заготовка `PKGBUILD` для AUR `hop-bin`).
- **Быстрое копирование адреса прокси:**
  - В Windows-поповере трея добавлена строка с кнопками копирования `http://127.0.0.1:<main_port>` и `http://127.0.0.1:<ag_port>`.
  - В Linux TUI и CLI (`hop copy [main|ag|diag]`) добавлено копирование через `wl-copy` → `xclip` → `xsel` → `OSC 52`.
- **Импорт и экспорт настроек (`.hop`):**
  - Кросс-платформенный JSON-формат `.hop` в `hop-core` (`hop-config` v1) с выбором включения серверных ссылок и валидацией до применения.
  - Кнопки **«Импорт…»** и **«Экспорт…»** в окне «Настройки Hop» на Windows, команды `hop export` / `hop import` и промпт `[e]`/`[i]` в Linux TUI.
- **Локальный DNS, антиреклама и запасной прокси (из предыдущих этапов до 1.1.0):**
  - Локальный DNS (`127.0.0.2:53`) + SNI-пересыльщик (`127.0.0.2:443`), блокировка рекламы `sing-geosite` (`ads.srs`) с исключениями `ads_allow` и скрипт `scripts/hop-dns.ps1`.
  - Третий запасной выход через сторонний локальный HTTP/SOCKS-прокси (автопоиск «Найти» в настройках) и мгновенная реакция на смену сети/выход из сна на Windows.

### Улучшения и исправления
- В `ANTIGRAVITY_SUFFIXES` добавлен `googleapis.com`, а массовые/фоновые поддомены из `ANTIGRAVITY_DIRECT_GOOGLEAPIS` вынесены в `direct` (фикс ошибки `400 User location is not supported`).
- Обновлён `scripts/hop-unix.sh`: автоподдержка пакетных менеджеров дистрибутивов Linux (`pacman`, `apt`, `dnf`, `zypper`, `apk`, `xbps-install`, fallback с SHA-256), диагностика `systemd --user`, команда `copy` и выравнивание правил маршрутизации.

## [1.0.0] — 2026-11-XX

- Первый публичный релиз Hop для Windows x64 (`Hop-Setup-x64.exe`, `Hop-Windows-x64.zip`) и консольный скрипт `scripts/hop-unix.sh` для macOS / Linux.
- Кросс-платформенное ядро `hop-core`, проверка обновлений через GitHub Releases и копирование обезличенной диагностики.
