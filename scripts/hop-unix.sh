#!/usr/bin/env bash
# Hop CLI для macOS и Linux:
#   Настраивает локальный sing-box с теми же портами и правилами, что и Hop для Windows:
#     - 127.0.0.1:1400 — основной прокси (Claude, OpenAI, Antigravity + ваши домены; остальное direct)
#     - 127.0.0.1:1414 — отдельный порт для Google Antigravity (включая общие хосты Google)
#     - Автопереключение между UDP (Hysteria2) и TCP (VLESS TCP/WS/gRPC или Trojan)
#     - Фоновая пользовательская служба: launchd на macOS, systemd --user (или PID-файл) на Linux (без sudo)

set -euo pipefail
umask 077

CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/hop"
CONFIG_FILE="${CONFIG_DIR}/sing-box.json"
META_FILE="${CONFIG_DIR}/meta.env"
LOG_DIR="${CONFIG_DIR}/logs"
PID_FILE="${CONFIG_DIR}/sing-box.pid"
MAC_PLIST="${HOME}/Library/LaunchAgents/com.hop.proxy.plist"
LINUX_UNIT="${HOME}/.config/systemd/user/hop.service"
LOCAL_SB_BIN="${XDG_DATA_HOME:-$HOME/.local/share}/hop/bin/sing-box"

SING_BOX_VERSION="1.14.4"
SING_BOX_SHA256_AMD64="699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968"
SING_BOX_SHA256_ARM64="436441f76ee2f7fe21b5b2d426d3cb261a480455a704865789ad533e4273ec26"

OS_NAME=$(uname -s)

usage() {
  cat <<'EOF'
Hop для macOS и Linux

Использование:
  bash hop-unix.sh setup [опции]      Настроить серверы, конфиг и запустить фоновую службу
  bash hop-unix.sh status             Проверить статус службы и доступ к Anthropic / OpenAI / Antigravity
  bash hop-unix.sh start|stop|restart Управление фоновой службой
  bash hop-unix.sh copy [main|ag]     Скопировать адрес прокси (1400 или 1414) в буфер обмена
  bash hop-unix.sh antigravity [--cli] [аргументы...]
                                      Запустить Antigravity IDE или CLI (agy) через порт 1414
  bash hop-unix.sh logs               Показать последние строки лога sing-box
  bash hop-unix.sh uninstall          Остановить и удалить службу и конфиг Hop

Опции для setup (если не указывать — скрипт спросит интерактивно):
  --udp LINK         Ссылка hysteria2://... (или hy2://...) — рекомендуется
  --tcp LINK         Ссылка vless:// (TCP/WS/gRPC, Reality/TLS) или trojan:// — запасная
  --domains LIST     Свои домены через запятую (например: cursor.sh,copilot.github.com)
  --port PORT        Основной локальный порт (по умолчанию: 1400)
  --ag-port PORT     Порт для Antigravity (по умолчанию: 1414)
  --no-service       Только сгенерировать конфиг без запуска службы
EOF
}

load_meta() {
  MAIN_PORT=1400
  AG_PORT=1414
  if [[ -f "${META_FILE}" ]]; then
    # shellcheck disable=SC1090
    source "${META_FILE}"
  fi
}

find_sing_box() {
  if command -v sing-box >/dev/null 2>&1; then
    command -v sing-box
    return 0
  fi
  for p in \
    "${HOME}/.local/bin/sing-box" \
    "${LOCAL_SB_BIN}" \
    "${HOME}/.local/share/hop/bin/sing-box" \
    /opt/homebrew/bin/sing-box \
    /usr/local/bin/sing-box \
    /usr/bin/sing-box; do
    if [[ -x "${p}" ]]; then
      echo "${p}"
      return 0
    fi
  done
  return 1
}

verify_sha256() {
  local file="$1" expected="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    echo "${expected}  ${file}" | sha256sum -c - >/dev/null
  elif command -v shasum >/dev/null 2>&1; then
    echo "${expected}  ${file}" | shasum -a 256 -c - >/dev/null
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "${file}" "${expected}" <<'PYEOF'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
if h.hexdigest().lower() != sys.argv[2].lower():
    sys.exit(1)
PYEOF
  else
    echo "Ошибка: не найден sha256sum/shasum/python3 для проверки SHA-256." >&2
    return 1
  fi
}

install_official_sing_box() {
  local machine sb_arch expected_sha url tmpdir tgz extracted
  machine=$(uname -m)
  case "${machine}" in
    x86_64|amd64)
      sb_arch="amd64"
      expected_sha="${SING_BOX_SHA256_AMD64}"
      ;;
    aarch64|arm64)
      sb_arch="arm64"
      expected_sha="${SING_BOX_SHA256_ARM64}"
      ;;
    *)
      echo "Архитектура ${machine} не поддерживается автоустановкой sing-box. Установите sing-box вручную." >&2
      return 1
      ;;
  esac

  url="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-linux-${sb_arch}.tar.gz"
  tmpdir=$(mktemp -d)
  trap 'rm -rf "${tmpdir:-}"; trap - RETURN' RETURN

  tgz="${tmpdir}/sing-box.tar.gz"
  echo "==> Скачиваю официальный sing-box v${SING_BOX_VERSION} (linux-${sb_arch})..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "${url}" -o "${tgz}"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "${tgz}" "${url}"
  else
    echo "Ошибка: нужен curl или wget для скачивания sing-box." >&2
    return 1
  fi

  echo "==> Проверяю SHA-256..."
  if ! verify_sha256 "${tgz}" "${expected_sha}"; then
    echo "Ошибка: контрольная сумма SHA-256 архива sing-box не совпала!" >&2
    return 1
  fi

  tar -xzf "${tgz}" -C "${tmpdir}"
  extracted=$(find "${tmpdir}" -maxdepth 2 -type f -name sing-box | head -n 1)
  if [[ -z "${extracted}" ]]; then
    echo "Ошибка: бинарник sing-box не найден в архиве." >&2
    return 1
  fi

  mkdir -p "$(dirname "${LOCAL_SB_BIN}")"
  install -m 755 "${extracted}" "${LOCAL_SB_BIN}"
  "${LOCAL_SB_BIN}" version
  echo "==> sing-box установлен в ${LOCAL_SB_BIN} (без sudo)"
}

detect_linux_pm() {
  for pm in pacman apt-get dnf zypper apk xbps-install; do
    if command -v "${pm}" >/dev/null 2>&1; then
      echo "${pm}"
      return 0
    fi
  done
  return 1
}

install_via_pm() {
  local pm="$1"
  case "${pm}" in
    pacman)
      if command -v paru >/dev/null 2>&1; then
        paru -S --needed sing-box
      elif command -v yay >/dev/null 2>&1; then
        yay -S --needed sing-box
      else
        sudo pacman -S --needed sing-box
      fi
      ;;
    apt-get)
      sudo apt-get update && sudo apt-get install -y sing-box
      ;;
    dnf)
      sudo dnf install -y sing-box
      ;;
    zypper)
      sudo zypper install -y sing-box
      ;;
    apk)
      sudo apk add sing-box
      ;;
    xbps-install)
      sudo xbps-install -Sy sing-box
      ;;
    *)
      return 1
      ;;
  esac
}

ensure_sing_box() {
  if SING_BOX=$(find_sing_box); then
    return 0
  fi
  echo "sing-box не найден (проверены PATH, ~/.local/bin, ~/.local/share/hop/bin, /usr/local/bin, /usr/bin)."
  if [[ "${OS_NAME}" == "Darwin" ]]; then
    if command -v brew >/dev/null 2>&1; then
      echo "Устанавливаю sing-box через Homebrew (brew install sing-box)..."
      brew install sing-box
      SING_BOX=$(find_sing_box)
      return 0
    else
      echo "Установите sing-box: brew install sing-box (или скачайте с https://sing-box.sagernet.org)." >&2
      exit 1
    fi
  fi

  local pm="" aur_hint="" distro_name="Linux"
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    distro_name=$(. /etc/os-release && echo "${PRETTY_NAME:-${NAME:-Linux}}")
  fi
  pm=$(detect_linux_pm || true)

  if [[ "${pm}" == "pacman" ]]; then
    if command -v paru >/dev/null 2>&1; then
      aur_hint="paru -S --needed sing-box"
    elif command -v yay >/dev/null 2>&1; then
      aur_hint="yay -S --needed sing-box"
    else
      aur_hint="sudo pacman -S --needed sing-box"
    fi
    echo "Обнаружен дистрибутив ${distro_name} (пакетный менеджер: pacman)."
    if [[ -t 0 ]]; then
      echo "Варианты установки sing-box:"
      echo "  1) Через пакетный менеджер: ${aur_hint}"
      echo "  2) Официальный релиз ${SING_BOX_VERSION} в ${LOCAL_SB_BIN} (с проверкой SHA-256, без sudo)"
      read -r -p "Выберите вариант [1/2, по умолчанию 1]: " choice
      case "${choice:-1}" in
        2) install_official_sing_box ;;
        *) install_via_pm "pacman" || install_official_sing_box ;;
      esac
    else
      echo "Неинтерактивный режим: ставлю официальный sing-box ${SING_BOX_VERSION} в ${LOCAL_SB_BIN} без sudo."
      install_official_sing_box
    fi
  else
    if [[ -n "${pm}" ]]; then
      echo "Обнаружен дистрибутив ${distro_name} (пакетный менеджер: ${pm})."
    fi
    if [[ -t 0 && -n "${pm}" ]]; then
      echo "Варианты установки sing-box:"
      echo "  1) Официальный релиз ${SING_BOX_VERSION} в ${LOCAL_SB_BIN} (с проверкой SHA-256, без sudo) — рекомендуется"
      echo "  2) Через системный пакетный менеджер (${pm}, потребуется sudo)"
      read -r -p "Выберите вариант [1/2, по умолчанию 1]: " choice
      case "${choice:-1}" in
        2) install_via_pm "${pm}" || install_official_sing_box ;;
        *) install_official_sing_box ;;
      esac
    else
      install_official_sing_box
    fi
  fi

  if ! SING_BOX=$(find_sing_box); then
    echo "Ошибка: не удалось найти sing-box после установки." >&2
    exit 1
  fi
}

SYSTEMD_USER_REASON=""

check_systemd_user() {
  SYSTEMD_USER_REASON=""
  if ! command -v systemctl >/dev/null 2>&1; then
    SYSTEMD_USER_REASON="команда systemctl не найдена"
    return 1
  fi
  local missing=()
  if [[ -z "${XDG_RUNTIME_DIR:-}" ]]; then
    missing+=("XDG_RUNTIME_DIR")
  fi
  if [[ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
    missing+=("DBUS_SESSION_BUS_ADDRESS")
  fi
  if [[ ${#missing[@]} -gt 0 ]]; then
    SYSTEMD_USER_REASON="не заданы переменные окружения: ${missing[*]} (часто бывает при запуске через su/sudo)"
    return 1
  fi
  if ! systemctl --user show-environment >/dev/null 2>&1; then
    SYSTEMD_USER_REASON="systemctl --user недоступен для текущей сессии"
    return 1
  fi
  return 0
}

print_systemd_hint() {
  echo "Предупреждение: systemd --user недоступен (${SYSTEMD_USER_REASON}). Использую fallback через PID-файл." >&2
  echo "Подсказка: если вы вошли через su/sudo, откройте прямую пользовательскую сессию (ssh/логин)." >&2
  echo "Для автозапуска и работы user-служб без активной GUI-сессии выполните: sudo loginctl enable-linger \"\$USER\"" >&2
}

generate_config() {
  local udp_link="$1"
  local tcp_link="$2"
  local domains_raw="$3"
  local main_port="$4"
  local ag_port="$5"
  local out_file="$6"

  mkdir -p "${CONFIG_DIR}" "${LOG_DIR}"
  chmod 700 "${CONFIG_DIR}" "${LOG_DIR}"

  HOP_UDP_LINK="${udp_link}" \
  HOP_TCP_LINK="${tcp_link}" \
  HOP_DOMAINS="${domains_raw}" \
  HOP_MAIN_PORT="${main_port}" \
  HOP_AG_PORT="${ag_port}" \
  HOP_OUT_PATH="${out_file}" \
  HOP_LOG_PATH="${LOG_DIR}/sing-box.log" \
  python3 - <<'PYEOF'
import json, os, re, sys, urllib.parse

udp_link = os.environ["HOP_UDP_LINK"].strip()
tcp_link = os.environ["HOP_TCP_LINK"].strip()
domains_raw = os.environ["HOP_DOMAINS"]
try:
    main_port = int(os.environ["HOP_MAIN_PORT"])
    ag_port = int(os.environ["HOP_AG_PORT"])
except ValueError:
    sys.exit("Ошибка: порты должны быть числами от 1024 до 65535.")
out_path = os.environ["HOP_OUT_PATH"]
log_path = os.environ["HOP_LOG_PATH"]

if not (1024 <= main_port <= 65535 and 1024 <= ag_port <= 65535) or main_port == ag_port:
    sys.exit("Ошибка: порты должны быть в диапазоне 1024..65535 и не совпадать.")

if not udp_link and not tcp_link:
    sys.exit("Ошибка: укажите хотя бы одну ссылку (hysteria2://, vless:// или trojan://).")

def parse_transport(first):
    t = first("type")
    if not t or t == "tcp":
        return None
    if t == "ws":
        raw_path = first("path", "/")
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path
        ed = None
        if "?" in raw_path:
            base, qs = raw_path.split("?", 1)
            kept = []
            for pair in qs.split("&"):
                if pair.startswith("ed=") and pair[3:].isdigit() and int(pair[3:]) > 0:
                    ed = int(pair[3:])
                elif pair:
                    kept.append(pair)
            raw_path = f"{base}?{'&'.join(kept)}" if kept else base
        tr = {"type": "ws", "path": raw_path}
        ws_host = first("host")
        if ws_host:
            tr["headers"] = {"Host": ws_host}
        if ed is not None:
            tr["max_early_data"] = ed
            tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
        return tr
    if t == "grpc":
        svc = first("serviceName") or first("service_name")
        if not svc:
            sys.exit("Ошибка: для type=grpc в ссылке не указан serviceName.")
        return {"type": "grpc", "service_name": svc}
    sys.exit(f"Ошибка: не поддерживается type={t} (нужен tcp, ws или grpc).")

def parse_vless(link):
    u = urllib.parse.urlsplit(link)
    uuid = urllib.parse.unquote(u.username or "")
    hex_only = uuid.replace("-", "")
    if len(hex_only) != 32 or not all(c in "0123456789abcdefABCDEF" for c in hex_only):
        sys.exit("Ошибка: в ссылке vless:// нет корректного UUID.")
    host, port = u.hostname, u.port
    if not host or not port:
        sys.exit("Ошибка: в ссылке vless:// нет адреса или порта.")
    q = urllib.parse.parse_qs(u.query, keep_blank_values=False)
    first = lambda k, d=None: q[k][0] if k in q and q[k] else d
    if first("pcs"):
        sys.exit("Ошибка: параметр pcs (закрепление сертификата) не поддерживается sing-box.")
    transport = parse_transport(first)
    sec = first("security")
    sni = first("sni") or host
    fp = first("fp", "chrome")
    insecure = (first("allowInsecure") or first("insecure")) in ("1", "true")
    tls = {"enabled": True, "server_name": sni, "utls": {"enabled": True, "fingerprint": fp}}
    if sec == "reality":
        pbk = first("pbk")
        if not pbk:
            sys.exit("Ошибка: для reality в ссылке нет pbk.")
        r = {"enabled": True, "public_key": pbk}
        sid = first("sid")
        if sid:
            r["short_id"] = sid
        tls["reality"] = r
    elif sec == "tls":
        if insecure:
            tls["insecure"] = True
    else:
        sys.exit(f"Ошибка: не поддерживается security={sec}.")
    ob = {
        "type": "vless",
        "tag": "own",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "tls": tls,
    }
    flow = first("flow")
    if flow and transport is None:
        ob["flow"] = flow
    if transport is not None:
        ob["transport"] = transport
    return ob

def parse_trojan(link):
    u = urllib.parse.urlsplit(link)
    user = urllib.parse.unquote(u.username or "")
    pw = urllib.parse.unquote(u.password or "") if u.password is not None else None
    password = f"{user}:{pw}" if pw is not None else user
    if not password:
        sys.exit("Ошибка: в ссылке trojan:// нет пароля.")
    host, port = u.hostname, (u.port or 443)
    if not host:
        sys.exit("Ошибка: в ссылке trojan:// нет адреса сервера.")
    q = urllib.parse.parse_qs(u.query, keep_blank_values=False)
    first = lambda k, d=None: q[k][0] if k in q and q[k] else d
    transport = parse_transport(first)
    sec = first("security")
    if sec and sec != "tls":
        sys.exit(f"Ошибка: для trojan:// поддерживается только security=tls (получено: {sec}).")
    sni = first("sni") or first("peer") or first("host") or host
    fp = first("fp", "chrome")
    insecure = (first("allowInsecure") or first("insecure")) in ("1", "true")
    tls = {"enabled": True, "server_name": sni, "utls": {"enabled": True, "fingerprint": fp}}
    if insecure:
        tls["insecure"] = True
    ob = {
        "type": "trojan",
        "tag": "own",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": tls,
    }
    if transport is not None:
        ob["transport"] = transport
    return ob

def parse_tcp(link):
    scheme = urllib.parse.urlsplit(link).scheme.lower()
    if scheme == "vless":
        return parse_vless(link)
    if scheme == "trojan":
        return parse_trojan(link)
    sys.exit("Ошибка: TCP-ссылка должна начинаться с vless:// или trojan://")

def parse_hy2(link):
    u = urllib.parse.urlsplit(link)
    if u.scheme.lower() not in ("hysteria2", "hy2"):
        sys.exit("Ошибка: UDP-ссылка должна начинаться с hysteria2:// или hy2://")
    user = urllib.parse.unquote(u.username or "")
    pw = urllib.parse.unquote(u.password or "") if u.password is not None else None
    password = f"{user}:{pw}" if pw is not None else user
    if not password:
        sys.exit("Ошибка: в ссылке hysteria2:// нет пароля.")
    host, port = u.hostname, (u.port or 443)
    if not host:
        sys.exit("Ошибка: в ссылке hysteria2:// нет адреса сервера.")
    q = urllib.parse.parse_qs(u.query, keep_blank_values=False)
    first = lambda k, d=None: q[k][0] if k in q and q[k] else d
    sni = first("sni")
    if not sni:
        sys.exit("Ошибка: в ссылке hysteria2:// нет sni.")
    tls = {"enabled": True, "server_name": sni, "alpn": ["h3"]}
    pubkeys = []
    for raw in q.get("pubkey-sha256", []):
        for part in raw.split(","):
            p = part.strip().replace(" ", "+")
            if p:
                pubkeys.append(p)
    if q.get("pinSHA256"):
        sys.exit("Ошибка: pinSHA256 не поддерживается sing-box; используйте pubkey-sha256 (как выдаёт setup-vps.sh).")
    insecure = first("insecure") in ("1", "true")
    if pubkeys:
        tls["certificate_public_key_sha256"] = pubkeys
    elif insecure:
        tls["insecure"] = True
    ob = {
        "type": "hysteria2",
        "tag": "own-udp",
        "server": host,
        "server_port": port,
        "password": password,
        "tls": tls,
    }
    obfs = first("obfs")
    if obfs == "salamander":
        opw = first("obfs-password")
        if not opw:
            sys.exit("Ошибка: для obfs=salamander нет obfs-password.")
        ob["obfs"] = {"type": "salamander", "password": opw}
    elif obfs:
        sys.exit(f"Ошибка: не поддерживается obfs={obfs}.")
    return ob

def clean_domains(raw):
    out, seen = [], set()
    for part in re.split(r"[\s,;]+", raw.strip()):
        if not part:
            continue
        s = part.lower()
        for pref in ("https://", "http://"):
            if s.startswith(pref):
                s = s[len(pref):]
        s = s.split("/", 1)[0]
        if "@" in s:
            sys.exit(f"Ошибка: некорректный домен «{part}».")
        s = s.split(":", 1)[0].lstrip("*.").strip(".")
        if not s or "." not in s or not re.fullmatch(r"[a-z0-9.-]{1,253}", s):
            sys.exit(f"Ошибка: некорректный домен «{part}».")
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out

outbounds = []
exit_tags = []
if udp_link:
    outbounds.append(parse_hy2(udp_link))
    exit_tags.append("own-udp")
if tcp_link:
    outbounds.append(parse_tcp(tcp_link))
    exit_tags.append("own")

if len(exit_tags) > 1:
    outbounds.append({
        "type": "urltest",
        "tag": "ai-exit",
        "outbounds": exit_tags,
        "url": "https://www.gstatic.com/generate_204",
        "interval": "1m",
        "tolerance": 150,
    })
    ai_outbound = "ai-exit"
else:
    ai_outbound = exit_tags[0]

outbounds.append({"type": "direct", "tag": "direct"})

anthropic = ["anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "clau.de", "claude.site"]
openai = ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"]
ag_suffixes = ["antigravity.google", "antigravity.google.com", "googleapis.com"]
ag_direct_googleapis = [
    "android.googleapis.com",
    "clientservices.googleapis.com",
    "content-autofill.googleapis.com",
    "content.googleapis.com",
    "docs.googleapis.com",
    "drive.googleapis.com",
    "fcm.googleapis.com",
    "firebaseinstallations.googleapis.com",
    "firebaseremoteconfig.googleapis.com",
    "fonts.googleapis.com",
    "maps.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "photoslibrary.googleapis.com",
    "places.googleapis.com",
    "play.googleapis.com",
    "routes.googleapis.com",
    "safebrowsing.googleapis.com",
    "sheets.googleapis.com",
    "slides.googleapis.com",
    "storage.googleapis.com",
    "translate.googleapis.com",
    "translation.googleapis.com",
    "update.googleapis.com",
    "upload.googleapis.com",
    "www.googleapis.com",
    "youtube.googleapis.com",
    "youtubei.googleapis.com",
]
ag_api = [
    "aicode.googleapis.com",
    "autopush-cloudcode-pa.sandbox.googleapis.com",
    "businessaicode.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "generativelanguage.googleapis.com",
    "jetski-webchannel.googleapis.com",
]
google_account_hosts = [
    "accounts.google.com",
    "myaccount.google.com",
    "auth.cloud.google",
    "oauth2.googleapis.com",
    "oauth2.mtls.googleapis.com",
    "openidconnect.googleapis.com",
    "accounts.youtube.com",
    "accounts.blogger.com",
]
ag_google_suffixes = [
    "1e100.net", "android.com", "chrome.com", "chromium.org", "deps.dev",
    "doubleclick.net", "firebasedatabase.app", "firebaseio.com", "g.co", "gcr.io",
    "ggpht.com", "gmail.com", "goog", "google", "google-analytics.com",
    "google.com", "google.dev", "googleadservices.com", "googleapis.com",
    "googleblog.com", "googlecloud.com", "googlehosted.com", "googlemail.com",
    "googleplex.com", "googlesource.com", "googlesyndication.com",
    "googletagmanager.com", "googleusercontent.com", "googlevideo.com",
    "gstatic.com", "gvt1.com", "gvt2.com", "gvt3.com", "gvt6.com", "pkg.dev",
    "recaptcha.net", "withgoogle.com", "youtu.be", "youtube-nocookie.com",
    "youtube.com", "ytimg.com",
]
ag_google_regional = (
    "ad ae al am as at az ba be bf bg bi bj bs bt by ca cat cd cf cg ch ci cl cm cn co.ao "
    "co.bw co.ck co.cr co.id co.il co.in co.jp co.ke co.kr co.ls co.ma co.mz co.nz co.th "
    "co.tz co.ug co.uk co.uz co.ve co.vi co.za co.zm co.zw com.af com.ag com.ar com.au "
    "com.bd com.bh com.bn com.bo com.br com.bz com.co com.cu com.cy com.do com.ec com.eg "
    "com.et com.fj com.gh com.gi com.gt com.hk com.jm com.kh com.kw com.lb com.ly com.mm "
    "com.mt com.mx com.my com.na com.ng com.ni com.np com.om com.pa com.pe com.pg com.ph "
    "com.pk com.pr com.py com.qa com.sa com.sb com.sg com.sl com.sv com.tj com.tr com.tw "
    "com.ua com.uy com.vc com.vn cv cz de dj dk dm dz ee es fi fm fr ga ge gg gl gm gr gy "
    "hn hr ht hu ie im iq is it je jo kg ki kz la li lk lt lu lv md me mg mk ml mn mu mv mw "
    "ne nl no nr nu pl pn ps pt ro rs ru rw sc se sh si sk sm sn so sr st td tg tl tm tn to "
    "tt vu ws"
)
ag_google_domains = [
    "antigravity-auto-updater-insider-974169037036.us-central1.run.app",
    "antigravity-cli-auto-updater-974169037036.us-central1.run.app",
    "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
    "antigravity-ide-auto-updater-974169037036.us-central1.run.app",
    "gemini-api-docs-mcp.dev",
    "ohttp-relay-safebrowsing-chrome.google.fastly-edge.com",
]
def with_abs(items):
    out = []
    for x in items:
        out.append(f"{x}.")
        out.append(x)
    return out

regional_tlds = ag_google_regional.split()
ag_all_suffixes = with_abs(
    ag_google_suffixes + [f"google.{t}" for t in regional_tlds]
)
ag_all_domains = with_abs(ag_google_domains + google_account_hosts)
ag_exact_hosts = with_abs(
    sorted(set(ag_api + google_account_hosts + [f"accounts.google.{t}" for t in regional_tlds]))
)
custom = clean_domains(domains_raw)

rules = [
    {"action": "sniff"},
    {"domain_suffix": with_abs(ag_direct_googleapis), "outbound": "direct"},
    {
        "inbound": "antigravity-client",
        "domain": ag_all_domains,
        "domain_suffix": ag_all_suffixes,
        "outbound": ai_outbound,
    },
    {"inbound": "antigravity-client", "outbound": "direct"},
    {"domain_suffix": anthropic, "outbound": ai_outbound},
    {"domain_suffix": openai, "outbound": ai_outbound},
    {"domain": ag_exact_hosts, "domain_suffix": with_abs(ag_suffixes), "outbound": ai_outbound},
]
if custom:
    rules.append({"domain_suffix": custom, "outbound": ai_outbound})

cfg = {
    "log": {"level": "info", "output": log_path, "timestamp": True},
    "dns": {
        "servers": [{"type": "local", "tag": "local"}],
        "final": "local",
    },
    "inbounds": [
        {"type": "mixed", "tag": "main", "listen": "127.0.0.1", "listen_port": main_port},
        {"type": "mixed", "tag": "antigravity-client", "listen": "127.0.0.1", "listen_port": ag_port},
    ],
    "outbounds": outbounds,
    "route": {
        "rules": rules,
        "final": "direct",
        "default_domain_resolver": "local",
    },
}

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")
PYEOF
  chmod 600 "${out_file}"
}

pid_is_running() {
  local pid
  [[ -f "${PID_FILE}" ]] || return 1
  pid=$(tr -d '[:space:]' < "${PID_FILE}" 2>/dev/null || true)
  [[ "${pid}" =~ ^[0-9]+$ ]] || return 1
  kill -0 "${pid}" 2>/dev/null
}

start_pid_fallback() {
  local sb="$1" pid
  stop_pid_fallback
  mkdir -p "${CONFIG_DIR}" "${LOG_DIR}"
  if command -v setsid >/dev/null 2>&1; then
    setsid "${sb}" run -c "${CONFIG_FILE}" >> "${LOG_DIR}/sing-box.stderr.log" 2>&1 < /dev/null &
  else
    nohup "${sb}" run -c "${CONFIG_FILE}" >> "${LOG_DIR}/sing-box.stderr.log" 2>&1 < /dev/null &
  fi
  pid=$!
  printf '%s\n' "${pid}" > "${PID_FILE}"
  chmod 600 "${PID_FILE}"
  sleep 0.3
  if ! kill -0 "${pid}" 2>/dev/null; then
    rm -f "${PID_FILE}"
    echo "Ошибка: фоновый процесс sing-box завершился сразу после запуска (см. ${LOG_DIR}/sing-box.stderr.log)." >&2
    return 1
  fi
}

stop_pid_fallback() {
  local pid i=0
  [[ -f "${PID_FILE}" ]] || return 0
  pid=$(tr -d '[:space:]' < "${PID_FILE}" 2>/dev/null || true)
  if [[ "${pid}" =~ ^[0-9]+$ ]] && kill -0 "${pid}" 2>/dev/null; then
    kill "${pid}" 2>/dev/null || true
    while kill -0 "${pid}" 2>/dev/null && [[ $i -lt 20 ]]; do
      sleep 0.1
      i=$((i + 1))
    done
    if kill -0 "${pid}" 2>/dev/null; then
      kill -9 "${pid}" 2>/dev/null || true
    fi
  fi
  rm -f "${PID_FILE}"
}

install_service() {
  local sb="$1"
  if [[ "${OS_NAME}" == "Darwin" ]]; then
    mkdir -p "${HOME}/Library/LaunchAgents"
    HOP_SB="${sb}" HOP_CFG="${CONFIG_FILE}" HOP_ERR="${LOG_DIR}/sing-box.stderr.log" HOP_PLIST="${MAC_PLIST}" \
    python3 - <<'PYEOF'
import os, plistlib
data = {
    "Label": "com.hop.proxy",
    "ProgramArguments": [os.environ["HOP_SB"], "run", "-c", os.environ["HOP_CFG"]],
    "RunAtLoad": True,
    "KeepAlive": True,
    "StandardErrorPath": os.environ["HOP_ERR"],
}
with open(os.environ["HOP_PLIST"], "wb") as f:
    plistlib.dump(data, f)
PYEOF
    launchctl bootout "gui/$(id -u)" "${MAC_PLIST}" >/dev/null 2>&1 || true
    launchctl bootstrap "gui/$(id -u)" "${MAC_PLIST}"
  else
    if check_systemd_user; then
      stop_pid_fallback
      mkdir -p "${HOME}/.config/systemd/user"
      local sb_q cfg_q
      sb_q=$(printf '%s' "${sb}" | sed 's/\\/\\\\/g; s/"/\\"/g')
      cfg_q=$(printf '%s' "${CONFIG_FILE}" | sed 's/\\/\\\\/g; s/"/\\"/g')
      cat > "${LINUX_UNIT}" <<EOF
[Unit]
Description=Hop AI Proxy (sing-box)
After=network-online.target

[Service]
ExecStart="${sb_q}" run -c "${cfg_q}"
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF
      systemctl --user daemon-reload
      systemctl --user enable --now hop.service
      systemctl --user restart hop.service
    else
      print_systemd_hint
      start_pid_fallback "${sb}"
    fi
  fi
}

cmd_setup() {
  local udp="" tcp="" domains="" main_port=1400 ag_port=1414 no_service=0
  local had_args=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --udp)        udp="$2"; had_args=1; shift 2 ;;
      --tcp)        tcp="$2"; had_args=1; shift 2 ;;
      --domains)    domains="$2"; shift 2 ;;
      --port)       main_port="$2"; shift 2 ;;
      --ag-port)    ag_port="$2"; shift 2 ;;
      --no-service) no_service=1; shift ;;
      --help|-h)    usage; exit 0 ;;
      *)            echo "Неизвестный параметр: $1" >&2; exit 1 ;;
    esac
  done

  if [[ "${had_args}" -eq 0 ]]; then
    echo "=== Настройка Hop (macOS / Linux) ==="
    read -r -s -p "1) UDP-сервер — рекомендуется (hysteria2://..., ввод скрыт, Enter чтобы пропустить): " udp
    echo ""
    read -r -s -p "2) TCP-сервер — запасной (vless:// или trojan://, ввод скрыт, Enter чтобы пропустить): " tcp
    echo ""
    read -r -p "3) Свои домены через запятую (Enter чтобы пропустить): " domains
  fi

  ensure_sing_box
  local tmp_cfg="${CONFIG_FILE}.new"
  echo "==> Генерирую и проверяю конфиг..."
  generate_config "${udp}" "${tcp}" "${domains}" "${main_port}" "${ag_port}" "${tmp_cfg}"

  if ! "${SING_BOX}" check -c "${tmp_cfg}"; then
    rm -f "${tmp_cfg}"
    echo "Ошибка: sing-box отклонил конфиг, прежние настройки сохранены." >&2
    exit 1
  fi
  mv -f "${tmp_cfg}" "${CONFIG_FILE}"
  chmod 600 "${CONFIG_FILE}"
  cat > "${META_FILE}" <<EOF
MAIN_PORT=${main_port}
AG_PORT=${ag_port}
EOF
  chmod 600 "${META_FILE}"

  if [[ "${no_service}" -eq 0 ]]; then
    echo "==> Запускаю фоновую службу Hop..."
    install_service "${SING_BOX}"
    sleep 1
    cmd_status || true
  fi

  echo ""
  echo "Адреса локальных прокси:"
  echo "  Основной:    http://127.0.0.1:${main_port}   (скопировать: bash $0 copy)"
  echo "  Antigravity: http://127.0.0.1:${ag_port}   (скопировать: bash $0 copy ag)"
  echo ""
  echo "Готово! Для запуска Claude Code / Codex CLI через Hop:"
  echo "  HTTP_PROXY=\"http://127.0.0.1:${main_port}\" HTTPS_PROXY=\"http://127.0.0.1:${main_port}\" claude"
  echo ""
  echo "Для запуска Google Antigravity:"
  echo "  bash $0 antigravity          # IDE"
  echo "  bash $0 antigravity --cli    # CLI (agy)"
}

probe_url() {
  local port="$1" url="$2"
  local out code sec ms rc=0
  out=$(LC_ALL=C curl -s -m 10 --noproxy '' -x "http://127.0.0.1:${port}" -o /dev/null -w "%{http_code} %{time_total}" "${url}" 2>/dev/null) || rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    echo "✗ нет связи"
    return 0
  fi
  read -r code sec <<< "${out}"
  code="${code:-000}"
  ms=$(LC_ALL=C awk -v t="${sec:-0}" 'BEGIN { printf "%d", int(t * 1000 + 0.5) }')
  case "${code}" in
    200|400|401|404|405) echo "✓ ${ms} мс (${code})" ;;
    403)                 echo "✗ отказ (403)" ;;
    000)                 echo "✗ нет связи" ;;
    *)                   echo "✗ ошибка (${code})" ;;
  esac
}

cmd_status() {
  load_meta
  if [[ "${OS_NAME}" == "Darwin" ]]; then
    if launchctl list com.hop.proxy >/dev/null 2>&1; then
      echo "Служба Hop (launchd): запущена"
    else
      echo "Служба Hop (launchd): не запущена"
    fi
  else
    if check_systemd_user; then
      if systemctl --user is-active --quiet hop.service 2>/dev/null; then
        echo "Служба Hop (systemd --user): запущена"
      elif pid_is_running; then
        echo "Служба Hop (PID $(cat "${PID_FILE}")): запущена"
      else
        echo "Служба Hop (systemd --user): не запущена"
      fi
    elif pid_is_running; then
      echo "Служба Hop (PID $(cat "${PID_FILE}"), без systemd --user): запущена"
    else
      echo "Служба Hop (fallback PID): не запущена (${SYSTEMD_USER_REASON})"
    fi
  fi
  echo "Основной прокси: http://127.0.0.1:${MAIN_PORT}"
  echo "Antigravity:     http://127.0.0.1:${AG_PORT}"
  echo "Скопировать:     bash $0 copy [main|ag]"
  echo "Anthropic:   $(probe_url "${MAIN_PORT}" "https://api.anthropic.com/v1/messages")"
  echo "OpenAI:      $(probe_url "${MAIN_PORT}" "https://api.openai.com/v1/models")"
  echo "Antigravity: $(probe_url "${MAIN_PORT}" "https://cloudcode-pa.googleapis.com/")"
}

cmd_service() {
  local action="$1"
  if [[ "${OS_NAME}" == "Darwin" ]]; then
    case "${action}" in
      start)   launchctl bootstrap "gui/$(id -u)" "${MAC_PLIST}" ;;
      stop)    launchctl bootout "gui/$(id -u)" "${MAC_PLIST}" || true ;;
      restart) launchctl bootout "gui/$(id -u)" "${MAC_PLIST}" >/dev/null 2>&1 || true; launchctl bootstrap "gui/$(id -u)" "${MAC_PLIST}" ;;
    esac
  else
    if check_systemd_user; then
      stop_pid_fallback
      systemctl --user "${action}" hop.service
    else
      print_systemd_hint
      case "${action}" in
        start)
          if [[ ! -f "${CONFIG_FILE}" ]]; then
            echo "Конфиг ${CONFIG_FILE} не найден. Сначала выполните: bash $0 setup" >&2
            exit 1
          fi
          ensure_sing_box
          start_pid_fallback "${SING_BOX}"
          ;;
        stop)
          stop_pid_fallback
          ;;
        restart)
          if [[ ! -f "${CONFIG_FILE}" ]]; then
            echo "Конфиг ${CONFIG_FILE} не найден. Сначала выполните: bash $0 setup" >&2
            exit 1
          fi
          ensure_sing_box
          start_pid_fallback "${SING_BOX}"
          ;;
      esac
    fi
  fi
  echo "Готово: ${action}"
}

cmd_copy() {
  load_meta
  local target="${1:-main}" url
  case "${target}" in
    main) url="http://127.0.0.1:${MAIN_PORT}" ;;
    ag)   url="http://127.0.0.1:${AG_PORT}" ;;
    -h|--help) usage; return 0 ;;
    *)    echo "Неизвестная цель для copy: ${target} (ожидалось main или ag)" >&2; exit 1 ;;
  esac

  if [[ "${OS_NAME}" == "Darwin" ]] && command -v pbcopy >/dev/null 2>&1; then
    printf '%s' "${url}" | pbcopy
    echo "Скопировано (pbcopy): ${url}"
    return 0
  fi
  if [[ -n "${WAYLAND_DISPLAY:-}" ]] && command -v wl-copy >/dev/null 2>&1; then
    printf '%s' "${url}" | wl-copy
    echo "Скопировано (wl-copy): ${url}"
    return 0
  fi
  if [[ -n "${DISPLAY:-}" ]] && command -v xclip >/dev/null 2>&1; then
    printf '%s' "${url}" | xclip -selection clipboard
    echo "Скопировано (xclip): ${url}"
    return 0
  fi
  if [[ -n "${DISPLAY:-}" ]] && command -v xsel >/dev/null 2>&1; then
    printf '%s' "${url}" | xsel --clipboard --input
    echo "Скопировано (xsel): ${url}"
    return 0
  fi

  echo "Адрес: ${url}"
  echo "Подсказка: установите wl-copy (Wayland) или xclip/xsel (X11) для автоматического копирования в буфер."
}

cmd_antigravity() {
  load_meta
  local cli=0
  if [[ "${1:-}" == "--cli" ]]; then
    cli=1
    shift
  fi
  local proxy="http://127.0.0.1:${AG_PORT}"
  if ! (echo >/dev/tcp/127.0.0.1/"${AG_PORT}") 2>/dev/null; then
    echo "Порт ${AG_PORT} не отвечает. Сначала выполните: bash $0 setup (или start)." >&2
    exit 1
  fi
  if [[ "${cli}" -eq 1 ]]; then
    HTTP_PROXY="${proxy}" HTTPS_PROXY="${proxy}" NO_PROXY="localhost,127.0.0.1,::1" exec agy "$@"
  elif [[ "${OS_NAME}" == "Darwin" ]]; then
    HTTP_PROXY="${proxy}" HTTPS_PROXY="${proxy}" NO_PROXY="localhost,127.0.0.1,::1" \
      open -a "Antigravity IDE" --args "--proxy-server=${proxy}" "$@"
  else
    HTTP_PROXY="${proxy}" HTTPS_PROXY="${proxy}" NO_PROXY="localhost,127.0.0.1,::1" \
      exec antigravity-ide "--proxy-server=${proxy}" "$@"
  fi
}

cmd_logs() {
  if [[ -f "${LOG_DIR}/sing-box.log" ]]; then
    tail -n 40 "${LOG_DIR}/sing-box.log"
  else
    echo "Журнал пока не создан (${LOG_DIR}/sing-box.log)."
  fi
}

cmd_uninstall() {
  if [[ "${OS_NAME}" == "Darwin" ]]; then
    launchctl bootout "gui/$(id -u)" "${MAC_PLIST}" >/dev/null 2>&1 || true
    rm -f "${MAC_PLIST}"
  else
    stop_pid_fallback
    if check_systemd_user; then
      systemctl --user disable --now hop.service >/dev/null 2>&1 || true
      rm -f "${LINUX_UNIT}"
      systemctl --user daemon-reload >/dev/null 2>&1 || true
    else
      rm -f "${LINUX_UNIT}"
    fi
  fi
  rm -rf "${CONFIG_DIR}"
  echo "Служба и конфиги Hop удалены."
}

case "${1:-}" in
  setup)               shift; cmd_setup "$@" ;;
  status)              cmd_status ;;
  start|stop|restart)  cmd_service "$1" ;;
  copy)                shift; cmd_copy "$@" ;;
  antigravity)         shift; cmd_antigravity "$@" ;;
  logs)                cmd_logs ;;
  uninstall)           cmd_uninstall ;;
  --help|-h|"")        usage ;;
  *)                   echo "Неизвестная команда: $1" >&2; usage; exit 1 ;;
esac
