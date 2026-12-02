#!/usr/bin/env bash
# Hop CLI для macOS и Linux:
#   Настраивает локальный sing-box с теми же портами и правилами, что и Hop для Windows:
#     - 127.0.0.1:1400 — основной прокси (Claude, OpenAI, Antigravity + ваши домены; остальное direct)
#     - 127.0.0.1:1414 — отдельный порт для Google Antigravity (включая общие хосты Google)
#     - Автопереключение между UDP (Hysteria2) и TCP (VLESS TCP/WS/gRPC или Trojan)
#     - Фоновая пользовательская служба: launchd на macOS, systemd --user на Linux (без sudo)

set -euo pipefail
umask 077

CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/hop"
CONFIG_FILE="${CONFIG_DIR}/sing-box.json"
META_FILE="${CONFIG_DIR}/meta.env"
LOG_DIR="${CONFIG_DIR}/logs"
MAC_PLIST="${HOME}/Library/LaunchAgents/com.hop.proxy.plist"
LINUX_UNIT="${HOME}/.config/systemd/user/hop.service"

OS_NAME=$(uname -s)

usage() {
  cat <<'EOF'
Hop для macOS и Linux

Использование:
  bash hop-unix.sh setup [опции]      Настроить серверы, конфиг и запустить фоновую службу
  bash hop-unix.sh status             Проверить статус службы и доступ к Anthropic / OpenAI / Antigravity
  bash hop-unix.sh start|stop|restart Управление фоновой службой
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
  for p in /opt/homebrew/bin/sing-box /usr/local/bin/sing-box /usr/bin/sing-box; do
    if [[ -x "${p}" ]]; then
      echo "${p}"
      return 0
    fi
  done
  return 1
}

ensure_sing_box() {
  if SING_BOX=$(find_sing_box); then
    return 0
  fi
  echo "sing-box не найден."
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
  else
    echo "Установите sing-box (https://sing-box.sagernet.org/installation/package-manager/) и повторите запуск." >&2
    exit 1
  fi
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
ag_suffixes = ["antigravity.google", "antigravity.google.com"]
ag_api = [
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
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

ag_all_suffixes = with_abs(
    ag_google_suffixes + [f"google.{t}" for t in ag_google_regional.split()]
)
ag_all_domains = with_abs(ag_google_domains)
custom = clean_domains(domains_raw)

rules = [
    {"action": "sniff"},
    {
        "inbound": "antigravity-client",
        "domain": ag_all_domains,
        "domain_suffix": ag_all_suffixes,
        "outbound": ai_outbound,
    },
    {"inbound": "antigravity-client", "outbound": "direct"},
    {"domain_suffix": anthropic + openai, "outbound": ai_outbound},
    {"domain": ag_api, "domain_suffix": ag_suffixes, "outbound": ai_outbound},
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
    if systemctl --user is-active --quiet hop.service 2>/dev/null; then
      echo "Служба Hop (systemd --user): запущена"
    else
      echo "Служба Hop (systemd --user): не запущена"
    fi
  fi
  echo "Порты: основной 127.0.0.1:${MAIN_PORT}, Antigravity 127.0.0.1:${AG_PORT}"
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
    systemctl --user "${action}" hop.service
  fi
  echo "Готово: ${action}"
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
    systemctl --user disable --now hop.service >/dev/null 2>&1 || true
    rm -f "${LINUX_UNIT}"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  rm -rf "${CONFIG_DIR}"
  echo "Служба и конфиги Hop удалены."
}

case "${1:-}" in
  setup)               shift; cmd_setup "$@" ;;
  status)              cmd_status ;;
  start|stop|restart)  cmd_service "$1" ;;
  antigravity)         shift; cmd_antigravity "$@" ;;
  logs)                cmd_logs ;;
  uninstall)           cmd_uninstall ;;
  --help|-h|"")        usage ;;
  *)                   echo "Неизвестная команда: $1" >&2; usage; exit 1 ;;
esac
