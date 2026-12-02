#!/usr/bin/env bash
# Автоматическая настройка VPS (Ubuntu / Debian) для Hop:
#   - обычный режим (западный выходной VPS): проверка Anthropic/OpenAI, sing-box,
#     входы Hysteria2 (UDP, рекомендуется) и VLESS Reality (TCP, запасной)
#   - режим ретранслятора (--relay-to - или --relay-to '<ссылка>', для российского VPS):
#     принимает Hysteria2 (UDP) + VLESS Reality (TCP) и пересылает весь трафик на западный VPS
#   - атомарная проверка конфига до замены рабочих файлов, запуск systemd, открытие портов в ufw
#   - сохранение готовых ссылок в /root/hop-links.txt (права 600)

set -euo pipefail
umask 077

VLESS_PORT=443
HY2_PORT=8443
ENABLE_HY2=1
SNI="www.microsoft.com"
HY2_SNI="www.bing.com"
SERVER_NAME="MyVPS"
SERVER_IP=""
RELAY_TO=""
ASSUME_YES=0

usage() {
  cat <<'EOF'
Использование: sudo bash setup-vps.sh [опции]

Опции:
  --relay-to LINK|-   Режим входного сервера (например, РФ VPS): пересылать трафик
                      на западный VPS по его ссылке hysteria2://, vless:// (TCP/WS/gRPC)
                      или trojan://.
                      Передайте «-», чтобы ввести ссылку скрыто (не попадёт в историю).
  --hy2-port PORT     Порт Hysteria2 UDP (по умолчанию: 8443)
  --vless-port PORT   Порт VLESS Reality TCP (по умолчанию: 443)
  --no-hy2            Поднять только VLESS Reality (без UDP)
  --sni DOMAIN        SNI для VLESS Reality (по умолчанию: www.microsoft.com)
  --hy2-sni DOMAIN    SNI для Hysteria2 (по умолчанию: www.bing.com)
  --name NAME         Название сервера в ссылке #NAME (по умолчанию: MyVPS)
  --ip IP             Внешний IPv4 сервера (если не указан — определится сам)
  --yes, -y           Не задавать интерактивных вопросов
  --help, -h          Показать эту справку
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --relay-to)   RELAY_TO="$2"; shift 2 ;;
    --vless-port) VLESS_PORT="$2"; shift 2 ;;
    --hy2-port)   HY2_PORT="$2"; shift 2 ;;
    --no-hy2)     ENABLE_HY2=0; shift ;;
    --sni)        SNI="$2"; shift 2 ;;
    --hy2-sni)    HY2_SNI="$2"; shift 2 ;;
    --name)       SERVER_NAME="$2"; shift 2 ;;
    --ip)         SERVER_IP="$2"; shift 2 ;;
    --yes|-y)     ASSUME_YES=1; shift ;;
    --help|-h)    usage; exit 0 ;;
    *)            echo "Неизвестный параметр: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Ошибка: запустите скрипт с правами root (sudo bash $0)." >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "Ошибка: скрипт рассчитан на Ubuntu / Debian (не найден apt-get)." >&2
  exit 1
fi

validate_port() {
  local label="$1" p="$2"
  if [[ ! "${p}" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
    echo "Ошибка: ${label} должен быть числом от 1 до 65535 (получено: ${p})." >&2
    exit 1
  fi
}

validate_host() {
  local label="$1" h="$2"
  if [[ ! "${h}" =~ ^[A-Za-z0-9.-]+$ ]] || [[ "${h}" != *.* ]]; then
    echo "Ошибка: некорректный ${label}: ${h}" >&2
    exit 1
  fi
}

validate_port "--vless-port" "${VLESS_PORT}"
validate_port "--hy2-port" "${HY2_PORT}"
validate_host "--sni" "${SNI}"
validate_host "--hy2-sni" "${HY2_SNI}"

if [[ "${RELAY_TO}" == "-" ]]; then
  if [[ -t 0 ]]; then
    read -r -s -p "Вставьте ссылку западного VPS (hysteria2://, vless:// или trojan://) и нажмите Enter: " RELAY_TO
    echo ""
  else
    IFS= read -r RELAY_TO || true
  fi
  if [[ -z "${RELAY_TO}" ]]; then
    echo "Ошибка: пустая ссылка для --relay-to." >&2
    exit 1
  fi
fi

echo "==> 1/6. Устанавливаю базовые утилиты (curl, openssl, ca-certificates, python3)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl openssl ca-certificates python3 >/dev/null

http_code() {
  local code
  code=$(curl -s -m 10 -o /dev/null -w "%{http_code}" "$1" 2>/dev/null || true)
  echo "${code:-000}"
}

if [[ -n "${RELAY_TO}" ]]; then
  echo "==> 2/6. Режим ретранслятора (--relay-to): ссылка выходного сервера будет проверена при сборке конфига."
else
  echo "==> 2/6. Проверяю HTTP-доступность Anthropic и OpenAI с IP этого сервера..."
  ANTHROPIC_CODE=$(http_code "https://api.anthropic.com/v1/messages")
  OPENAI_CODE=$(http_code "https://api.openai.com/v1/models")
  echo "    Anthropic HTTP: ${ANTHROPIC_CODE}"
  echo "    OpenAI HTTP:    ${OPENAI_CODE}"

  if [[ "${ANTHROPIC_CODE}" == "403" || "${OPENAI_CODE}" == "403" ]]; then
    echo "Внимание: один из сервисов вернул 403 (возможно, IP или страна сервера ограничены)."
    if [[ "${ASSUME_YES}" -eq 0 ]]; then
      read -r -p "Всё равно продолжить настройку? [y/N]: " ans
      if [[ ! "${ans}" =~ ^[YyДд]$ ]]; then
        echo "Остановлено. Попробуйте VPS в другой стране или у другого провайдера."
        exit 1
      fi
    fi
  fi
fi

if [[ -z "${SERVER_IP}" ]]; then
  SERVER_IP=$(curl -4 -fsSL --max-time 10 https://api.ipify.org 2>/dev/null || curl -4 -fsSL --max-time 10 https://ifconfig.me 2>/dev/null || true)
fi
if [[ -z "${SERVER_IP}" ]]; then
  echo "Ошибка: не удалось определить внешний IPv4. Передайте его вручную через --ip ВАШ_IP." >&2
  exit 1
fi
echo "    Внешний адрес сервера: ${SERVER_IP}"

if command -v ss >/dev/null 2>&1; then
  if ss -tlnH "sport = :${VLESS_PORT}" | grep -q .; then
    if ! systemctl is-active --quiet sing-box 2>/dev/null; then
      echo "Внимание: порт TCP ${VLESS_PORT} уже занят другим процессом:"
      ss -tlnp "sport = :${VLESS_PORT}" || true
      echo "Выберите свободный порт через --vless-port ДРУГОЙ_ПОРТ." >&2
      exit 1
    fi
  fi
fi

echo "==> 3/6. Проверяю и устанавливаю sing-box..."
if ! command -v sing-box >/dev/null 2>&1; then
  bash <(curl -fsSL https://sing-box.app/install.sh)
fi
sing-box version | head -n 1

echo "==> 4/6. Генерирую ключи и проверяю новый конфиг до замены рабочих файлов..."
mkdir -p /etc/sing-box
chmod 700 /etc/sing-box

STAGE_DIR=$(mktemp -d /etc/sing-box/.hop-stage.XXXXXX)
cleanup_stage() {
  rm -rf "${STAGE_DIR}"
}
trap cleanup_stage EXIT

UUID=$(sing-box generate uuid)
KEYS=$(sing-box generate reality-keypair)
PRIV=$(echo "${KEYS}" | awk '/PrivateKey:/ {print $2}')
PUB=$(echo "${KEYS}"  | awk '/PublicKey:/  {print $2}')
SID=$(sing-box generate rand --hex 8)

HY2_PASS=""
OBFS_PASS=""
PUB_SHA=""
if [[ "${ENABLE_HY2}" -eq 1 ]]; then
  HY2_PASS=$(sing-box generate rand --hex 16)
  OBFS_PASS=$(sing-box generate rand --hex 12)
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${STAGE_DIR}/hy2.key" -out "${STAGE_DIR}/hy2.crt" \
    -days 3650 -nodes -subj "/CN=${HY2_SNI}" >/dev/null 2>&1
  chmod 600 "${STAGE_DIR}/hy2.key"
  chmod 644 "${STAGE_DIR}/hy2.crt"

  PUB_SHA=$(openssl x509 -in "${STAGE_DIR}/hy2.crt" -pubkey -noout \
    | openssl pkey -pubin -outform der \
    | openssl dgst -sha256 -binary \
    | base64 -w0)
fi

export HOP_RELAY_TO="${RELAY_TO}"
export HOP_VLESS_PORT="${VLESS_PORT}"
export HOP_HY2_PORT="${HY2_PORT}"
export HOP_ENABLE_HY2="${ENABLE_HY2}"
export HOP_SNI="${SNI}"
export HOP_HY2_SNI="${HY2_SNI}"
export HOP_UUID="${UUID}"
export HOP_PRIV="${PRIV}"
export HOP_PUB="${PUB}"
export HOP_SID="${SID}"
export HOP_HY2_PASS="${HY2_PASS}"
export HOP_OBFS_PASS="${OBFS_PASS}"
export HOP_PUB_SHA="${PUB_SHA}"
export HOP_SERVER_IP="${SERVER_IP}"
export HOP_SERVER_NAME="${SERVER_NAME}"
export HOP_STAGE_DIR="${STAGE_DIR}"

python3 - <<'PYEOF'
import json, os, re, sys, urllib.parse

relay_to = os.environ.get("HOP_RELAY_TO", "").strip()
vless_port = int(os.environ["HOP_VLESS_PORT"])
hy2_port = int(os.environ["HOP_HY2_PORT"])
enable_hy2 = os.environ["HOP_ENABLE_HY2"] == "1"
sni = os.environ["HOP_SNI"]
hy2_sni = os.environ["HOP_HY2_SNI"]
uuid = os.environ["HOP_UUID"]
priv = os.environ["HOP_PRIV"]
pub = os.environ["HOP_PUB"]
sid = os.environ["HOP_SID"]
hy2_pass = os.environ["HOP_HY2_PASS"]
obfs_pass = os.environ["HOP_OBFS_PASS"]
pub_sha = os.environ["HOP_PUB_SHA"]
server_ip = os.environ["HOP_SERVER_IP"]
server_name = os.environ["HOP_SERVER_NAME"]
stage_dir = os.environ["HOP_STAGE_DIR"]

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
    sys.exit(f"Ошибка: --relay-to не поддерживает type={t} (нужен tcp, ws или grpc).")

def parse_relay(link):
    u = urllib.parse.urlsplit(link)
    scheme = u.scheme.lower()
    q = urllib.parse.parse_qs(u.query, keep_blank_values=False)
    first = lambda k, d=None: q[k][0] if k in q and q[k] else d
    host = u.hostname
    if not host:
        sys.exit("Ошибка: в ссылке --relay-to не найден адрес сервера.")

    if scheme == "vless":
        port = u.port
        if not port:
            sys.exit("Ошибка: в ссылке vless:// не указан порт.")
        if first("pcs"):
            sys.exit("Ошибка: параметр pcs (закрепление сертификата) не поддерживается sing-box.")
        transport = parse_transport(first)
        ruuid = urllib.parse.unquote(u.username or "")
        hex_only = ruuid.replace("-", "")
        if len(hex_only) != 32 or not all(c in "0123456789abcdefABCDEF" for c in hex_only):
            sys.exit("Ошибка: в ссылке vless:// нет корректного UUID.")
        sec = first("security")
        rsni = first("sni") or host
        fp = first("fp", "chrome")
        insecure = (first("allowInsecure") or first("insecure")) in ("1", "true")
        tls = {"enabled": True, "server_name": rsni, "utls": {"enabled": True, "fingerprint": fp}}
        if sec == "reality":
            pbk = first("pbk")
            if not pbk:
                sys.exit("Ошибка: для vless reality не указан pbk.")
            r = {"enabled": True, "public_key": pbk}
            rsid = first("sid")
            if rsid:
                r["short_id"] = rsid
            tls["reality"] = r
        elif sec == "tls":
            if insecure:
                tls["insecure"] = True
        else:
            sys.exit(f"Ошибка: --relay-to не поддерживает security={sec}.")
        ob = {
            "type": "vless",
            "tag": "west",
            "server": host,
            "server_port": port,
            "uuid": ruuid,
            "tls": tls,
        }
        flow = first("flow")
        if flow and transport is None:
            ob["flow"] = flow
        if transport is not None:
            ob["transport"] = transport
        return ob

    if scheme == "trojan":
        port = u.port or 443
        user = urllib.parse.unquote(u.username or "")
        pw = urllib.parse.unquote(u.password or "") if u.password is not None else None
        password = f"{user}:{pw}" if pw is not None else user
        if not password:
            sys.exit("Ошибка: в ссылке trojan:// нет пароля.")
        transport = parse_transport(first)
        sec = first("security")
        if sec and sec != "tls":
            sys.exit(f"Ошибка: для trojan:// поддерживается только security=tls (получено: {sec}).")
        rsni = first("sni") or first("peer") or first("host") or host
        fp = first("fp", "chrome")
        insecure = (first("allowInsecure") or first("insecure")) in ("1", "true")
        tls = {"enabled": True, "server_name": rsni, "utls": {"enabled": True, "fingerprint": fp}}
        if insecure:
            tls["insecure"] = True
        ob = {
            "type": "trojan",
            "tag": "west",
            "server": host,
            "server_port": port,
            "password": password,
            "tls": tls,
        }
        if transport is not None:
            ob["transport"] = transport
        return ob

    if scheme in ("hysteria2", "hy2"):
        port = u.port or 443
        user = urllib.parse.unquote(u.username or "")
        pw = urllib.parse.unquote(u.password or "") if u.password is not None else None
        password = f"{user}:{pw}" if pw is not None else user
        if not password:
            sys.exit("Ошибка: в ссылке hysteria2:// нет пароля.")
        rsni = first("sni")
        if not rsni:
            sys.exit("Ошибка: в ссылке hysteria2:// нет sni.")
        tls = {"enabled": True, "server_name": rsni, "alpn": ["h3"]}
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
            "tag": "west",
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
            sys.exit(f"Ошибка: --relay-to не поддерживает obfs={obfs}.")
        return ob

    sys.exit("Ошибка: --relay-to принимает ссылку hysteria2:// (hy2://), vless:// или trojan://.")

def build_cfg(cert_path, key_path):
    inbounds = [
        {
            "type": "vless",
            "tag": "vless-in",
            "listen": "::",
            "listen_port": vless_port,
            "users": [{"uuid": uuid, "flow": "xtls-rprx-vision"}],
            "tls": {
                "enabled": True,
                "server_name": sni,
                "reality": {
                    "enabled": True,
                    "handshake": {"server": sni, "server_port": 443},
                    "private_key": priv,
                    "short_id": [sid],
                },
            },
        }
    ]
    if enable_hy2:
        inbounds.append(
            {
                "type": "hysteria2",
                "tag": "hy2-in",
                "listen": "::",
                "listen_port": hy2_port,
                "obfs": {"type": "salamander", "password": obfs_pass},
                "users": [{"password": hy2_pass}],
                "tls": {
                    "enabled": True,
                    "alpn": ["h3"],
                    "certificate_path": cert_path,
                    "key_path": key_path,
                },
            }
        )

    cfg = {"log": {"level": "warn", "timestamp": True}, "inbounds": inbounds}
    if relay_to:
        west = parse_relay(relay_to)
        cfg["dns"] = {"servers": [{"type": "local", "tag": "local"}], "final": "local"}
        cfg["route"] = {"final": "west", "default_domain_resolver": "local"}
        cfg["outbounds"] = [west, {"type": "direct", "tag": "direct"}]
    else:
        cfg["outbounds"] = [{"type": "direct", "tag": "direct"}]
    return cfg

# Конфиг для проверки с путями во временном каталоге
cfg_check = build_cfg(f"{stage_dir}/hy2.crt", f"{stage_dir}/hy2.key")
with open(f"{stage_dir}/config.check.json", "w", encoding="utf-8") as f:
    json.dump(cfg_check, f, indent=2)
    f.write("\n")

# Финальный конфиг с боевыми путями
cfg_final = build_cfg("/etc/sing-box/hy2.crt", "/etc/sing-box/hy2.key")
with open(f"{stage_dir}/config.json", "w", encoding="utf-8") as f:
    json.dump(cfg_final, f, indent=2)
    f.write("\n")

# Генерация корректно экранированных ссылок
host_fmt = f"[{server_ip}]" if ":" in server_ip and not server_ip.startswith("[") else server_ip
vless_q = urllib.parse.urlencode(
    {
        "type": "tcp",
        "security": "reality",
        "pbk": pub,
        "sid": sid,
        "sni": sni,
        "fp": "chrome",
        "flow": "xtls-rprx-vision",
    }
)
vless_frag = urllib.parse.quote(f"{server_name}-TCP", safe="")
vless_link = f"vless://{uuid}@{host_fmt}:{vless_port}?{vless_q}#{vless_frag}"

hy2_link = ""
if enable_hy2:
    hy2_q = urllib.parse.urlencode(
        {
            "sni": hy2_sni,
            "obfs": "salamander",
            "obfs-password": obfs_pass,
            "pubkey-sha256": pub_sha,
        }
    )
    hy2_frag = urllib.parse.quote(f"{server_name}-UDP", safe="")
    hy2_link = f"hysteria2://{urllib.parse.quote(hy2_pass, safe='')}@{host_fmt}:{hy2_port}/?{hy2_q}#{hy2_frag}"

with open(f"{stage_dir}/links.json", "w", encoding="utf-8") as f:
    json.dump({"vless": vless_link, "hy2": hy2_link}, f)
PYEOF

sing-box check -c "${STAGE_DIR}/config.check.json"

BACKUP_DIR=""
if [[ -f /etc/sing-box/config.json || -f /etc/sing-box/hy2.crt || -f /etc/sing-box/hy2.key ]]; then
  BACKUP_DIR="/etc/sing-box/backup-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "${BACKUP_DIR}"
  chmod 700 "${BACKUP_DIR}"
  for f in config.json hy2.crt hy2.key; do
    if [[ -f "/etc/sing-box/${f}" ]]; then
      cp -a "/etc/sing-box/${f}" "${BACKUP_DIR}/${f}"
    fi
  done
  echo "    Предыдущий комплект (конфиг и сертификаты) сохранён в ${BACKUP_DIR}"
fi

if [[ "${ENABLE_HY2}" -eq 1 ]]; then
  mv -f "${STAGE_DIR}/hy2.key" /etc/sing-box/hy2.key
  mv -f "${STAGE_DIR}/hy2.crt" /etc/sing-box/hy2.crt
  chmod 600 /etc/sing-box/hy2.key
  chmod 644 /etc/sing-box/hy2.crt
fi
mv -f "${STAGE_DIR}/config.json" /etc/sing-box/config.json
chmod 600 /etc/sing-box/config.json

echo "==> 5/6. Проверяю боевой конфиг и запускаю службу sing-box..."
if ! sing-box check -c /etc/sing-box/config.json || ! systemctl restart sing-box || ! (sleep 1 && systemctl is-active --quiet sing-box); then
  echo "Ошибка: sing-box не запустился с новым конфигом." >&2
  journalctl -u sing-box -n 30 --no-pager >&2 || true
  if [[ -n "${BACKUP_DIR}" ]]; then
    echo "Откатываю предыдущий комплект из ${BACKUP_DIR}..." >&2
    for f in config.json hy2.crt hy2.key; do
      if [[ -f "${BACKUP_DIR}/${f}" ]]; then
        cp -a "${BACKUP_DIR}/${f}" "/etc/sing-box/${f}"
      fi
    done
    systemctl restart sing-box || true
  fi
  exit 1
fi
systemctl enable sing-box >/dev/null 2>&1 || true

echo "==> 6/6. Проверяю локальный фаервол (ufw)..."
if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi "Status: active"; then
  ufw allow "${VLESS_PORT}/tcp" >/dev/null
  if [[ "${ENABLE_HY2}" -eq 1 ]]; then
    ufw allow "${HY2_PORT}/udp" >/dev/null
  fi
  echo "    Порты Hop открыты в ufw."
else
  echo "    ufw не активен — убедитесь, что в панели хостера открыты порты:"
  if [[ "${ENABLE_HY2}" -eq 1 ]]; then
    echo "      UDP ${HY2_PORT}"
  fi
  echo "      TCP ${VLESS_PORT}"
fi

VLESS_LINK=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["vless"])' "${STAGE_DIR}/links.json")
HY2_LINK=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["hy2"])' "${STAGE_DIR}/links.json")

LINKS_FILE="/root/hop-links.txt"
{
  echo "# Ссылки для Hop (сгенерированы $(date '+%Y-%m-%d %H:%M:%S'))"
  if [[ -n "${HY2_LINK}" ]]; then
    echo ""
    echo "1) UDP-сервер (Hysteria2 — рекомендуется как основной):"
    echo "${HY2_LINK}"
  fi
  echo ""
  echo "2) TCP-сервер (VLESS Reality — запасной):"
  echo "${VLESS_LINK}"
} > "${LINKS_FILE}"
chmod 600 "${LINKS_FILE}"

echo ""
echo "======================================================================"
echo "Готово! Ссылки сохранены в ${LINKS_FILE} (права 600)."
if [[ "${ASSUME_YES}" -eq 0 ]]; then
  if [[ -n "${HY2_LINK}" ]]; then
    echo ""
    echo "1) UDP-сервер — рекомендуется (вставьте в Hop -> Настройки -> UDP-сервер):"
    echo "${HY2_LINK}"
  fi
  echo ""
  echo "2) TCP-сервер — запасной (вставьте в Hop -> Настройки -> TCP-сервер):"
  echo "${VLESS_LINK}"
else
  echo "Автоматический режим (-y): ссылки не печатаются в stdout, откройте ${LINKS_FILE}."
fi
echo "======================================================================"
