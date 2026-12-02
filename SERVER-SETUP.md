# Настройка серверов (VPS) для Hop

Если у вас ещё нет готовой ссылки `hysteria2://…` или `vless://…`, поднять свой сервер можно за 5–10 минут на любом VPS с Ubuntu 22.04/24.04 или Debian 12 (хватит минимального тарифа: 1 vCPU, 512 МБ – 1 ГБ RAM).

## Рекомендуемая схема: два сервера и вход по UDP

### Почему лучше заходить по UDP (Hysteria2), а не по TCP
- Длинные **TCP-соединения** (особенно на порт `443`) провайдеры и фильтры часто режут или душат по скорости — из-за этого в Claude, Codex и Antigravity обрываются длинные ответы и сессии.
- **UDP (Hysteria2 с обфускацией `salamander`)** заметно устойчивее к таким ограничениям и быстрее восстанавливается.
- **TCP (VLESS Reality)** стоит всё равно добавить вторым в Hop как запасной: если вы окажетесь в сети (например, корпоративный или отельный Wi-Fi), где закрыт UDP, Hop сам переключится на TCP и вернётся обратно на UDP, когда тот станет доступен.

### Почему лучше связка из двух серверов: российский + западный
Если подключаться напрямую из РФ на западный VPS, долгоживущее зарубежное соединение чаще попадает под ограничения и обрывы.

Гораздо стабильнее работает **каскад из двух серверов**:

```text
Ваш ПК (Hop) ──[UDP Hysteria2 / запасной TCP]──▶ Российский VPS (вход) ──▶ Западный VPS (выход) ──▶ Anthropic / OpenAI / Google
```

- С вашего компьютера трафик идёт на **российский VPS** — короткий пинг, нет долгого прямого соединения на запад, меньше проблем на канале провайдера.
- **Российский VPS** работает простым ретранслятором и пересылает трафик на **западный VPS**, с которого уже открываются сервисы ИИ.
- Скрипт `scripts/setup-vps.sh` из архива умеет автоматически настроить **оба** сервера — и западный, и российский.

> Можно начать и с **одного западного VPS** (см. ниже) — для проверки этого достаточно, а российский ретранслятор легко добавить позже за пару минут.

## Способ 1. Автоматический скрипт `setup-vps.sh` (рекомендуем)

### Вариант А: два сервера — российский вход + западный выход (лучшая стабильность)

**Шаг 1. Настройте западный VPS** (выходной сервер в стране, где работают Anthropic и OpenAI).
На вашем компьютере в PowerShell из папки Hop выполните (подставьте IP западного VPS):

```powershell
scp .\scripts\setup-vps.sh root@IP_ЗАПАДНОГО:/root/setup-vps.sh
ssh root@IP_ЗАПАДНОГО "bash /root/setup-vps.sh --name West"
```

Скрипт проверит, пускают ли этот IP Anthropic и OpenAI, поставит `sing-box`, поднимет Hysteria2 (UDP 8443) + VLESS Reality (TCP 443) и напечатает две ссылки. Скопируйте ссылку **`hysteria2://…`** (или `vless://…`) западного сервера.

**Шаг 2. Настройте российский VPS** как ретранслятор на западный.
Выполните в PowerShell (флаг `--relay-to -` запросит ссылку скрыто, чтобы она не попала в историю команд):

```powershell
scp .\scripts\setup-vps.sh root@IP_РОССИЙСКОГО:/root/setup-vps.sh
ssh -t root@IP_РОССИЙСКОГО "bash /root/setup-vps.sh --name RU-Relay --relay-to -"
```

Скрипт настроит российский сервер так, чтобы весь трафик шёл через западный VPS, и напечатает финальные ссылки на **российский сервер** (и сохранит их в `/root/hop-links.txt`).

**Шаг 3. Вставьте ссылки российского сервера в Hop:**
1. Ссылку `hysteria2://…` — в **«UDP-сервер — рекомендуется»**.
2. Ссылку `vless://…` — в **«TCP-сервер — запасной»**.
3. Нажмите **«Сохранить»**. В режиме **«Авто»** Hop будет работать по UDP, а при сбое UDP автоматически перейдёт на TCP.

### Вариант Б: один западный VPS (быстрый старт)

Если пока хотите обойтись одним сервером, выполните только шаг на западном VPS:

```powershell
scp .\scripts\setup-vps.sh root@IP_ЗАПАДНОГО:/root/setup-vps.sh
ssh root@IP_ЗАПАДНОГО "bash /root/setup-vps.sh --name MyVPS"
```

И вставьте выданные ссылки (`hysteria2://…` в UDP и `vless://…` в TCP) прямо в Hop.

### Полезные опции `setup-vps.sh`
- `--hy2-port 8443` / `--vless-port 443` — задать свои порты, если стандартные заняты.
- `--no-hy2` — поднять только VLESS Reality (без UDP).
- `--relay-to 'LINK'` — настроить сервер как ретранслятор на другой VPS (`vless://` или `hysteria2://`).
- `--name MyServer` — имя сервера после `#` в ссылке.

> **Важно про фаервол хостера:** скрипт открывает порты в локальном `ufw` (если он активен), но если у вашего хостинга есть внешний Cloud Firewall / Security Group в личном кабинете, откройте там только фактически используемые порты (по умолчанию **UDP 8443** и **TCP 443**; если западный VPS используется только через российский ретранслятор, вход на западный можно ограничить только IP российского сервера).

## Способ 2. Ручная проверка и настройка `sing-box`

### 1. Проверьте HTTP-доступность Anthropic и OpenAI с западного VPS

Подключитесь к VPS по SSH (`ssh root@ВАШ_IP`) и выполните:

```bash
curl -s -o /dev/null -w "Anthropic: %{http_code}\n" https://api.anthropic.com/v1/messages
curl -s -o /dev/null -w "OpenAI:    %{http_code}\n" https://api.openai.com/v1/models
```

- `401`, `404` или `405` — API отвечает по HTTP (обычный ответ без ключа авторизации).
- `403` — сервер получил отказ (часто означает ограничение по стране или IP хостера; точную причину можно посмотреть без `-o /dev/null`).

### 2. Установите официальный `sing-box`

```bash
sudo apt-get update && sudo apt-get install -y curl openssl ca-certificates
bash <(curl -fsSL https://sing-box.app/install.sh)
sing-box version
```

### 3. Сгенерируйте ключи и конфиг (Hysteria2 UDP + VLESS Reality TCP)

Проще всего воспользоваться `scripts/setup-vps.sh`, но при желании можно собрать `/etc/sing-box/config.json` вручную:

```bash
SERVER_IP=$(curl -4 -fsSL https://api.ipify.org)
UUID=$(sing-box generate uuid)
KEYS=$(sing-box generate reality-keypair)
PRIV=$(echo "$KEYS" | awk '/PrivateKey:/ {print $2}')
PUB=$(echo "$KEYS"  | awk '/PublicKey:/  {print $2}')
SID=$(sing-box generate rand --hex 8)
HY2_PASS=$(sing-box generate rand --hex 16)
OBFS_PASS=$(sing-box generate rand --hex 12)

sudo mkdir -p /etc/sing-box
sudo chmod 700 /etc/sing-box
if [ ! -f /etc/sing-box/hy2.crt ]; then
  sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout /etc/sing-box/hy2.key -out /etc/sing-box/hy2.crt \
    -days 3650 -nodes -subj "/CN=www.bing.com"
  sudo chmod 600 /etc/sing-box/hy2.key
fi

PUB_SHA=$(openssl x509 -in /etc/sing-box/hy2.crt -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | base64 -w0 | sed 's/+/%2B/g; s/\//%2F/g; s/=/%3D/g')

echo "UDP: hysteria2://${HY2_PASS}@${SERVER_IP}:8443/?sni=www.bing.com&obfs=salamander&obfs-password=${OBFS_PASS}&pubkey-sha256=${PUB_SHA}#MyVPS-UDP"
echo "TCP: vless://${UUID}@${SERVER_IP}:443?type=tcp&security=reality&pbk=${PUB}&sid=${SID}&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#MyVPS-TCP"
```

Пример `/etc/sing-box/config.json` для обоих входов (выставьте `sudo chmod 600 /etc/sing-box/config.json`, затем выполните `sudo sing-box check -c /etc/sing-box/config.json && sudo systemctl enable --now sing-box && sudo systemctl restart sing-box`):

```json
{
  "log": { "level": "warn", "timestamp": true },
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-in",
      "listen": "::",
      "listen_port": 443,
      "users": [
        { "uuid": "ВАШ_UUID", "flow": "xtls-rprx-vision" }
      ],
      "tls": {
        "enabled": true,
        "server_name": "www.microsoft.com",
        "reality": {
          "enabled": true,
          "handshake": { "server": "www.microsoft.com", "server_port": 443 },
          "private_key": "ВАШ_PRIVATE_KEY",
          "short_id": ["ВАШ_SHORT_ID"]
        }
      }
    },
    {
      "type": "hysteria2",
      "tag": "hy2-in",
      "listen": "::",
      "listen_port": 8443,
      "obfs": {
        "type": "salamander",
        "password": "ВАШ_OBFS_PASS"
      },
      "users": [
        { "password": "ВАШ_HY2_PASS" }
      ],
      "tls": {
        "enabled": true,
        "alpn": ["h3"],
        "certificate_path": "/etc/sing-box/hy2.crt",
        "key_path": "/etc/sing-box/hy2.key"
      }
    }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ]
}
```

## Способ 3. Веб-панель `3x-ui` (если нужен графический интерфейс)

Если удобнее управлять пользователями и ссылками через браузер:

1. Установите панель на VPS:
   ```bash
   bash <(curl -Ls https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh)
   ```
2. Откройте панель → **Inbounds** → **Add Inbound**:
   - **Protocol:** `vless`, **Port:** `443`, **Transmission:** `TCP`, **Flow:** `xtls-rprx-vision`
   - **Security:** `Reality`, **Dest:** `www.microsoft.com:443`, **Server Names:** `www.microsoft.com`, нажмите **Get New Cert** и сохраните.
3. Скопируйте ссылку клиента (`vless://…`) и вставьте в **Hop → «Настройки…» → «TCP-сервер»** (для UDP Hysteria2 надёжнее использовать `sing-box` из Способа 1).

## Полезные команды диагностики на сервере

- Статус службы `sing-box`:
  ```bash
  sudo systemctl status sing-box --no-pager
  ```
- Последние ошибки в журнале:
  ```bash
  sudo journalctl -u sing-box -n 40 --no-pager
  ```
- Проверка, слушает ли сервер порты `443` / `8443`:
  ```bash
  sudo ss -tulpn | grep sing-box
  ```
- Посмотреть сохранённые ссылки:
  ```bash
  sudo cat /root/hop-links.txt
  ```
- Проверка синтаксиса после ручных правок:
  ```bash
  sudo sing-box check -c /etc/sing-box/config.json && sudo systemctl restart sing-box
  ```

## Частые ошибки при настройке сервера

- **Порт 443 уже занят** (например, на сервере работает сайт на `nginx` или `apache2`): не останавливайте веб-сервер — просто укажите свободный порт через `--vless-port 8444` и откройте его в фаерволе.
- **Перепутали `PrivateKey` и `PublicKey`**: на сервере в `config.json` всегда указывается `PrivateKey`, а в ссылке `vless://…?pbk=…` — только `PublicKey`.
- **Hop пишет «нет связи», хотя `sing-box` на VPS запущен**: почти всегда закрыт порт `UDP 8443` или `TCP 443` во внешнем фаерволе хостера.
- **Hop пишет «не пускает (страна)»**: соединение до сервера есть, но IP западного VPS не пускают Anthropic или OpenAI — перепроверьте командами `curl` из Способа 2.
