#!/usr/bin/env bash
# Установщик Hop для Linux (из распакованного Hop-Linux-x86_64.tar.gz или каталога упаковки).

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

MODE="auto"
NO_SERVICE=0
NO_SING_BOX=0

SING_BOX_VERSION="1.14.4"
SING_BOX_SHA256_AMD64="699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968"
SING_BOX_SHA256_ARM64="436441f76ee2f7fe21b5b2d426d3cb261a480455a704865789ad533e4273ec26"

usage() {
  cat <<'EOF'
Установщик Hop для Linux

Использование:
  ./install.sh [опции]

Опции:
  --user         Установить для текущего пользователя в ~/.local/bin (по умолчанию без root)
  --system       Установить общесистемно в /usr/local/bin (через sudo при необходимости)
  --no-service   Не создавать/не перезапускать службу systemd --user
  --no-sing-box  Не проверять и не устанавливать sing-box
  -h, --help     Показать эту справку
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user)        MODE="user"; shift ;;
    --system)      MODE="system"; shift ;;
    --no-service)  NO_SERVICE=1; shift ;;
    --no-sing-box) NO_SING_BOX=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             echo "Неизвестная опция: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "${MODE}" == "auto" ]]; then
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    MODE="system"
  else
    MODE="user"
  fi
fi

find_src_bin() {
  for cand in \
    "${SCRIPT_DIR}/hop" \
    "${SCRIPT_DIR}/../../../target/release/hop"; do
    if [[ -f "${cand}" ]]; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}

find_src_desktop() {
  for cand in \
    "${SCRIPT_DIR}/hop.desktop"; do
    if [[ -f "${cand}" ]]; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}

find_src_icon() {
  for cand in \
    "${SCRIPT_DIR}/hop.png" \
    "${SCRIPT_DIR}/mascot.png" \
    "${SCRIPT_DIR}/../../../app/assets/mascot.png"; do
    if [[ -f "${cand}" ]]; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}

run_priv() {
  if [[ "${MODE}" == "system" && "${EUID:-$(id -u)}" -ne 0 ]]; then
    sudo "$@"
  else
    "$@"
  fi
}

find_sing_box() {
  if command -v sing-box >/dev/null 2>&1; then
    command -v sing-box
    return 0
  fi
  for p in \
    "${HOME}/.local/bin/sing-box" \
    "${XDG_DATA_HOME:-$HOME/.local/share}/hop/bin/sing-box" \
    "${HOME}/.local/share/hop/bin/sing-box" \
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
  else
    echo "Ошибка: не найден sha256sum/shasum для проверки контрольной суммы sing-box." >&2
    return 1
  fi
}

install_official_sing_box() {
  local dest="$1" use_priv="$2"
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
      echo "Архитектура ${machine} не поддерживается автоустановкой sing-box." >&2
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
  verify_sha256 "${tgz}" "${expected_sha}"

  tar -xzf "${tgz}" -C "${tmpdir}"
  extracted=$(find "${tmpdir}" -maxdepth 2 -type f -name sing-box | head -n 1)
  if [[ -z "${extracted}" ]]; then
    echo "Ошибка: бинарник sing-box не найден в архиве." >&2
    return 1
  fi

  if [[ "${use_priv}" == "1" ]]; then
    run_priv install -Dm755 "${extracted}" "${dest}"
  else
    install -Dm755 "${extracted}" "${dest}"
  fi
  echo "==> sing-box установлен: ${dest}"
}

ensure_sing_box() {
  if find_sing_box >/dev/null 2>&1; then
    echo "==> Найден sing-box: $(find_sing_box)"
    return 0
  fi

  echo "sing-box не найден."
  local local_sb="${XDG_DATA_HOME:-$HOME/.local/share}/hop/bin/sing-box"
  local target_sb="${local_sb}" use_priv=0
  if [[ "${MODE}" == "system" ]]; then
    target_sb="/usr/local/bin/sing-box"
    use_priv=1
  fi

  if command -v pacman >/dev/null 2>&1; then
    if [[ -t 0 ]]; then
      echo "Варианты установки sing-box:"
      echo "  1) Через pacman: sudo pacman -S --needed sing-box"
      echo "  2) Официальный релиз ${SING_BOX_VERSION} в ${target_sb} (SHA-256)"
      read -r -p "Выберите вариант [1/2, по умолчанию 1]: " choice
      if [[ "${choice:-1}" == "1" ]]; then
        if command -v paru >/dev/null 2>&1; then
          paru -S --needed sing-box && return 0
        elif command -v yay >/dev/null 2>&1; then
          yay -S --needed sing-box && return 0
        else
          sudo pacman -S --needed sing-box && return 0
        fi
      fi
      install_official_sing_box "${target_sb}" "${use_priv}"
      return 0
    fi
  fi

  if [[ -t 0 ]]; then
    read -r -p "Скачать и установить официальный sing-box v${SING_BOX_VERSION} в ${target_sb}? [Y/n]: " ans
    if [[ "${ans:-Y}" =~ ^[YyДд]$ ]]; then
      install_official_sing_box "${target_sb}" "${use_priv}"
    else
      echo "Пропущено. Установите sing-box вручную перед запуском hop."
    fi
  else
    install_official_sing_box "${target_sb}" "${use_priv}"
  fi
}

setup_systemd_user() {
  local installed_hop="$1"
  if [[ "${NO_SERVICE}" -eq 1 ]]; then
    return 0
  fi
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    echo "==> Пропускаю systemd --user (запуск от root)."
    return 0
  fi
  if ! command -v systemctl >/dev/null 2>&1 \
     || [[ -z "${XDG_RUNTIME_DIR:-}" || -z "${DBUS_SESSION_BUS_ADDRESS:-}" ]] \
     || ! systemctl --user show-environment >/dev/null 2>&1; then
    echo "==> systemd --user недоступен — службу можно будет запускать командой 'hop start' (PID-режим)."
    return 0
  fi

  local unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  local unit_file="${unit_dir}/hop.service"
  if [[ -f "${unit_file}" ]] && grep -qE '^\s*ExecStart=.*sing-box' "${unit_file}"; then
    systemctl --user disable --now hop.service >/dev/null 2>&1 || true
  fi

  local hop_q
  hop_q=$(printf '%s' "${installed_hop}" | sed 's/\\/\\\\/g; s/"/\\"/g')
  mkdir -p "${unit_dir}"
  cat > "${unit_file}" <<EOF
[Unit]
Description=Hop AI Proxy Daemon
After=network-online.target
Wants=network-online.target

[Service]
ExecStart="${hop_q}" daemon
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF
  chmod 644 "${unit_file}"
  systemctl --user daemon-reload
  systemctl --user enable hop.service >/dev/null 2>&1 || true
  if systemctl --user is-active --quiet hop.service 2>/dev/null; then
    systemctl --user restart hop.service
    echo "==> Служба systemd --user (hop.service) обновлена и перезапущена."
  else
    systemctl --user start hop.service >/dev/null 2>&1 || true
    echo "==> Служба systemd --user (hop.service) установлена и включена."
  fi
}

SRC_BIN=$(find_src_bin) || {
  echo "Ошибка: бинарник 'hop' не найден рядом со скриптом (${SCRIPT_DIR})." >&2
  exit 1
}
SRC_DESKTOP=$(find_src_desktop) || {
  echo "Ошибка: файл 'hop.desktop' не найден рядом со скриптом (${SCRIPT_DIR})." >&2
  exit 1
}
SRC_ICON=$(find_src_icon || true)

if [[ "${MODE}" == "system" ]]; then
  BIN_DIR="/usr/local/bin"
  DATA_DIR="/usr/local/share"
else
  BIN_DIR="${HOME}/.local/bin"
  DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}"
fi

HOP_DST="${BIN_DIR}/hop"
DESKTOP_DST="${DATA_DIR}/applications/hop.desktop"
ICON_DST="${DATA_DIR}/icons/hicolor/256x256/apps/hop.png"

echo "==> Устанавливаю hop в ${HOP_DST}..."
run_priv install -Dm755 "${SRC_BIN}" "${HOP_DST}"

tmp_desktop=$(mktemp)
trap 'rm -f "${tmp_desktop}"' EXIT
if [[ "${MODE}" == "user" ]]; then
  sed "s|^Exec=hop$|Exec=${HOP_DST}|" "${SRC_DESKTOP}" > "${tmp_desktop}"
else
  cp "${SRC_DESKTOP}" "${tmp_desktop}"
fi
run_priv install -Dm644 "${tmp_desktop}" "${DESKTOP_DST}"
echo "==> Установлен ярлык: ${DESKTOP_DST}"

if [[ -n "${SRC_ICON}" ]]; then
  run_priv install -Dm644 "${SRC_ICON}" "${ICON_DST}"
  echo "==> Установлена иконка: ${ICON_DST}"
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    run_priv gtk-update-icon-cache -f -t "${DATA_DIR}/icons/hicolor" >/dev/null 2>&1 || true
  fi
fi

if command -v update-desktop-database >/dev/null 2>&1; then
  run_priv update-desktop-database "${DATA_DIR}/applications" >/dev/null 2>&1 || true
fi

if [[ "${NO_SING_BOX}" -eq 0 ]]; then
  ensure_sing_box
fi

setup_systemd_user "${HOP_DST}"

echo ""
echo "Hop установлен!"
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  echo "Примечание: каталог ${BIN_DIR} не найден в PATH. Добавьте в профиль оболочки:"
  echo "  export PATH=\"${BIN_DIR}:\$PATH\""
fi
echo ""
echo "Дальнейшие шаги:"
echo "  hop setup           # настроить серверы"
echo "  hop                 # открыть интерактивный TUI"
echo "  hop status          # проверить статус и доступность ИИ-сервисов"
echo "  hop copy            # скопировать адрес основного прокси"
