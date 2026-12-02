#!/usr/bin/env bash
# Собирает пакет hop_<version>_amd64.deb через dpkg-deb.
# Использование:
#   bash platforms/linux/packaging/build-deb.sh <version> <path-to-hop-binary> [output-dir]

set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Использование: $0 <version> <path-to-hop-binary> [output-dir]" >&2
  exit 1
fi

RAW_VER="$1"
HOP_BIN="$2"
OUT_DIR="${3:-dist-linux}"

VERSION="${RAW_VER#v}"
if [[ -z "${VERSION}" ]]; then
  echo "Ошибка: пустая версия пакета." >&2
  exit 1
fi
if [[ ! -f "${HOP_BIN}" ]]; then
  echo "Ошибка: бинарник не найден: ${HOP_BIN}" >&2
  exit 1
fi

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "${SCRIPT_DIR}/../../.." && pwd)
DESKTOP_SRC="${SCRIPT_DIR}/hop.desktop"
ICON_SRC="${REPO_ROOT}/app/assets/mascot.png"

for req in "${DESKTOP_SRC}" "${ICON_SRC}"; do
  if [[ ! -f "${req}" ]]; then
    echo "Ошибка: не найден обязательный файл упаковки: ${req}" >&2
    exit 1
  fi
done

STAGE=$(mktemp -d)
trap 'rm -rf "${STAGE}"' EXIT

mkdir -p \
  "${STAGE}/DEBIAN" \
  "${STAGE}/usr/bin" \
  "${STAGE}/usr/share/applications" \
  "${STAGE}/usr/share/icons/hicolor/256x256/apps" \
  "${OUT_DIR}"

install -Dm755 "${HOP_BIN}" "${STAGE}/usr/bin/hop"
install -Dm644 "${DESKTOP_SRC}" "${STAGE}/usr/share/applications/hop.desktop"
install -Dm644 "${ICON_SRC}" "${STAGE}/usr/share/icons/hicolor/256x256/apps/hop.png"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: hop
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Maintainer: Dima Faller <noreply@github.com>
Depends: sing-box | curl
Recommends: wl-clipboard | xclip
Homepage: https://github.com/dimafaller-en/hop
Description: Hop AI Proxy TUI and daemon for Linux
 Local selective proxy for AI services (Claude, ChatGPT/Codex, Antigravity)
 powered by sing-box with automatic UDP/TCP failover.
EOF
chmod 0644 "${STAGE}/DEBIAN/control"

cat > "${STAGE}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
EOF
chmod 0755 "${STAGE}/DEBIAN/postinst"

DEB_PATH="${OUT_DIR}/hop_${VERSION}_amd64.deb"
if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
  dpkg-deb --build --root-owner-group "${STAGE}" "${DEB_PATH}"
else
  dpkg-deb --build "${STAGE}" "${DEB_PATH}"
fi

echo "==> Собран пакет: ${DEB_PATH}"
