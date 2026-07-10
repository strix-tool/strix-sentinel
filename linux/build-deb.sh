#!/usr/bin/env bash
# Build a .deb for Strix Sentinel (Linux CLI).
#   ./linux/build-deb.sh [VERSION]
set -euo pipefail
VERSION="${1:-1.0.0}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PKG="strix-sentinel"; STAGE="$(mktemp -d)"; ROOT="$STAGE/pkg"

mkdir -p "$ROOT/DEBIAN" "$ROOT/opt/$PKG" "$ROOT/usr/bin" \
         "$ROOT/usr/share/applications" "$ROOT/usr/share/icons/hicolor/scalable/apps" \
         "$ROOT/usr/share/doc/$PKG"

install -m 0644 "$REPO/sentinel_linux.py"      "$ROOT/opt/$PKG/sentinel_linux.py"
install -m 0644 "$REPO/sentinel_linux_core.py" "$ROOT/opt/$PKG/sentinel_linux_core.py"
install -m 0644 "$REPO/strix_i18n.py"          "$ROOT/opt/$PKG/strix_i18n.py"
# Bundled UI translations (13 languages).
mkdir -p "$ROOT/opt/$PKG/i18n"
install -m 0644 "$REPO/i18n/"*.json            "$ROOT/opt/$PKG/i18n/"
install -m 0755 "$REPO/linux/sentinel"         "$ROOT/usr/bin/sentinel"
install -m 0644 "$REPO/linux/sentinel.desktop" "$ROOT/usr/share/applications/strix-sentinel.desktop"
[ -f "$REPO/linux/strix-sentinel.svg" ] \
    && install -m 0644 "$REPO/linux/strix-sentinel.svg" "$ROOT/usr/share/icons/hicolor/scalable/apps/strix-sentinel.svg" || true
[ -f "$REPO/LICENSE" ] && install -m 0644 "$REPO/LICENSE" "$ROOT/usr/share/doc/$PKG/copyright" || true

cat > "$ROOT/DEBIAN/control" <<EOF
Package: $PKG
Version: $VERSION
Architecture: all
Maintainer: Strix Advanced Tools <noreply@users.noreply.github.com>
Depends: python3, iproute2
Recommends: iputils-ping, systemd, cron
Section: admin
Priority: optional
Homepage: https://github.com/strix-tool/strix-sentinel
Description: Local, offline security monitor (CLI)
 Five read-only checks: startup audit (autostart/systemd/cron), new-process
 watch, microphone/camera usage, login audit, and a local-subnet network guard.
 No network egress, no shell, no dynamic code.
EOF

mkdir -p "$REPO/dist"
OUT="$REPO/dist/${PKG}_${VERSION}_all.deb"
dpkg-deb --build --root-owner-group "$ROOT" "$OUT"
echo "Built: $OUT"
rm -rf "$STAGE"
