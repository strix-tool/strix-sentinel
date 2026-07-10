#!/usr/bin/env bash
# Strix Sentinel (Linux CLI) — installer.
#   sudo ./install.sh          # system-wide (/opt + /usr/local/bin)
#        ./install.sh --user   # per-user (~/.local)
set -euo pipefail
MODE="system"; [ "${1:-}" = "--user" ] && MODE="user"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

if [ "$MODE" = "system" ]; then
    [ "$(id -u)" -ne 0 ] && { echo "System install needs root (or use --user)"; exit 1; }
    APPDIR=/opt/strix-sentinel; BINDIR=/usr/local/bin
    DESKTOPDIR=/usr/share/applications; ICONDIR=/usr/share/icons/hicolor/scalable/apps
else
    APPDIR="$HOME/.local/share/strix-sentinel"; BINDIR="$HOME/.local/bin"
    DESKTOPDIR="$HOME/.local/share/applications"; ICONDIR="$HOME/.local/share/icons/hicolor/scalable/apps"
fi

command -v python3 >/dev/null 2>&1 || { echo "python3 is required (sudo apt install python3)"; exit 1; }

mkdir -p "$APPDIR" "$BINDIR" "$DESKTOPDIR" "$ICONDIR"
install -m 0644 "$REPO/sentinel_linux.py"      "$APPDIR/sentinel_linux.py"
install -m 0644 "$REPO/sentinel_linux_core.py" "$APPDIR/sentinel_linux_core.py"
install -m 0755 "$REPO/linux/sentinel"         "$BINDIR/sentinel"
install -m 0644 "$REPO/linux/sentinel.desktop" "$DESKTOPDIR/strix-sentinel.desktop"
[ -f "$REPO/linux/strix-sentinel.svg" ] \
    && install -m 0644 "$REPO/linux/strix-sentinel.svg" "$ICONDIR/strix-sentinel.svg" || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q "$DESKTOPDIR" || true

echo "Installed. Try:  sentinel all"
echo "Tip: some checks (logins) need root — run with: sudo sentinel logins"
[ "$MODE" = "user" ] && echo "(Ensure $BINDIR is on your PATH.)"
