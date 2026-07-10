#!/usr/bin/env bash
set -euo pipefail
MODE="system"; [ "${1:-}" = "--user" ] && MODE="user"
if [ "$MODE" = "system" ]; then
    [ "$(id -u)" -ne 0 ] && { echo "Need root (or --user)"; exit 1; }
    APPDIR=/opt/strix-sentinel; BINDIR=/usr/local/bin; DESKTOPDIR=/usr/share/applications
else
    APPDIR="$HOME/.local/share/strix-sentinel"; BINDIR="$HOME/.local/bin"; DESKTOPDIR="$HOME/.local/share/applications"
fi
rm -rf "$APPDIR"; rm -f "$BINDIR/sentinel" "$DESKTOPDIR/strix-sentinel.desktop"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q "$DESKTOPDIR" || true
echo "Removed Strix Sentinel. (Config in ~/.config/SentinelMonitor left intact.)"
