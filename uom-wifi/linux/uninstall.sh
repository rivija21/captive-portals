#!/usr/bin/env bash
# Run to turn off automatic UoM Wi-Fi login and remove everything it installed
# (background services/timers, installed scripts, logs, and saved credentials).

set -euo pipefail

SERVICE_NAME="uom-wifi-autologin"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/uom-autologin"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/uom-autologin"
SYSTEMD_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

if [[ -t 0 ]]; then
  read -rp "Turn off automatic UoM Wi-Fi login and delete the saved password? [y/N]: " ans
  [[ "$ans" =~ ^[Yy]$ ]] || { echo "Cancelled. Nothing was changed."; exit 1; }
elif command -v zenity >/dev/null 2>&1; then
  zenity --question --title="UoM Wi-Fi Auto-Login"     --text="Turn off automatic UoM Wi-Fi login and delete the saved password?"     || { echo "Cancelled. Nothing was changed."; exit 1; }
fi

if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
  systemctl --user disable --now uom-autologin-watch.service uom-autologin.timer uom-autologin.service >/dev/null 2>&1 || true
  rm -f "$SYSTEMD_DIR/uom-autologin-watch.service"         "$SYSTEMD_DIR/uom-autologin.timer"         "$SYSTEMD_DIR/uom-autologin.service"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
fi

if command -v crontab >/dev/null 2>&1; then
  (crontab -l 2>/dev/null | grep -v "# uom-wifi-autologin" || true) | crontab - 2>/dev/null || true
fi

if command -v secret-tool >/dev/null 2>&1; then
  while secret-tool clear service "$SERVICE_NAME" >/dev/null 2>&1; do :; done
fi

rm -rf "$APP_DIR" "$STATE_DIR"
echo "✓ Automatic UoM Wi-Fi login is turned off and removed."
