#!/usr/bin/env bash
# Run to turn on automatic UoM Wi-Fi login on Linux, or to change the saved
# username/password. Safe to run again any time.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_NAME="uom-wifi-autologin"
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/uom-autologin"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/uom-autologin"
SYSTEMD_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
CRED_FILE="$APP_DIR/credentials.json"

echo "== UoM Wi-Fi Auto-Login setup (Linux) =="

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required but was not found in PATH." >&2
  exit 1
fi

# Detect any previously saved username to pre-fill
current_user=""
if command -v secret-tool >/dev/null 2>&1; then
  current_user=$(secret-tool search --all service "$SERVICE_NAME" 2>/dev/null     | sed -n 's/^attribute\.username *= *//p' | head -n 1 || true)
fi
if [[ -z "$current_user" && -f "$CRED_FILE" ]]; then
  current_user=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("username",""))' "$CRED_FILE" 2>/dev/null || true)
fi

# Prompt via terminal if stdin is a TTY, otherwise fall back to zenity/kdialog if available
if [[ -t 0 ]]; then
  if [[ -n "$current_user" ]]; then
    read -rp "UoM Wi-Fi username [$current_user]: " user
    user="${user:-$current_user}"
  else
    read -rp "UoM Wi-Fi username (what you type on wlan.uom.lk): " user
  fi
  user="$(printf '%s' "$user" | xargs)"
  [[ -z "$user" ]] && { echo "No username entered. Cancelled."; exit 1; }

  read -rsp "Password for $user: " pass
  echo
  [[ -z "$pass" ]] && { echo "No password entered. Cancelled."; exit 1; }
elif command -v zenity >/dev/null 2>&1; then
  user=$(zenity --entry --title="UoM Wi-Fi Auto-Login"     --text="Your UoM Wi-Fi username (what you type on wlan.uom.lk):"     --entry-text="$current_user") || { echo "Cancelled."; exit 1; }
  user="$(printf '%s' "$user" | xargs)"
  [[ -z "$user" ]] && { echo "No username entered."; exit 1; }
  pass=$(zenity --password --title="UoM Wi-Fi Auto-Login") || { echo "Cancelled."; exit 1; }
  [[ -z "$pass" ]] && { echo "No password entered."; exit 1; }
elif command -v kdialog >/dev/null 2>&1; then
  user=$(kdialog --title "UoM Wi-Fi Auto-Login"     --inputbox "Your UoM Wi-Fi username (what you type on wlan.uom.lk):" "$current_user") || { echo "Cancelled."; exit 1; }
  user="$(printf '%s' "$user" | xargs)"
  [[ -z "$user" ]] && { echo "No username entered."; exit 1; }
  pass=$(kdialog --title "UoM Wi-Fi Auto-Login"     --password "Password for $user:") || { echo "Cancelled."; exit 1; }
  [[ -z "$pass" ]] && { echo "No password entered."; exit 1; }
else
  echo "Error: Run this script from a terminal (./setup.sh)." >&2
  exit 1
fi

# 1. Store credentials (prefer secret-tool / system keyring; fallback to chmod 600 JSON)
mkdir -p "$APP_DIR" "$STATE_DIR"
chmod 700 "$APP_DIR" "$STATE_DIR"

stored_in_keyring=0
if command -v secret-tool >/dev/null 2>&1 && [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
  # Clear any older entries for this service
  while secret-tool clear service "$SERVICE_NAME" >/dev/null 2>&1; do :; done
  if printf '%s' "$pass" | secret-tool store --label="UoM Wi-Fi Login"       service "$SERVICE_NAME" username "$user" >/dev/null 2>&1; then
    rm -f "$CRED_FILE"
    stored_in_keyring=1
    echo "✓ Saved your login in the system keyring (secret-tool)"
  fi
fi

if [[ "$stored_in_keyring" -eq 0 ]]; then
  umask 077
  python3 -c 'import json,sys; json.dump({"username": sys.argv[1], "password": sys.argv[2]}, open(sys.argv[3], "w"))'     "$user" "$pass" "$CRED_FILE"
  chmod 600 "$CRED_FILE"
  echo "✓ Saved your login in $CRED_FILE (owner-only permissions 0600)"
fi
unset pass

# 2. Install the login script
cp "$HERE/uom_autologin.py" "$APP_DIR/uom_autologin.py"
chmod 755 "$APP_DIR/uom_autologin.py"
rm -f "$STATE_DIR/state.json"
echo "✓ Installed script in $APP_DIR/uom_autologin.py"

# 3. Configure background execution (systemd --user timer + NetworkManager monitor)
PYTHON_BIN="$(command -v python3)"
if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
  mkdir -p "$SYSTEMD_DIR"

  cat > "$SYSTEMD_DIR/uom-autologin.service" <<EOF
[Unit]
Description=UoM Wi-Fi Captive Portal Auto-Login
After=network-online.target

[Service]
Type=oneshot
ExecStart=$PYTHON_BIN $APP_DIR/uom_autologin.py
EOF

  cat > "$SYSTEMD_DIR/uom-autologin.timer" <<EOF
[Unit]
Description=Periodic check for UoM Wi-Fi Captive Portal Auto-Login

[Timer]
OnBootSec=15s
OnUnitActiveSec=2min
Persistent=true

[Install]
WantedBy=timers.target
EOF

  systemctl --user daemon-reload
  systemctl --user enable --now uom-autologin.timer >/dev/null
  echo "✓ Enabled systemd user timer (checks every 2 minutes & at login)"

  # Also set up instant trigger on Wi-Fi connect / wake-up via nmcli monitor (no sudo needed)
  if command -v nmcli >/dev/null 2>&1; then
    cat > "$APP_DIR/watch_network.sh" <<'EOF'
#!/usr/bin/env bash
# Triggers uom-autologin.service whenever NetworkManager reports a connection/wake change.
nmcli monitor 2>/dev/null | while IFS= read -r line; do
  case "$line" in
    *": connected"*|*": connecting"*|*"Connectivity is now"*)
      sleep 2
      systemctl --user start uom-autologin.service >/dev/null 2>&1 || true
      ;;
  esac
done
EOF
    chmod 755 "$APP_DIR/watch_network.sh"

    cat > "$SYSTEMD_DIR/uom-autologin-watch.service" <<EOF
[Unit]
Description=Watch NetworkManager events for UoM Wi-Fi Auto-Login
After=network.target

[Service]
Type=simple
ExecStart=$APP_DIR/watch_network.sh
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now uom-autologin-watch.service >/dev/null
    echo "✓ Enabled instant NetworkManager watcher (runs on Wi-Fi connect & wake-up)"
  fi
elif command -v crontab >/dev/null 2>&1; then
  # Fallback for environments without systemd --user (e.g. WSL or minimal window managers)
  CRON_TAG="# uom-wifi-autologin"
  (crontab -l 2>/dev/null | grep -v "$CRON_TAG" || true
   echo "@reboot sleep 15 && $PYTHON_BIN $APP_DIR/uom_autologin.py $CRON_TAG"
   echo "*/2 * * * * $PYTHON_BIN $APP_DIR/uom_autologin.py $CRON_TAG"
  ) | crontab -
  echo "✓ Added user crontab entries (runs at boot and every 2 minutes)"
else
  echo "! Warning: Neither systemd --user nor crontab was detected; run ./login-now.sh manually."
fi

# 4. Run once immediately
echo
echo "Checking the connection now..."
"$PYTHON_BIN" "$APP_DIR/uom_autologin.py" --now --verbose || true

echo
echo "All set! Logs and HTML snapshots are saved in: $STATE_DIR"
echo "To change your password later, just run ./setup.sh again."
