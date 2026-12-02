#!/usr/bin/env bash
# Run to check the connection and log in to UoM Wi-Fi right away.
# Handy if automatic login ever seems stuck; prints verbose step-by-step details.

set -euo pipefail

APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/uom-autologin"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/uom-autologin"
INSTALLED="$APP_DIR/uom_autologin.py"

if [[ ! -f "$INSTALLED" ]]; then
  echo "Auto-login isn't set up yet. Run "./setup.sh" first."
  exit 1
fi

python3 "$INSTALLED" --now --verbose
echo
echo "Log file: $STATE_DIR/autologin.log"
