#!/usr/bin/env bash
set -euo pipefail
# ERTech AegisShield — Clean macOS Uninstaller
PLIST="$HOME/Library/LaunchAgents/com.ertechlab.aegisshield.plist"
INSTALL_DIR="$HOME/Library/Application Support/ERTechAegisShield"

echo "[AegisShield] Unloading launchd agent..."
if [[ -f "$PLIST" ]]; then
  launchctl unload "$PLIST" 2>/dev/null || true
  rm -f "$PLIST"
fi

echo "[AegisShield] Stopping any remaining agent processes..."
pkill -f "aegis_agent.py" 2>/dev/null || true

echo "[AegisShield] Cleaning any isolation pf anchor rules..."
if command -v pfctl >/dev/null 2>&1; then
  sudo pfctl -a "aegis_isolate" -F all 2>/dev/null || true
fi

if [[ -d "$INSTALL_DIR" ]]; then
  rm -rf "$INSTALL_DIR"
fi
echo "[AegisShield] Clean macOS uninstall complete."
