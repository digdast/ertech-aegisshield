#!/usr/bin/env bash
set -euo pipefail
echo "[AegisShield] Stopping and disabling systemd service..."
sudo systemctl disable --now ertech-aegisshield.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/ertech-aegisshield.service
sudo systemctl daemon-reload

echo "[AegisShield] Cleaning any isolation iptables rules..."
sudo iptables -D OUTPUT -j AEGIS_ISOLATE 2>/dev/null || true
sudo iptables -F AEGIS_ISOLATE 2>/dev/null || true
sudo iptables -X AEGIS_ISOLATE 2>/dev/null || true

sudo rm -rf /opt/ertech-aegisshield
echo "[AegisShield] Clean uninstall complete."
