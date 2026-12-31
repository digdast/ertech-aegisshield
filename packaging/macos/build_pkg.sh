#!/usr/bin/env bash
set -euo pipefail
# Builds native macOS installer package: ERTechAegisShield-Agent-v<VERSION>.pkg
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${1:-3.5.0}"
OUT_DIR="${2:-$ROOT_DIR/dist/packages}"
STAGE="$(mktemp -d)"
SCRIPTS="$(mktemp -d)"
mkdir -p "$OUT_DIR" "$STAGE/Library/Application Support/ERTechAegisShield/agent" "$STAGE/Library/Application Support/ERTechAegisShield/signatures" "$STAGE/usr/local/bin"

cp -a "$ROOT_DIR"/agent/*.py "$STAGE/Library/Application Support/ERTechAegisShield/agent/"
cp -a "$ROOT_DIR/signatures/default_rules.json" "$STAGE/Library/Application Support/ERTechAegisShield/signatures/"
cp -a "$ROOT_DIR/installers/uninstall_macos.sh" "$STAGE/Library/Application Support/ERTechAegisShield/uninstall.sh"
chmod +x "$STAGE/Library/Application Support/ERTechAegisShield/uninstall.sh"

cat > "$STAGE/usr/local/bin/aegis-agent" <<'EOF'
#!/bin/sh
exec /usr/bin/env python3 "/Library/Application Support/ERTechAegisShield/agent/aegis_agent.py" "$@"
EOF
chmod 755 "$STAGE/usr/local/bin/aegis-agent"

cat > "$SCRIPTS/postinstall" <<'EOF'
#!/bin/sh
set -e
APP_DIR="/Library/Application Support/ERTechAegisShield"
mkdir -p "$APP_DIR/data"
python3 -m pip install --quiet httpx psutil cryptography >/dev/null 2>&1 || true
if [ -n "${AEGIS_SERVER:-}" ] && [ -n "${AEGIS_TOKEN:-}" ]; then
  python3 "$APP_DIR/agent/aegis_agent.py" --enroll "$AEGIS_TOKEN" --server "$AEGIS_SERVER" --data-dir "$APP_DIR/data" --once || true
fi
PLIST="/Library/LaunchDaemons/com.ertechlab.aegisshield.plist"
cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.ertechlab.aegisshield</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/env</string><string>python3</string>
    <string>$APP_DIR/agent/aegis_agent.py</string>
    <string>--run</string><string>--data-dir</string><string>$APP_DIR/data</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
PLISTEOF
launchctl unload "$PLIST" 2>/dev/null || true
if [ -f "$APP_DIR/data/agent_config.json" ]; then launchctl load "$PLIST" || true; fi
exit 0
EOF
chmod +x "$SCRIPTS/postinstall"

OUT_PKG="$OUT_DIR/ERTechAegisShield-Agent-v${VERSION}.pkg"
pkgbuild \
  --root "$STAGE" \
  --scripts "$SCRIPTS" \
  --identifier "com.ertechlab.aegisshield.agent" \
  --version "$VERSION" \
  --install-location "/" \
  "$OUT_PKG"

rm -rf "$STAGE" "$SCRIPTS"
echo "BUILT_PKG: $OUT_PKG"
