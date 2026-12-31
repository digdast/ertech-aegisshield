"""Integrity-verified one-click installer bundle & script generation routes."""

from __future__ import annotations

import hashlib
import io
import zipfile
from typing import Any

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import FileResponse, RedirectResponse

from server import config

router = APIRouter(prefix="/api/installers", tags=["installers"])


def _build_agent_bundle() -> tuple[bytes, str, dict[str, str]]:
    """Build agent bundle ZIP deterministically with SHA256SUMS.txt."""
    buf = io.BytesIO()
    file_hashes: dict[str, str] = {}
    files_to_pack: list[tuple[str, bytes]] = []

    for py_file in sorted(config.AGENT_DIR.glob("*.py")):
        raw = py_file.read_bytes()
        arc = f"agent/{py_file.name}"
        files_to_pack.append((arc, raw))
        file_hashes[arc] = hashlib.sha256(raw).hexdigest()

    if config.SIGNATURES_PATH.exists():
        raw = config.SIGNATURES_PATH.read_bytes()
        arc = "signatures/default_rules.json"
        files_to_pack.append((arc, raw))
        file_hashes[arc] = hashlib.sha256(raw).hexdigest()

    for inst in ("uninstall_windows.ps1", "uninstall_linux.sh", "uninstall_macos.sh"):
        p = config.INSTALLERS_DIR / inst
        if p.exists():
            raw = p.read_bytes()
            arc = f"installers/{inst}"
            files_to_pack.append((arc, raw))
            file_hashes[arc] = hashlib.sha256(raw).hexdigest()

    sums_text = "\n".join(f"{digest}  {name}" for name, digest in sorted(file_hashes.items())) + "\n"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arc, raw in files_to_pack:
            info = zipfile.ZipInfo(arc, date_time=(2026, 1, 1, 0, 0, 0))
            zf.writestr(info, raw)
        sums_info = zipfile.ZipInfo("SHA256SUMS.txt", date_time=(2026, 1, 1, 0, 0, 0))
        zf.writestr(sums_info, sums_text.encode("utf-8"))

    zip_bytes = buf.getvalue()
    return zip_bytes, hashlib.sha256(zip_bytes).hexdigest(), file_hashes


def _server_url_from_request(request: Request) -> str:
    if config.PUBLIC_URL:
        return config.PUBLIC_URL
    return str(request.base_url).rstrip("/")


def _build_selfhost_bundle() -> tuple[bytes, str]:
    """Package the full self-hosted Docker Compose distribution with SHA256SUMS.txt."""
    buf = io.BytesIO()
    hashes: dict[str, str] = {}
    root = config.BASE_DIR
    include_files = ["Dockerfile", "docker-compose.yml", "requirements.txt", ".env.example", "README.md"]
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in include_files:
            p = root / rel
            if p.exists():
                raw = p.read_bytes()
                hashes[rel] = hashlib.sha256(raw).hexdigest()
                zf.writestr(zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0)), raw)
        sums = "\n".join(f"{d}  {k}" for k, d in sorted(hashes.items())) + "\n"
        zf.writestr(zipfile.ZipInfo("SHA256SUMS.txt", date_time=(2026, 1, 1, 0, 0, 0)), sums.encode("utf-8"))
    data = buf.getvalue()
    return data, hashlib.sha256(data).hexdigest()


@router.get("/manifest")
async def installer_manifest(request: Request) -> dict[str, Any]:
    _, bundle_sha256, file_hashes = _build_agent_bundle()
    _, selfhost_sha256 = _build_selfhost_bundle()
    base_url = _server_url_from_request(request)
    return {
        "name": config.APP_NAME,
        "version": config.APP_VERSION,
        "release_date": config.APP_RELEASE_DATE,
        "mode": config.AEGIS_MODE,
        "bundle_url": f"{base_url}/api/installers/bundle.zip",
        "bundle_sha256": bundle_sha256,
        "selfhost_zip_url": f"{base_url}/api/installers/selfhost.zip",
        "selfhost_sha256": selfhost_sha256,
        "github_repo_url": config.GITHUB_REPO_URL,
        "github_releases_url": config.GITHUB_RELEASES_URL,
        "windows_script": f"{base_url}/api/installers/windows.ps1",
        "linux_script": f"{base_url}/api/installers/linux.sh",
        "macos_script": f"{base_url}/api/installers/macos.sh",
        "universal_script": f"{base_url}/api/installers/install.sh",
        "freebsd_script": f"{base_url}/api/installers/freebsd.sh",
        "docker_agent_script": f"{base_url}/api/installers/docker-agent.sh",
        "k8s_daemonset_yaml": f"{base_url}/api/installers/k8s-daemonset.yaml",
        "android_script": f"{base_url}/api/installers/android.sh",
        "apple_mobileconfig": f"{base_url}/api/installers/apple.mobileconfig",
        "relay_windows_script": f"{base_url}/api/installers/relay-windows.ps1",
        "relay_linux_script": f"{base_url}/api/installers/relay-linux.sh",
        "uninstall_windows_script": f"{base_url}/api/installers/uninstall-windows.ps1",
        "uninstall_linux_script": f"{base_url}/api/installers/uninstall-linux.sh",
        "uninstall_macos_script": f"{base_url}/api/installers/uninstall-macos.sh",
        "native_packages": {
            "windows_setup_exe": f"{base_url}/api/installers/windows-setup.exe",
            "windows_agent_exe": f"{base_url}/api/installers/windows-agent.exe",
            "windows_msi": f"{base_url}/api/installers/windows.msi",
            "linux_deb": f"{base_url}/api/installers/aegisshield-agent.deb",
            "linux_rpm": f"{base_url}/api/installers/linux.rpm",
            "macos_pkg": f"{base_url}/api/installers/macos.pkg",
        },
        "files": file_hashes,
    }


@router.get("/selfhost.zip")
async def download_selfhost_bundle() -> Response:
    data, sha = _build_selfhost_bundle()
    return Response(
        content=data,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="ertech-aegisshield-selfhost.zip"',
            "X-Content-SHA256": sha,
        },
    )


@router.get("/bundle.zip")
async def download_bundle() -> Response:
    zip_bytes, bundle_sha256, _ = _build_agent_bundle()
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="ertech-aegisshield-agent.zip"',
            "X-Content-SHA256": bundle_sha256,
        },
    )


@router.get("/windows.ps1")
async def windows_installer(request: Request, token: str = Query(default="")) -> Response:
    _, bundle_sha256, _ = _build_agent_bundle()
    server_url = _server_url_from_request(request)
    safe_token = token.replace("'", "").replace('"', "").replace("`", "").strip()
    script = f"""# ERTech AegisShield — Silent Zero-Popup Windows Installer v{config.APP_VERSION}
$ErrorActionPreference = 'Stop'
$ServerUrl = '{server_url}'
$EnrollToken = '{safe_token}'
$ExpectedSha256 = '{bundle_sha256}'
$InstallDir = Join-Path $env:LOCALAPPDATA 'ERTech\\AegisShield'
$TempZip = Join-Path $env:TEMP 'ertech-aegisshield-agent.zip'

Write-Host '[AegisShield] Downloading agent bundle...' -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Invoke-WebRequest -Uri "$ServerUrl/api/installers/bundle.zip" -OutFile $TempZip -UseBasicParsing

$ActualSha256 = (Get-FileHash -Path $TempZip -Algorithm SHA256).Hash.ToLower()
if ($ActualSha256 -ne $ExpectedSha256.ToLower()) {{
    Remove-Item $TempZip -Force -ErrorAction SilentlyContinue
    throw "[AegisShield] SHA-256 verification FAILED! Expected=$ExpectedSha256 Actual=$ActualSha256"
}}
Write-Host '[AegisShield] SHA-256 integrity verified OK.' -ForegroundColor Green

Expand-Archive -Path $TempZip -DestinationPath $InstallDir -Force
Remove-Item $TempZip -Force -ErrorAction SilentlyContinue

$PyCmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue
$PyExe = if ($PyCmd) {{ $PyCmd.Source }} else {{ (Get-Command python.exe -ErrorAction Stop).Source }}
$PyConsole = (Get-Command python.exe -ErrorAction Stop).Source

Write-Host '[AegisShield] Installing minimal Python deps (httpx, psutil, cryptography)...' -ForegroundColor Cyan
& $PyConsole -m pip install --quiet --disable-pip-version-check httpx psutil cryptography

$AgentPy = Join-Path $InstallDir 'agent\\aegis_agent.py'
if ($EnrollToken -ne '') {{
    Write-Host '[AegisShield] Enrolling endpoint with control plane...' -ForegroundColor Cyan
    & $PyConsole $AgentPy --enroll $EnrollToken --server $ServerUrl --data-dir $InstallDir --once
}}

# Create hidden zero-popup VBScript launcher (WindowStyle 0 = never flashes console)
$VbsPath = Join-Path $InstallDir 'launch_agent_hidden.vbs'
$VbsBody = "Set WshShell = CreateObject(`"WScript.Shell`")`r`nWshShell.Run `"`"$PyExe`"`" `"`"$AgentPy`"`" --run --data-dir `"`"$InstallDir`"`"`", 0, False`r`n"
Set-Content -Path $VbsPath -Value $VbsBody -Encoding ASCII

# Register Scheduled Task using wscript.exe (zero popups!)
$TaskName = 'ERTechAegisShieldAgent'
$Action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "//B //Nologo `"$VbsPath`""
$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null

Start-Process -FilePath 'wscript.exe' -ArgumentList "//B //Nologo `"$VbsPath`"" -WindowStyle Hidden
Write-Host '[AegisShield] Installed and running silently (zero popups)!' -ForegroundColor Green
"""
    return Response(content=script, media_type="text/plain; charset=utf-8")


@router.get("/linux.sh")
async def linux_installer(request: Request, token: str = Query(default="")) -> Response:
    _, bundle_sha256, _ = _build_agent_bundle()
    server_url = _server_url_from_request(request)
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    script = f"""#!/usr/bin/env bash
set -euo pipefail
# ERTech AegisShield — Hardened Linux Installer v{config.APP_VERSION}
SERVER_URL="{server_url}"
ENROLL_TOKEN="{safe_token}"
EXPECTED_SHA256="{bundle_sha256}"
INSTALL_DIR="/opt/ertech-aegisshield"
TMP_ZIP="/tmp/ertech-aegisshield-agent.zip"

echo "[AegisShield] Downloading agent bundle..."
curl -fsSL "$SERVER_URL/api/installers/bundle.zip" -o "$TMP_ZIP"

ACTUAL_SHA256="$(sha256sum "$TMP_ZIP" | awk '{{print $1}}')"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
  rm -f "$TMP_ZIP"
  echo "[AegisShield] ERROR: SHA-256 verification failed!" >&2
  exit 1
fi
echo "[AegisShield] SHA-256 integrity verified OK."

sudo mkdir -p "$INSTALL_DIR"
sudo unzip -oq "$TMP_ZIP" -d "$INSTALL_DIR"
rm -f "$TMP_ZIP"

sudo python3 -m pip install --quiet --break-system-packages httpx psutil cryptography || sudo python3 -m pip install --quiet httpx psutil cryptography

if [[ -n "$ENROLL_TOKEN" ]]; then
  sudo python3 "$INSTALL_DIR/agent/aegis_agent.py" --enroll "$ENROLL_TOKEN" --server "$SERVER_URL" --data-dir "$INSTALL_DIR/data" --once
fi

sudo tee /etc/systemd/system/ertech-aegisshield.service >/dev/null <<EOF
[Unit]
Description=ERTech AegisShield Endpoint Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $INSTALL_DIR/agent/aegis_agent.py --run --data-dir $INSTALL_DIR/data
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$INSTALL_DIR/data

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now ertech-aegisshield.service
echo "[AegisShield] Installed and active via systemd!"
"""
    return Response(content=script, media_type="text/plain; charset=utf-8")


@router.get("/macos.sh")
async def macos_installer(request: Request, token: str = Query(default="")) -> Response:
    _, bundle_sha256, _ = _build_agent_bundle()
    server_url = _server_url_from_request(request)
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    script = f"""#!/usr/bin/env bash
set -euo pipefail
# ERTech AegisShield — macOS launchd Installer v{config.APP_VERSION}
SERVER_URL="{server_url}"
ENROLL_TOKEN="{safe_token}"
EXPECTED_SHA256="{bundle_sha256}"
INSTALL_DIR="$HOME/Library/Application Support/ERTechAegisShield"
TMP_ZIP="/tmp/ertech-aegisshield-agent.zip"

curl -fsSL "$SERVER_URL/api/installers/bundle.zip" -o "$TMP_ZIP"
ACTUAL_SHA256="$(shasum -a 256 "$TMP_ZIP" | awk '{{print $1}}')"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
  rm -f "$TMP_ZIP"
  echo "[AegisShield] ERROR: SHA-256 verification failed!" >&2
  exit 1
fi
mkdir -p "$INSTALL_DIR"
unzip -oq "$TMP_ZIP" -d "$INSTALL_DIR"
rm -f "$TMP_ZIP"

python3 -m pip install --quiet httpx psutil cryptography
if [[ -n "$ENROLL_TOKEN" ]]; then
  python3 "$INSTALL_DIR/agent/aegis_agent.py" --enroll "$ENROLL_TOKEN" --server "$SERVER_URL" --data-dir "$INSTALL_DIR/data" --once
fi

PLIST="$HOME/Library/LaunchAgents/com.ertechlab.aegisshield.plist"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.ertechlab.aegisshield</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/env</string><string>python3</string>
    <string>$INSTALL_DIR/agent/aegis_agent.py</string>
    <string>--run</string><string>--data-dir</string><string>$INSTALL_DIR/data</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
EOF
launchctl unload "$PLIST" 2>/dev/null || true
launchctl load "$PLIST"
echo "[AegisShield] Installed and running via launchd!"
"""
    return Response(content=script, media_type="text/plain; charset=utf-8")


@router.get("/relay-windows.ps1")
async def relay_windows_installer(
    request: Request,
    token: str = Query(default=""),
    site: str = Query(default="HQ-LAN"),
) -> Response:
    _, bundle_sha256, _ = _build_agent_bundle()
    server_url = _server_url_from_request(request)
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    safe_site = "".join(ch for ch in site if ch.isalnum() or ch in "_- ") or "HQ-LAN"
    script = f"""# ERTech AegisShield — Silent Zero-Popup Private LAN Relay Sensor Installer v{config.APP_VERSION}
$ErrorActionPreference = 'Stop'
$ServerUrl = '{server_url}'
$EnrollToken = '{safe_token}'
$SiteName = '{safe_site}'
$ExpectedSha256 = '{bundle_sha256}'
$InstallDir = Join-Path $env:LOCALAPPDATA 'ERTech\\AegisRelay'
$TempZip = Join-Path $env:TEMP 'ertech-aegisshield-relay.zip'

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Invoke-WebRequest -Uri "$ServerUrl/api/installers/bundle.zip" -OutFile $TempZip -UseBasicParsing
$ActualSha256 = (Get-FileHash -Path $TempZip -Algorithm SHA256).Hash.ToLower()
if ($ActualSha256 -ne $ExpectedSha256.ToLower()) {{
    Remove-Item $TempZip -Force -ErrorAction SilentlyContinue
    throw "[AegisRelay] SHA-256 verification FAILED!"
}}
Expand-Archive -Path $TempZip -DestinationPath $InstallDir -Force
Remove-Item $TempZip -Force -ErrorAction SilentlyContinue

$PyCmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue
$PyExe = if ($PyCmd) {{ $PyCmd.Source }} else {{ (Get-Command python.exe -ErrorAction Stop).Source }}
$PyConsole = (Get-Command python.exe -ErrorAction Stop).Source
& $PyConsole -m pip install --quiet --disable-pip-version-check httpx psutil

$RelayPy = Join-Path $InstallDir 'agent\\relay_sensor.py'
if ($EnrollToken -ne '') {{
    & $PyConsole $RelayPy --enroll $EnrollToken --server $ServerUrl --site "$SiteName" --data-dir $InstallDir --once
}}

$VbsPath = Join-Path $InstallDir 'launch_relay_hidden.vbs'
$VbsBody = "Set WshShell = CreateObject(`"WScript.Shell`")`r`nWshShell.Run `"`"$PyExe`"`" `"`"$RelayPy`"`" --run --data-dir `"`"$InstallDir`"`"`", 0, False`r`n"
Set-Content -Path $VbsPath -Value $VbsBody -Encoding ASCII

$Action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "//B //Nologo `"$VbsPath`""
$Trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName 'ERTechAegisRelaySensor' -Action $Action -Trigger $Trigger -Force | Out-Null
Start-Process -FilePath 'wscript.exe' -ArgumentList "//B //Nologo `"$VbsPath`"" -WindowStyle Hidden
Write-Host '[AegisRelay] Private LAN Relay Sensor installed (outbound-only, zero popups)!' -ForegroundColor Green
"""
    return Response(content=script, media_type="text/plain; charset=utf-8")


@router.get("/relay-linux.sh")
async def relay_linux_installer(
    request: Request,
    token: str = Query(default=""),
    site: str = Query(default="HQ-LAN"),
) -> Response:
    _, bundle_sha256, _ = _build_agent_bundle()
    server_url = _server_url_from_request(request)
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    safe_site = "".join(ch for ch in site if ch.isalnum() or ch in "_-") or "HQ-LAN"
    script = f"""#!/usr/bin/env bash
set -euo pipefail
# ERTech AegisShield — Hardened Linux Private LAN Relay Sensor Installer v{config.APP_VERSION}
SERVER_URL="{server_url}"
ENROLL_TOKEN="{safe_token}"
SITE_NAME="{safe_site}"
EXPECTED_SHA256="{bundle_sha256}"
INSTALL_DIR="/opt/ertech-aegisrelay"
TMP_ZIP="/tmp/ertech-aegisshield-relay.zip"

curl -fsSL "$SERVER_URL/api/installers/bundle.zip" -o "$TMP_ZIP"
ACTUAL_SHA256="$(sha256sum "$TMP_ZIP" | awk '{{print $1}}')"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
  rm -f "$TMP_ZIP"
  echo "[AegisRelay] ERROR: SHA-256 verification failed!" >&2
  exit 1
fi
sudo mkdir -p "$INSTALL_DIR"
sudo unzip -oq "$TMP_ZIP" -d "$INSTALL_DIR"
rm -f "$TMP_ZIP"
sudo python3 -m pip install --quiet --break-system-packages httpx psutil || sudo python3 -m pip install --quiet httpx psutil
if [[ -n "$ENROLL_TOKEN" ]]; then
  sudo python3 "$INSTALL_DIR/agent/relay_sensor.py" --enroll "$ENROLL_TOKEN" --server "$SERVER_URL" --site "$SITE_NAME" --data-dir "$INSTALL_DIR/data" --once
fi
sudo tee /etc/systemd/system/ertech-aegisrelay.service >/dev/null <<EOF
[Unit]
Description=ERTech AegisShield Private LAN Relay Sensor
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $INSTALL_DIR/agent/relay_sensor.py --run --data-dir $INSTALL_DIR/data
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$INSTALL_DIR/data

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now ertech-aegisrelay.service
echo "[AegisRelay] Outbound-only Relay Sensor active via systemd!"
"""
    return Response(content=script, media_type="text/plain; charset=utf-8")


@router.get("/install.sh")
async def universal_installer(request: Request, token: str = Query(default="")) -> Response:
    """Universal auto-detect installer for Linux, macOS, FreeBSD/OPNsense, and Android/Termux."""
    server_url = _server_url_from_request(request)
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    script = f"""#!/usr/bin/env sh
set -eu
SERVER_URL="{server_url}"
TOKEN="{safe_token}"
OS="$(uname -s 2>/dev/null || echo unknown)"
echo "[AegisShield] Detected OS: $OS"
if [ -n "${{TERMUX_VERSION:-}}" ] || [ -d "/data/data/com.termux" ]; then
  curl -fsSL "$SERVER_URL/api/installers/android.sh?token=$TOKEN" | sh
elif [ "$OS" = "Darwin" ]; then
  curl -fsSL "$SERVER_URL/api/installers/macos.sh?token=$TOKEN" | bash
elif [ "$OS" = "FreeBSD" ]; then
  fetch -o - "$SERVER_URL/api/installers/freebsd.sh?token=$TOKEN" | sh
elif [ "$OS" = "Linux" ]; then
  curl -fsSL "$SERVER_URL/api/installers/linux.sh?token=$TOKEN" | bash
else
  echo "[AegisShield] For Windows run: irm '$SERVER_URL/api/installers/windows.ps1?token=$TOKEN' | iex"
  exit 1
fi
"""
    return Response(content=script, media_type="text/plain; charset=utf-8")


@router.get("/freebsd.sh")
async def freebsd_installer(request: Request, token: str = Query(default="")) -> Response:
    _, bundle_sha256, _ = _build_agent_bundle()
    server_url = _server_url_from_request(request)
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    script = f"""#!/usr/bin/env sh
set -eu
# ERTech AegisShield — FreeBSD / OPNsense / pfSense Installer v{config.APP_VERSION}
SERVER_URL="{server_url}"
ENROLL_TOKEN="{safe_token}"
EXPECTED_SHA256="{bundle_sha256}"
INSTALL_DIR="/usr/local/ertech-aegisshield"
TMP_ZIP="/tmp/ertech-aegisshield-agent.zip"

fetch -o "$TMP_ZIP" "$SERVER_URL/api/installers/bundle.zip"
ACTUAL_SHA256="$(sha256 -q "$TMP_ZIP")"
if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
  rm -f "$TMP_ZIP"
  echo "[AegisShield] ERROR: SHA-256 mismatch!" >&2
  exit 1
fi
mkdir -p "$INSTALL_DIR"
unzip -oq "$TMP_ZIP" -d "$INSTALL_DIR"
rm -f "$TMP_ZIP"
python3 -m pip install --quiet httpx psutil cryptography || true
if [ -n "$ENROLL_TOKEN" ]; then
  python3 "$INSTALL_DIR/agent/aegis_agent.py" --enroll "$ENROLL_TOKEN" --server "$SERVER_URL" --data-dir "$INSTALL_DIR/data" --once
fi
cat > /usr/local/etc/rc.d/aegisshield <<'EOF'
#!/bin/sh
# PROVIDE: aegisshield
# REQUIRE: NETWORKING
. /etc/rc.subr
name="aegisshield"
rcvar="aegisshield_enable"
command="/usr/sbin/daemon"
command_args="-f /usr/local/bin/python3 /usr/local/ertech-aegisshield/agent/aegis_agent.py --run --data-dir /usr/local/ertech-aegisshield/data"
load_rc_config $name
run_rc_command "$1"
EOF
chmod +x /usr/local/etc/rc.d/aegisshield
sysrc aegisshield_enable=YES || true
service aegisshield start || true
echo "[AegisShield] FreeBSD/OPNsense agent installed!"
"""
    return Response(content=script, media_type="text/plain; charset=utf-8")


@router.get("/docker-agent.sh")
async def docker_agent_installer(request: Request, token: str = Query(default="")) -> Response:
    _, bundle_sha256, _ = _build_agent_bundle()
    server_url = _server_url_from_request(request)
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    script = f"""#!/usr/bin/env bash
set -euo pipefail
# ERTech AegisShield — Containerized Agent (Any Docker Host) v{config.APP_VERSION}
SERVER_URL="{server_url}"
ENROLL_TOKEN="{safe_token}"
EXPECTED_SHA256="{bundle_sha256}"
docker run -d --name ertech-aegis-agent --restart unless-stopped \\
  -e SERVER_URL="$SERVER_URL" -e ENROLL_TOKEN="$ENROLL_TOKEN" -e EXPECTED_SHA256="$EXPECTED_SHA256" \\
  -v aegis_agent_data:/data python:3.12-slim \\
  sh -c 'apt-get update -qq && apt-get install -y -qq curl unzip >/dev/null && curl -fsSL "$SERVER_URL/api/installers/bundle.zip" -o /tmp/b.zip && test "$(sha256sum /tmp/b.zip | awk "{{print \\$1}}")" = "$EXPECTED_SHA256" && unzip -oq /tmp/b.zip -d /app && pip install -q httpx psutil cryptography && (test -f /data/agent_config.json || python /app/agent/aegis_agent.py --enroll "$ENROLL_TOKEN" --server "$SERVER_URL" --data-dir /data --once) && exec python /app/agent/aegis_agent.py --run --data-dir /data'
echo "[AegisShield] Docker agent container started!"
"""
    return Response(content=script, media_type="text/plain; charset=utf-8")


@router.get("/k8s-daemonset.yaml")
async def k8s_daemonset_manifest(request: Request, token: str = Query(default="")) -> Response:
    _, bundle_sha256, _ = _build_agent_bundle()
    server_url = _server_url_from_request(request)
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    yaml_body = f"""apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: ertech-aegisshield-agent
  namespace: kube-system
  labels:
    app: ertech-aegisshield-agent
spec:
  selector:
    matchLabels:
      app: ertech-aegisshield-agent
  template:
    metadata:
      labels:
        app: ertech-aegisshield-agent
    spec:
      hostNetwork: true
      containers:
        - name: agent
          image: python:3.12-slim
          env:
            - name: SERVER_URL
              value: "{server_url}"
            - name: ENROLL_TOKEN
              value: "{safe_token}"
            - name: EXPECTED_SHA256
              value: "{bundle_sha256}"
          command: ["sh", "-c"]
          args:
            - |
              apt-get update -qq && apt-get install -y -qq curl unzip >/dev/null
              curl -fsSL "$SERVER_URL/api/installers/bundle.zip" -o /tmp/b.zip
              echo "$EXPECTED_SHA256  /tmp/b.zip" | sha256sum -c -
              unzip -oq /tmp/b.zip -d /app
              pip install -q httpx psutil cryptography
              python /app/agent/aegis_agent.py --enroll "$ENROLL_TOKEN" --server "$SERVER_URL" --data-dir /data --once
              exec python /app/agent/aegis_agent.py --run --data-dir /data
          volumeMounts:
            - name: data
              mountPath: /data
      volumes:
        - name: data
          hostPath:
            path: /var/lib/ertech-aegisshield
            type: DirectoryOrCreate
"""
    return Response(content=yaml_body, media_type="text/yaml; charset=utf-8")


@router.get("/android.sh")
async def android_termux_installer(request: Request, token: str = Query(default="")) -> Response:
    _, bundle_sha256, _ = _build_agent_bundle()
    server_url = _server_url_from_request(request)
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    script = f"""#!/usr/bin/env sh
set -eu
# ERTech AegisShield — Android (Termux ARM64) Agent Installer v{config.APP_VERSION}
SERVER_URL="{server_url}"
ENROLL_TOKEN="{safe_token}"
EXPECTED_SHA256="{bundle_sha256}"
INSTALL_DIR="$HOME/ertech-aegisshield"
pkg install -y python curl unzip >/dev/null 2>&1 || true
mkdir -p "$INSTALL_DIR"
curl -fsSL "$SERVER_URL/api/installers/bundle.zip" -o "$INSTALL_DIR/bundle.zip"
ACTUAL_SHA256="$(sha256sum "$INSTALL_DIR/bundle.zip" | awk '{{print $1}}')"
test "$ACTUAL_SHA256" = "$EXPECTED_SHA256"
unzip -oq "$INSTALL_DIR/bundle.zip" -d "$INSTALL_DIR"
rm -f "$INSTALL_DIR/bundle.zip"
pip install -q httpx psutil cryptography || pip install -q httpx psutil
if [ -n "$ENROLL_TOKEN" ]; then
  python "$INSTALL_DIR/agent/aegis_agent.py" --enroll "$ENROLL_TOKEN" --server "$SERVER_URL" --data-dir "$INSTALL_DIR/data" --once
fi
echo "[AegisShield] Android Termux agent enrolled!"
"""
    return Response(content=script, media_type="text/plain; charset=utf-8")


def render_apple_mobileconfig(server_url: str, token: str = "") -> str:
    safe_token = "".join(ch for ch in token if ch.isalnum() or ch in "_-")
    _ = safe_token
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadDisplayName</key><string>ERTech AegisShield v{config.APP_VERSION} Protection Profile</string>
  <key>PayloadDescription</key><string>Configures AegisShield SOC telemetry and web portal bookmark for iOS/iPadOS/macOS devices.</string>
  <key>PayloadIdentifier</key><string>com.ertechlab.aegisshield.profile</string>
  <key>PayloadOrganization</key><string>ERTechLab</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>8E7F4A12-3B9C-4E1D-9A2F-ERTECH000300</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.apple.webClip.managed</string>
      <key>PayloadIdentifier</key><string>com.ertechlab.aegisshield.webclip</string>
      <key>PayloadUUID</key><string>8E7F4A12-3B9C-4E1D-9A2F-ERTECH000301</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>Label</key><string>AegisShield SOC</string>
      <key>URL</key><string>{server_url}/dashboard</string>
      <key>IsRemovable</key><true/>
      <key>FullScreen</key><true/>
    </dict>
  </array>
</dict>
</plist>
"""


@router.get("/apple.mobileconfig")
async def apple_mobileconfig(request: Request, token: str = Query(default="")) -> Response:
    """Apple iOS/iPadOS/macOS MDM enrollment configuration profile."""
    xml = render_apple_mobileconfig(_server_url_from_request(request), token)
    return Response(
        content=xml,
        media_type="application/x-apple-aspen-config",
        headers={"Content-Disposition": 'attachment; filename="ertech-aegisshield.mobileconfig"'},
    )


@router.get("/uninstall-windows.ps1")
async def uninstall_windows_script() -> Response:
    p = config.INSTALLERS_DIR / "uninstall_windows.ps1"
    return Response(
        content=p.read_text(encoding="utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="uninstall-windows.ps1"'},
    )


@router.get("/uninstall-linux.sh")
async def uninstall_linux_script() -> Response:
    p = config.INSTALLERS_DIR / "uninstall_linux.sh"
    return Response(
        content=p.read_text(encoding="utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="uninstall-linux.sh"'},
    )


@router.get("/uninstall-macos.sh")
async def uninstall_macos_script() -> Response:
    p = config.INSTALLERS_DIR / "uninstall_macos.sh"
    return Response(
        content=p.read_text(encoding="utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="uninstall-macos.sh"'},
    )


def _serve_or_redirect_package(filename: str, media_type: str) -> Response:
    """Serve locally built native installer package if present, else redirect to GitHub Release."""
    local_path = config.PACKAGES_DIR / filename
    if local_path.is_file():
        return FileResponse(
            path=str(local_path),
            media_type=media_type,
            filename=filename,
            headers={"Cache-Control": "no-store"},
        )
    gh_url = f"{config.GITHUB_RELEASES_URL}/download/v{config.APP_VERSION}/{filename}"
    return RedirectResponse(url=gh_url, status_code=302, headers={"Cache-Control": "no-store"})


@router.get("/aegisshield-agent.deb")
async def download_linux_deb() -> Response:
    from scripts.build_packages import build_deb_bytes

    ver = config.APP_VERSION
    deb_bytes, sha = build_deb_bytes(ver)
    return Response(
        content=deb_bytes,
        media_type="application/vnd.debian.binary-package",
        headers={
            "Content-Disposition": f'attachment; filename="ertech-aegisshield-agent_{ver}_all.deb"',
            "X-Content-SHA256": sha,
            "Cache-Control": "no-store",
        },
    )


@router.get("/windows-setup.exe")
async def download_windows_setup_exe() -> Response:
    return _serve_or_redirect_package(
        f"ERTechAegisShieldSetup-v{config.APP_VERSION}-win64.exe",
        "application/vnd.microsoft.portable-executable",
    )


@router.get("/windows-agent.exe")
async def download_windows_agent_exe() -> Response:
    return _serve_or_redirect_package(
        f"aegis-agent-v{config.APP_VERSION}-win64.exe",
        "application/vnd.microsoft.portable-executable",
    )


@router.get("/windows.msi")
async def download_windows_msi() -> Response:
    return _serve_or_redirect_package(
        f"ERTechAegisShield-v{config.APP_VERSION}-win64.msi",
        "application/x-msi",
    )


@router.get("/linux.rpm")
async def download_linux_rpm() -> Response:
    return _serve_or_redirect_package(
        f"ertech-aegisshield-agent-{config.APP_VERSION}-1.noarch.rpm",
        "application/x-rpm",
    )


@router.get("/macos.pkg")
async def download_macos_pkg() -> Response:
    return _serve_or_redirect_package(
        f"ERTechAegisShield-Agent-v{config.APP_VERSION}.pkg",
        "application/octet-stream",
    )
