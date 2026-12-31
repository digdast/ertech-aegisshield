"""Idempotent deployer for ERTech AegisShield v3.4.0 (security.ertechlab.com) -> LXC 9003 on pve-01."""

from __future__ import annotations

import argparse
import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

LOCAL_DIR = Path(__file__).resolve().parent
PVE_HOST = "pve-01"
VMID = 9003
REMOTE_APP_DIR = "/opt/ertech-aegisshield"
REMOTE_DATA_DIR = "/var/lib/ertech-aegisshield"
REMOTE_ENV_FILE = "/etc/ertech-aegisshield.env"

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _run(cmd: list[str], input_bytes: bytes | None = None, timeout: int = 180) -> subprocess.CompletedProcess[bytes]:
    kwargs: dict = {"input": input_bytes, "capture_output": True, "timeout": timeout}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    return subprocess.run(cmd, **kwargs)


DEFAULT_ENV = """AEGIS_MODE=hybrid
AEGIS_HOST=0.0.0.0
AEGIS_PORT=8448
AEGIS_PUBLIC_URL=https://security.ertechlab.com
AEGIS_COOKIE_SECURE=true
AEGIS_DATA_DIR=/var/lib/ertech-aegisshield
AEGIS_OLLAMA_URL=http://192.168.0.17:11434
AEGIS_OLLAMA_MODEL=qwen3-coder:30b
AEGIS_AI_SCHEDULER_ENABLED=true
AEGIS_AI_QA_INTERVAL_SEC=900
AEGIS_AI_INTEL_INTERVAL_SEC=1800
"""

SYSTEMD_UNIT = """[Unit]
Description=ERTech AegisShield v3.0 Unified Security Suite (security.ertechlab.com)
After=network-online.target vlan-dashboard-ips.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/ertech-aegisshield
EnvironmentFile=/etc/ertech-aegisshield.env
ExecStart=/opt/ertech-aegisshield/.venv/bin/uvicorn server.main:app --host 0.0.0.0 --port 8448
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""


def build_tar() -> bytes:
    buf = io.BytesIO()
    include_dirs = {"server", "agent", "installers", "signatures", "web", "tests", "docs", "scripts"}
    include_files = {"requirements.txt", "Dockerfile", "docker-compose.yml", ".env.example", "README.md", "CHANGELOG.md", "LICENSE"}
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for item in sorted(LOCAL_DIR.iterdir()):
            if item.name in include_files and item.is_file():
                tf.add(item, arcname=item.name)
            elif item.name in include_dirs and item.is_dir():
                for root, dirs, files in os.walk(item):
                    dirs[:] = [d for d in dirs if d not in ("__pycache__", ".venv", ".git", ".pytest_cache")]
                    for fn in files:
                        if fn.endswith((".pyc", ".pyo")):
                            continue
                        full = Path(root) / fn
                        rel = str(full.relative_to(LOCAL_DIR)).replace("\\", "/")
                        tf.add(full, arcname=rel)
    return buf.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy ERTech AegisShield to LXC 9003 (security.ertechlab.com)")
    parser.add_argument("--update-env", action="store_true", help="Overwrite /etc/ertech-aegisshield.env")
    args = parser.parse_args()

    print("[1/5] Packing ertech-aegisshield bundle...")
    payload = build_tar()
    print(f"      Bundle size: {len(payload):,} bytes")

    print(f"[2/5] Ensuring directories & extracting into LXC {VMID} ({PVE_HOST}:{REMOTE_APP_DIR})...")
    prep = _run(["ssh", "-o", "BatchMode=yes", PVE_HOST, f"pct exec {VMID} -- mkdir -p {REMOTE_APP_DIR} {REMOTE_DATA_DIR}"])
    if prep.returncode != 0:
        print("MKDIR FAILED:", prep.stderr.decode(errors="ignore"))
        return 1

    ext = _run(["ssh", "-o", "BatchMode=yes", PVE_HOST, f"pct exec {VMID} -- tar -xzf - -C {REMOTE_APP_DIR}"], input_bytes=payload)
    if ext.returncode != 0:
        print("EXTRACT FAILED:", ext.stderr.decode(errors="ignore"))
        return 1

    print("[3/5] Bootstrapping Python venv & installing dependencies...")
    venv_script = f"""set -euo pipefail
if ! python3 -m venv --help >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv python3-pip
fi
if [ ! -x {REMOTE_APP_DIR}/.venv/bin/uvicorn ]; then
  python3 -m venv {REMOTE_APP_DIR}/.venv
fi
{REMOTE_APP_DIR}/.venv/bin/pip install --quiet --upgrade pip
{REMOTE_APP_DIR}/.venv/bin/pip install --quiet -r {REMOTE_APP_DIR}/requirements.txt
"""
    p_venv = _run(["ssh", "-o", "BatchMode=yes", PVE_HOST, f"pct exec {VMID} -- bash -s"], input_bytes=venv_script.encode("utf-8"), timeout=240)
    if p_venv.returncode != 0:
        print("VENV FAILED:", p_venv.stderr.decode(errors="ignore"))
        print(p_venv.stdout.decode(errors="ignore"))
        return 1

    print("[4/5] Configuring /etc/ertech-aegisshield.env (chmod 600)...")
    env_check = f"""set -euo pipefail
if [ ! -f {REMOTE_ENV_FILE} ] || [ "{1 if args.update_env else 0}" = "1" ]; then
  cat > {REMOTE_ENV_FILE} << 'ENVEOF'
{DEFAULT_ENV.strip()}
ENVEOF
  chmod 600 {REMOTE_ENV_FILE}
  echo "ENV_WRITTEN"
else
  echo "ENV_KEPT"
fi
"""
    p_env = _run(["ssh", "-o", "BatchMode=yes", PVE_HOST, f"pct exec {VMID} -- bash -s"], input_bytes=env_check.encode("utf-8"))
    print("     ", p_env.stdout.decode(errors="ignore").strip())
    if p_env.returncode != 0:
        print("ENV FAILED:", p_env.stderr.decode(errors="ignore"))
        return 1

    print("[5/5] Installing systemd service & verifying health...")
    svc_script = f"""set -euo pipefail
cat > /etc/systemd/system/ertech-aegisshield.service << 'UNIT'
{SYSTEMD_UNIT.strip()}
UNIT
systemctl daemon-reload
systemctl enable ertech-aegisshield.service
systemctl restart ertech-aegisshield.service
for i in $(seq 1 15); do
  if curl -sf http://127.0.0.1:8448/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
echo -n "aegis: "; systemctl is-active ertech-aegisshield.service
echo -n "vlan-dashboard: "; systemctl is-active vlan-dashboard.service
echo -n "healthz: "; curl -sf http://127.0.0.1:8448/healthz; echo ""
"""
    p_svc = _run(["ssh", "-o", "BatchMode=yes", PVE_HOST, f"pct exec {VMID} -- bash -s"], input_bytes=svc_script.encode("utf-8"), timeout=60)
    print(p_svc.stdout.decode(errors="ignore"))
    if p_svc.returncode != 0:
        print("SERVICE FAILED:", p_svc.stderr.decode(errors="ignore"))
        return 1
    print("[OK] ERTech AegisShield deployed on LXC 9003 (192.168.0.59:8448)!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
