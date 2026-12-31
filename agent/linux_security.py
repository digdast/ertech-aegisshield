"""Linux/macOS security telemetry and safe host-isolation helpers."""

from __future__ import annotations

import ipaddress
import os
import shutil
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from agent.proc_utils import run_hidden


def collect_firewall_status() -> dict[str, Any]:
    if os.name == "nt":
        return {"supported": False}
    if shutil.which("ufw"):
        proc = run_hidden(["ufw", "status"], capture_output=True, text=True, timeout=6)
        out = (proc.stdout or "").lower()
        return {"supported": True, "backend": "ufw", "active": "status: active" in out, "summary": out[:200]}
    if shutil.which("nft"):
        proc = run_hidden(["nft", "list", "ruleset"], capture_output=True, text=True, timeout=6)
        return {"supported": True, "backend": "nftables", "active": proc.returncode == 0 and bool((proc.stdout or "").strip())}
    if shutil.which("iptables"):
        proc = run_hidden(["iptables", "-L", "-n"], capture_output=True, text=True, timeout=6)
        return {"supported": True, "backend": "iptables", "active": proc.returncode == 0}
    return {"supported": False, "active": False}


def collect_clamav_status() -> dict[str, Any]:
    clamd = shutil.which("clamd") is not None
    clamscan = shutil.which("clamscan") is not None
    return {"clamd_installed": clamd, "clamscan_installed": clamscan, "active": clamd or clamscan}


def collect_ssh_hygiene() -> dict[str, Any]:
    cfg = Path("/etc/ssh/sshd_config")
    if not cfg.exists():
        return {"present": False}
    try:
        text = cfg.read_text(encoding="utf-8", errors="ignore")
        permit_root = "yes" in [
            l.split()[-1].lower() for l in text.splitlines() if l.strip().lower().startswith("permitrootlogin")
        ]
        password_auth = "no" not in [
            l.split()[-1].lower() for l in text.splitlines() if l.strip().lower().startswith("passwordauthentication")
        ]
        return {"present": True, "permit_root_login": permit_root, "password_auth_enabled": password_auth}
    except OSError:
        return {"present": True, "permission_limited": True}


def collect_auth_failures(limit: int = 20) -> list[dict[str, str]]:
    log_path = Path("/var/log/auth.log")
    if not log_path.exists():
        return []
    import re

    ip_re = re.compile(r"from\s+(\d{1,3}(?:\.\d{1,3}){3})")
    fails: list[dict[str, str]] = []
    try:
        lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-400:]
        for line in reversed(lines):
            if "Failed password" in line:
                m = ip_re.search(line)
                if m:
                    fails.append({"src_ip": m.group(1), "line": line[:160]})
                    if len(fails) >= limit:
                        break
    except OSError:
        pass
    return fails


def isolate_host(server_url: str) -> dict[str, Any]:
    if os.name == "nt":
        return {"ok": False, "error": "POSIX only"}
    host = urlparse(server_url).hostname or ""
    try:
        allowed_ip = str(ipaddress.ip_address(socket.gethostbyname(host)))
    except Exception:
        return {"ok": False, "error": "Invalid control-plane IP"}
    if not shutil.which("iptables"):
        return {"ok": False, "error": "iptables not available"}
    cmds = [
        ["iptables", "-N", "AEGIS_ISOLATE"],
        ["iptables", "-F", "AEGIS_ISOLATE"],
        ["iptables", "-A", "AEGIS_ISOLATE", "-d", allowed_ip, "-j", "ACCEPT"],
        ["iptables", "-A", "AEGIS_ISOLATE", "-s", allowed_ip, "-j", "ACCEPT"],
        ["iptables", "-A", "AEGIS_ISOLATE", "-o", "lo", "-j", "ACCEPT"],
        ["iptables", "-A", "AEGIS_ISOLATE", "-j", "DROP"],
    ]
    for c in cmds:
        run_hidden(c, capture_output=True, text=True, timeout=6)
    run_hidden(["iptables", "-I", "OUTPUT", "1", "-j", "AEGIS_ISOLATE"], capture_output=True, text=True, timeout=6)
    return {"ok": True, "allowed_ip": allowed_ip}


def unisolate_host() -> dict[str, Any]:
    if os.name == "nt" or not shutil.which("iptables"):
        return {"ok": False, "error": "iptables not available"}
    run_hidden(["iptables", "-D", "OUTPUT", "-j", "AEGIS_ISOLATE"], capture_output=True, text=True, timeout=6)
    run_hidden(["iptables", "-F", "AEGIS_ISOLATE"], capture_output=True, text=True, timeout=6)
    run_hidden(["iptables", "-X", "AEGIS_ISOLATE"], capture_output=True, text=True, timeout=6)
    return {"ok": True}
