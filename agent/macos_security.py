"""Native macOS security telemetry (Firewall, Gatekeeper, SIP, FileVault, LaunchAgents)."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path
from typing import Any

from agent.proc_utils import run_hidden


def collect_macos_posture() -> dict[str, Any]:
    if platform.system() != "Darwin":
        return {"supported": False}
    info: dict[str, Any] = {"supported": True}

    # Application Firewall
    fw_bin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    if Path(fw_bin).exists():
        try:
            proc = run_hidden([fw_bin, "--getglobalstate"], capture_output=True, text=True, timeout=6)
            info["firewall_enabled"] = "enabled" in (proc.stdout or "").lower()
        except Exception:
            info["firewall_enabled"] = None

    # Gatekeeper
    if shutil.which("spctl"):
        try:
            proc = run_hidden(["spctl", "--status"], capture_output=True, text=True, timeout=6)
            info["gatekeeper_enabled"] = "enabled" in (proc.stdout or "").lower()
        except Exception:
            info["gatekeeper_enabled"] = None

    # System Integrity Protection (SIP)
    if shutil.which("csrutil"):
        try:
            proc = run_hidden(["csrutil", "status"], capture_output=True, text=True, timeout=6)
            info["sip_enabled"] = "enabled" in (proc.stdout or "").lower()
        except Exception:
            info["sip_enabled"] = None

    # FileVault disk encryption
    if shutil.which("fdesetup"):
        try:
            proc = run_hidden(["fdesetup", "status"], capture_output=True, text=True, timeout=6)
            info["filevault_on"] = "on" in (proc.stdout or "").lower()
        except Exception:
            info["filevault_on"] = None

    # LaunchAgents persistence count
    la_dir = Path.home() / "Library" / "LaunchAgents"
    info["launch_agents_count"] = len(list(la_dir.glob("*.plist"))) if la_dir.exists() else 0
    return info


def compute_macos_score(posture: dict[str, Any]) -> int:
    score = 100
    if posture.get("firewall_enabled") is False:
        score -= 25
    if posture.get("gatekeeper_enabled") is False:
        score -= 20
    if posture.get("sip_enabled") is False:
        score -= 25
    if posture.get("filevault_on") is False:
        score -= 15
    return max(0, min(100, score))
