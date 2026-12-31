"""Zero-popup native Windows Security, Firewall, ASR, and persistence telemetry/remediation."""

from __future__ import annotations

import ipaddress
import json
import os
from typing import Any
from urllib.parse import urlparse

from agent.proc_utils import run_hidden

def _powershell_exe() -> str:
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    full = os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return full if os.path.exists(full) else "powershell.exe"


PS_PREFIX = [
    _powershell_exe(),
    "-NoProfile",
    "-NonInteractive",
    "-WindowStyle",
    "Hidden",
    "-ExecutionPolicy",
    "Bypass",
    "-Command",
]


def _is_permission_limited(output: str) -> bool:
    low = (output or "").lower()
    return any(tok in low for tok in ("access is denied", "0x80070005", "permissiondenied", "requires elevation"))


def _run_ps_json(script: str, timeout: int = 12) -> Any:
    if os.name != "nt":
        return None
    try:
        proc = run_hidden(
            PS_PREFIX + [script],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (proc.stdout or "").strip()
        if not out:
            return None
        return json.loads(out)
    except Exception:
        return None


def collect_defender_status() -> dict[str, Any]:
    if os.name != "nt":
        return {"supported": False}
    script = (
        "try { "
        "$s = Get-MpComputerStatus -ErrorAction Stop; "
        "$p = Get-MpPreference -ErrorAction SilentlyContinue; "
        "@{ supported=$true; am_enabled=$s.AMServiceEnabled; realtime=$s.RealTimeProtectionEnabled; "
        "behavior_monitor=$s.BehaviorMonitorEnabled; ioav=$s.IoavProtectionEnabled; "
        "tamper=$s.IsTamperProtected; sig_version=$s.AntivirusSignatureVersion; "
        "sig_age_days=$s.AntivirusSignatureAge; quick_scan_age=$s.QuickScanAge; "
        "asr_rules_count=if($p -and $p.AttackSurfaceReductionRules_Ids){$p.AttackSurfaceReductionRules_Ids.Count}else{0}; "
        "cfa_enabled=if($p){[int]$p.EnableControlledFolderAccess}else{0} "
        "} | ConvertTo-Json -Compress "
        "} catch { @{ supported=$true; permission_limited=$true; error=$_.Exception.Message } | ConvertTo-Json -Compress }"
    )
    data = _run_ps_json(script)
    return data if isinstance(data, dict) else {"supported": True, "permission_limited": True}


def collect_firewall_status() -> dict[str, Any]:
    if os.name != "nt":
        return {"supported": False}
    script = (
        "try { "
        "$profiles = Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction; "
        "$iso = @(Get-NetFirewallRule -DisplayName 'AegisShield_Isolate_*' -ErrorAction SilentlyContinue).Count; "
        "@{ supported=$true; profiles=@($profiles); isolated=($iso -gt 0) } | ConvertTo-Json -Depth 4 -Compress "
        "} catch { @{ supported=$true; permission_limited=$true; error=$_.Exception.Message } | ConvertTo-Json -Compress }"
    )
    data = _run_ps_json(script)
    return data if isinstance(data, dict) else {"supported": True, "permission_limited": True}


def collect_recent_defender_threats() -> list[dict[str, Any]]:
    if os.name != "nt":
        return []
    script = (
        "try { "
        "$d = Get-MpThreatDetection -ErrorAction Stop | Select-Object -First 20 ThreatID,ProcessName,Resources,InitialDetectionTime; "
        "@($d) | ConvertTo-Json -Depth 3 -Compress "
        "} catch { '[]' }"
    )
    data = _run_ps_json(script)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []


def collect_persistence_items() -> list[dict[str, Any]]:
    if os.name != "nt":
        return []
    script = (
        "$items = @(); "
        "$paths = @('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce'); "
        "foreach($rp in $paths){ if(Test-Path $rp){ "
        "$props = Get-ItemProperty $rp -ErrorAction SilentlyContinue; "
        "if($props){ $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "
        "$items += @{ source=$rp; name=$_.Name; value=[string]$_.Value } } } } }; "
        "$tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } | Select-Object -First 25; "
        "foreach($t in $tasks){ $items += @{ source='ScheduledTask'; name=$t.TaskName; value=$t.TaskPath } }; "
        "@($items) | ConvertTo-Json -Depth 3 -Compress"
    )
    data = _run_ps_json(script, timeout=15)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []


def trigger_defender_scan(full: bool = False) -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    scan_type = "FullScan" if full else "QuickScan"
    proc = run_hidden(
        PS_PREFIX + [f"Start-MpScan -ScanType {scan_type} -AsJob | Out-Null; 'STARTED'"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    out = (proc.stdout or proc.stderr).strip()[:300]
    ok = proc.returncode == 0
    perm_lim = (not ok) and _is_permission_limited(out)
    res: dict[str, Any] = {"ok": ok, "scan_type": scan_type, "output": out}
    if perm_lim:
        res["permission_limited"] = True
        res["note"] = "Run agent as Administrator for Windows Defender active scan elevation."
    return res


def update_defender_signatures() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    proc = run_hidden(
        PS_PREFIX + ["Update-MpSignature -ErrorAction Stop; 'UPDATED'"],
        capture_output=True,
        text=True,
        timeout=45,
    )
    out = (proc.stdout or proc.stderr).strip()[:300]
    ok = proc.returncode == 0
    res: dict[str, Any] = {"ok": ok, "output": out}
    if (not ok) and _is_permission_limited(out):
        res["permission_limited"] = True
        res["note"] = "Run agent as Administrator to update Microsoft Defender signatures."
    return res


def enforce_firewall() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    proc = run_hidden(
        PS_PREFIX + ["Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -ErrorAction Stop; 'ENABLED'"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    out = (proc.stdout or proc.stderr).strip()[:300]
    ok = proc.returncode == 0
    res: dict[str, Any] = {"ok": ok, "output": out}
    if (not ok) and _is_permission_limited(out):
        res["permission_limited"] = True
        res["note"] = "Run agent as Administrator to enforce Windows Firewall profiles."
    return res


def isolate_host(server_url: str) -> dict[str, Any]:
    """Reversible host isolation allowing ONLY communication with the AegisShield server IP."""
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    parsed = urlparse(server_url)
    host = parsed.hostname or ""
    # Only embed a validated IP literal to eliminate command injection
    try:
        ip_obj = ipaddress.ip_address(host)
        allowed_ip = str(ip_obj)
    except ValueError:
        import socket

        try:
            allowed_ip = str(ipaddress.ip_address(socket.gethostbyname(host)))
        except Exception:
            return {"ok": False, "error": "Could not safely resolve control-plane IP for isolation"}

    script = (
        "Remove-NetFirewallRule -DisplayName 'AegisShield_Isolate_*' -ErrorAction SilentlyContinue; "
        f"New-NetFirewallRule -DisplayName 'AegisShield_Isolate_AllowServerOut' -Direction Outbound -Action Allow -RemoteAddress {allowed_ip} -ErrorAction Stop | Out-Null; "
        f"New-NetFirewallRule -DisplayName 'AegisShield_Isolate_AllowServerIn' -Direction Inbound -Action Allow -RemoteAddress {allowed_ip} -ErrorAction Stop | Out-Null; "
        "New-NetFirewallRule -DisplayName 'AegisShield_Isolate_BlockOut' -Direction Outbound -Action Block -ErrorAction Stop | Out-Null; "
        "New-NetFirewallRule -DisplayName 'AegisShield_Isolate_BlockIn' -Direction Inbound -Action Block -ErrorAction Stop | Out-Null; "
        "'ISOLATED'"
    )
    proc = run_hidden(PS_PREFIX + [script], capture_output=True, text=True, timeout=20)
    return {"ok": proc.returncode == 0, "allowed_ip": allowed_ip, "output": (proc.stdout or proc.stderr).strip()[:300]}


def unisolate_host() -> dict[str, Any]:
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    proc = run_hidden(
        PS_PREFIX + ["Remove-NetFirewallRule -DisplayName 'AegisShield_Isolate_*' -ErrorAction SilentlyContinue; 'UNISOLATED'"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return {"ok": proc.returncode == 0, "output": (proc.stdout or proc.stderr).strip()[:300]}


def compute_windows_posture(defender: dict[str, Any], firewall: dict[str, Any]) -> int:
    score = 100
    if defender.get("permission_limited"):
        score -= 5
    else:
        if not defender.get("realtime", True):
            score -= 30
        if not defender.get("behavior_monitor", True):
            score -= 10
        if not defender.get("tamper", True):
            score -= 5
        if int(defender.get("sig_age_days") or 0) > 3:
            score -= 15
    if not firewall.get("permission_limited"):
        profiles = firewall.get("profiles") or []
        disabled = [p for p in profiles if not p.get("Enabled")]
        score -= min(25, len(disabled) * 10)
    return max(0, min(100, score))


# Official Microsoft Defender Anti-Ransomware Attack Surface Reduction (ASR) GUIDs
ASR_ANTI_RANSOMWARE_GUIDS = [
    "c1db55ab-c21a-4637-bb3f-a12568109d35",  # Advanced protection against ransomware
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a",  # Block all Office apps from creating child processes
    "3b576869-a4ec-4529-8536-b80a7769e899",  # Block Office apps from creating executable content
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",  # Block executable content from email client & webmail
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",  # Block credential stealing from lsass.exe
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc",  # Block execution of potentially obfuscated scripts
]


def enable_controlled_folder_access(mode: str = "Enabled") -> dict[str, Any]:
    """Enable Windows Defender Controlled Folder Access (whitelists Python agent first)."""
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    safe_mode = "AuditMode" if mode == "AuditMode" else "Enabled"
    import sys

    py_exe = sys.executable.replace("'", "''")
    script = (
        "try { "
        f"Add-MpPreference -ControlledFolderAccessAllowedApplications '{py_exe}' -ErrorAction SilentlyContinue; "
        f"Set-MpPreference -EnableControlledFolderAccess {safe_mode} -ErrorAction Stop; "
        f"@{{ ok=$true; mode='{safe_mode}' }} | ConvertTo-Json -Compress "
        "} catch { @{ ok=$false; admin_required=$true; error=$_.Exception.Message } | ConvertTo-Json -Compress }"
    )
    data = _run_ps_json(script, timeout=15)
    return data if isinstance(data, dict) else {"ok": False, "admin_required": True}


def enable_asr_anti_ransomware(mode: str = "Enabled") -> dict[str, Any]:
    """Enable all 6 official Microsoft Defender Anti-Ransomware ASR rules."""
    if os.name != "nt":
        return {"ok": False, "error": "Windows only"}
    safe_mode = "AuditMode" if mode == "AuditMode" else "Enabled"
    ids_ps = ",".join(f"'{g}'" for g in ASR_ANTI_RANSOMWARE_GUIDS)
    acts_ps = ",".join(f"'{safe_mode}'" for _ in ASR_ANTI_RANSOMWARE_GUIDS)
    script = (
        "try { "
        f"Add-MpPreference -AttackSurfaceReductionRules_Ids @({ids_ps}) -AttackSurfaceReductionRules_Actions @({acts_ps}) -ErrorAction Stop; "
        f"@{{ ok=$true; rules_enabled={len(ASR_ANTI_RANSOMWARE_GUIDS)}; mode='{safe_mode}' }} | ConvertTo-Json -Compress "
        "} catch { @{ ok=$false; admin_required=$true; error=$_.Exception.Message } | ConvertTo-Json -Compress }"
    )
    data = _run_ps_json(script, timeout=15)
    return data if isinstance(data, dict) else {"ok": False, "admin_required": True}


def collect_ransomware_posture() -> dict[str, Any]:
    """Collect live Windows anti-ransomware kernel posture (CFA, ASR, Tamper, VSS)."""
    if os.name != "nt":
        return {"supported": False}
    ids_ps = ",".join(f"'{g}'" for g in ASR_ANTI_RANSOMWARE_GUIDS)
    script = (
        "try { "
        "$p = Get-MpPreference -ErrorAction Stop; "
        "$s = Get-MpComputerStatus -ErrorAction Stop; "
        f"$rw = @({ids_ps}); "
        "$activeIds = @($p.AttackSurfaceReductionRules_Ids); "
        "$matched = @($rw | Where-Object { $activeIds -contains $_ }).Count; "
        "$vss = Get-Service -Name VSS -ErrorAction SilentlyContinue; "
        "@{ supported=$true; cfa_mode=[int]$p.EnableControlledFolderAccess; asr_total=$activeIds.Count; "
        "asr_rw_matched=$matched; tamper=$s.IsTamperProtected; realtime=$s.RealTimeProtectionEnabled; "
        "vss_status=if($vss){[string]$vss.Status}else{'unknown'} } | ConvertTo-Json -Compress "
        "} catch { @{ supported=$true; permission_limited=$true; error=$_.Exception.Message } | ConvertTo-Json -Compress }"
    )
    data = _run_ps_json(script, timeout=12)
    return data if isinstance(data, dict) else {"supported": True, "permission_limited": True}
