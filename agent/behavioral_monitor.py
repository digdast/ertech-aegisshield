"""Behavioral EDR monitor: ransomware canary shield, LOLBin process chains, and host IDS feeds."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

import psutil

from agent.miner_allowlist import is_authorized_miner_process, is_path_excluded
from agent.proc_utils import run_hidden

SUSPICIOUS_PARENT_CHILD = {
    "winword.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe"},
    "excel.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe"},
    "powerpnt.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe"},
    "outlook.exe": {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe"},
}

SUSPICIOUS_CMDLINE_PATTERNS = [
    ("LOLBIN-PS-ENC", "Obfuscated Hidden PowerShell", re.compile(r"-w(indowstyle)?\s+hidden.*-enc", re.I), "high"),
    ("LOLBIN-IEX-DL", "PowerShell Download Cradle", re.compile(r"(iex|invoke-expression).*(downloadstring|iwr|irm)", re.I), "high"),
    ("RANSOM-VSS", "Shadow Copy Deletion Attempt", re.compile(r"vssadmin.*delete\s+shadows", re.I), "critical"),
    ("CRED-LSASS", "LSASS Dump Command", re.compile(r"(procdump|comsvcs).*lsass", re.I), "critical"),
    ("MINER-STRATUM", "Crypto-Miner Stratum Execution", re.compile(r"stratum\+(tcp|ssl)://|xmrig", re.I), "high"),
]


class RansomwareCanary:
    """Zero false-positive decoy canary monitor stored in a dedicated agent-owned directory."""

    def __init__(self, canary_dir: Path) -> None:
        self.canary_dir = Path(canary_dir)
        self.canary_dir.mkdir(parents=True, exist_ok=True)
        self.manifest: dict[str, str] = {}
        self.ensure_canaries()

    def ensure_canaries(self) -> None:
        decoys = {
            "aegis_canary_finance_2026.docx.txt": "ERTech AegisShield Ransomware Canary Decoy — DO NOT MODIFY (FIN)\n",
            "aegis_canary_backup_keys.pdf.txt": "ERTech AegisShield Ransomware Canary Decoy — DO NOT MODIFY (KEYS)\n",
            "aegis_canary_database_dump.sql.txt": "ERTech AegisShield Ransomware Canary Decoy — DO NOT MODIFY (DB)\n",
        }
        for name, content in decoys.items():
            fp = self.canary_dir / name
            if not fp.exists():
                fp.write_text(content, encoding="utf-8")
            self.manifest[str(fp)] = hashlib.sha256(fp.read_bytes()).hexdigest()

    def check(self) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for path_str, expected_hash in self.manifest.items():
            fp = Path(path_str)
            if not fp.exists():
                alerts.append(
                    {
                        "engine": "canary",
                        "severity": "critical",
                        "category": "ransomware",
                        "title": f"Ransomware Canary Deleted: {fp.name}",
                        "file_path": path_str,
                        "details": {"expected_sha256": expected_hash, "event": "deleted"},
                    }
                )
            else:
                actual_hash = hashlib.sha256(fp.read_bytes()).hexdigest()
                if actual_hash != expected_hash:
                    alerts.append(
                        {
                            "engine": "canary",
                            "severity": "critical",
                            "category": "ransomware",
                            "title": f"Ransomware Canary Modified/Encrypted: {fp.name}",
                            "file_path": path_str,
                            "file_hash": actual_hash,
                            "details": {"expected_sha256": expected_hash, "actual_sha256": actual_hash},
                        }
                    )
        return alerts


def scan_running_processes(
    excluded_paths: list[str] | None = None,
    allow_authorized_miners: bool = True,
) -> list[dict[str, Any]]:
    """Inspect live process tree for suspicious LOLBin chains and command lines."""
    findings: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline", "exe", "cpu_percent"]):
        try:
            info = proc.info
            name = (info.get("name") or "").lower()
            cmdline = " ".join(info.get("cmdline") or [])
            exe = (info.get("exe") or "").lower()

            # 1. Parent -> child Office LOLBin anomaly
            ppid = info.get("ppid")
            if ppid and name:
                try:
                    parent_name = psutil.Process(ppid).name().lower()
                except Exception:
                    parent_name = ""
                if parent_name in SUSPICIOUS_PARENT_CHILD and name in SUSPICIOUS_PARENT_CHILD[parent_name]:
                    findings.append(
                        {
                            "engine": "behavioral",
                            "severity": "critical",
                            "category": "lolbin_chain",
                            "title": f"Suspicious Office Spawn Chain: {parent_name} -> {name}",
                            "process_name": name,
                            "pid": info.get("pid"),
                            "file_path": exe,
                            "details": {"parent": parent_name, "cmdline": cmdline[:260]},
                        }
                    )

            # 2. Command-line indicators
            if cmdline:
                for rule_id, title, regex, sev in SUSPICIOUS_CMDLINE_PATTERNS:
                    if regex.search(cmdline):
                        if rule_id == "MINER-STRATUM" and (
                            (allow_authorized_miners and is_authorized_miner_process(name, exe, cmdline, excluded_paths))
                            or is_path_excluded(exe, excluded_paths)
                        ):
                            break
                        findings.append(
                            {
                                "engine": "behavioral",
                                "severity": sev,
                                "category": "suspicious_process",
                                "title": f"{title} ({name})",
                                "process_name": name,
                                "pid": info.get("pid"),
                                "file_path": exe,
                                "details": {"rule_id": rule_id, "cmdline": cmdline[:260]},
                            }
                        )
                        break
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return findings


def snapshot_connections(limit: int = 80) -> list[dict[str, Any]]:
    conns: list[dict[str, Any]] = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if not c.raddr:
                continue
            r_ip = c.raddr.ip
            if r_ip in ("127.0.0.1", "::1"):
                continue
            l_ip = c.laddr.ip if c.laddr else ""
            conns.append(
                {
                    "src_ip": l_ip,
                    "src_port": c.laddr.port if c.laddr else 0,
                    "dst_ip": r_ip,
                    "dst_port": c.raddr.port,
                    "protocol": "tcp" if c.type == 1 else "udp",
                    "status": c.status,
                }
            )
            if len(conns) >= limit:
                break
    except (psutil.AccessDenied, OSError):
        pass
    return conns


def read_arp_entries() -> list[dict[str, str]]:
    cmd = ["arp", "-a"] if os.name == "nt" else ["ip", "neigh"]
    ip_re = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
    mac_re = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
    entries: list[dict[str, str]] = []
    try:
        proc = run_hidden(cmd, capture_output=True, text=True, timeout=6)
        for line in (proc.stdout or "").splitlines():
            ip_m = ip_re.search(line)
            mac_m = mac_re.search(line)
            if ip_m and mac_m:
                mac = mac_m.group(0).lower().replace("-", ":")
                if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                    entries.append({"ip": ip_m.group(1), "mac": mac})
    except Exception:
        pass
    return entries
