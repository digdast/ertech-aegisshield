"""AegisRansomShield — 7-Layer Anti-Ransomware Protection Engine (Zero False-Positive Design).

Layers implemented on endpoint:
  1. DistributedCanaryGrid: Forward ('!000_') & reverse ('zzzz_') alphabetical decoy tripwires
  2. VelocityEntropyGuard: Multi-signal ransomware extension, ransom-note & entropy burst detector
  3. PreEncryptionSabotageGuard: Detects & kills shadow-copy/backup/Defender sabotage commands
     (with strict OS critical process allowlist so a healthy system can never be bricked)
  5. SafeZoneSnapshotVault: AES-256-GCM encrypted file snapshots with SHA-256 verified recovery
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil
from agent.crypto_compat import AegisAEAD as AESGCM

from agent.miner_allowlist import is_authorized_miner_path
from agent.proc_utils import run_hidden

# Strictly protected OS/infrastructure processes — kill-switch MUST NEVER terminate these
PROTECTED_SYSTEM_PROCS = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "winlogon.exe",
        "explorer.exe",
        "dwm.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "securityhealthservice.exe",
        "systemd",
        "init",
        "kthreadd",
        "sshd",
        "launchd",
        "kernel_task",
    }
)

RANSOMWARE_EXTENSIONS = frozenset(
    {
        ".locked",
        ".enc",
        ".encrypted",
        ".lockbit",
        ".akira",
        ".blackcat",
        ".alphv",
        ".play",
        ".clop",
        ".rhysida",
        ".medusa",
        ".wcry",
        ".wncry",
        ".wannacry",
        ".ryuk",
        ".conti",
        ".crypted",
        ".crypt",
        ".cry",
        ".lock",
        ".ragnar",
        ".bianlian",
    }
)

RANSOM_NOTE_PATTERNS = re.compile(
    r"(readme_?to_?decrypt|how_?to_?recover|restore_?files|decrypt_?instructions|help_?decrypt|your_?files_?are_?encrypted)",
    re.I,
)

# Extensions naturally high-entropy (never count toward false-positive entropy bursts)
BENIGN_HIGH_ENTROPY_EXTS = frozenset(
    {
        ".zip", ".gz", ".tar", ".7z", ".rar", ".bz2", ".xz",
        ".png", ".jpg", ".jpeg", ".webp", ".mp4", ".mkv", ".mp3", ".pdf", ".woff2",
        # Blockchain & Bitcoin/crypto miner data, DAG, and GPU kernel files
        ".dag", ".blk", ".dat", ".ldb", ".bin", ".clbin", ".ptx", ".cubin",
    }
)

PRE_ENCRYPTION_SABOTAGE_RULES: list[tuple[str, str, re.Pattern[str], int]] = [
    ("RW-VSS-DEL", "Shadow Copy Deletion (vssadmin)", re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows\s+(/all|/for=)", re.I), 97),
    ("RW-VSS-RESIZE", "Shadow Storage Shrink Sabotage", re.compile(r"vssadmin(\.exe)?\s+resize\s+shadowstorage.*maxsize=", re.I), 92),
    ("RW-WMIC-SHADOW", "WMIC Shadow Copy Wipe", re.compile(r"wmic(\.exe)?\s+shadowcopy\s+delete", re.I), 97),
    ("RW-WBADMIN-DEL", "Windows Backup Catalog Destruction", re.compile(r"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)", re.I), 96),
    ("RW-BCDEDIT-REC", "Boot Recovery Disable (bcdedit)", re.compile(r"bcdedit(\.exe)?\s+/set\s+\{default\}\s+(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", re.I), 96),
    ("RW-PS-SHADOW", "PowerShell Win32_ShadowCopy Wipe", re.compile(r"win32_shadowcopy.*\.delete\(\)", re.I), 97),
    ("RW-WEVTUTIL-CL", "Security Event Log Wipe (wevtutil)", re.compile(r"wevtutil(\.exe)?\s+cl\s+(security|system|application)", re.I), 90),
    ("RW-DEFENDER-OFF", "Defender Real-Time Disable Attempt", re.compile(r"set-mppreference.{0,80}-disablerealtimemonitoring\s+(\$true|1)", re.I), 94),
    ("RW-DEFENDER-EXCL", "Defender Root Exclusion Tamper", re.compile(r"add-mppreference.{0,80}-exclusionpath\s+['\"]?(c:\\|/['\"]?)", re.I), 92),
    ("RW-LNX-BACKUP-WIPE", "Linux Backup Directory Wipe", re.compile(r"\b(rm|shred)\b.{0,40}/var/backups", re.I), 91),
]


def calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class DistributedCanaryGrid:
    """Layer 1: Multi-folder forward + reverse alphabetical ransomware decoy tripwires."""

    def __init__(self, canary_dirs: list[Path], hide_files: bool = True) -> None:
        self.canary_dirs = [Path(d) for d in canary_dirs]
        self.hide_files = hide_files
        self.manifest: dict[str, dict[str, str]] = {}
        self.plant()

    def plant(self) -> int:
        decoys = {
            "!000_aegis_canary_ledger.docx.txt": "ERTech AegisRansomShield Decoy (Forward Sweep) — DO NOT MODIFY\n",
            "zzzz_aegis_canary_vault.xlsx.txt": "ERTech AegisRansomShield Decoy (Reverse Sweep) — DO NOT MODIFY\n",
        }
        planted = 0
        for d in self.canary_dirs:
            try:
                d.mkdir(parents=True, exist_ok=True)
                for name, content in decoys.items():
                    fp = d / name
                    if not fp.exists():
                        fp.write_text(content, encoding="utf-8")
                        if os.name == "nt" and self.hide_files:
                            try:
                                run_hidden(["attrib", "+h", str(fp)], capture_output=True, timeout=4)
                            except Exception:
                                pass
                    sha = hashlib.sha256(fp.read_bytes()).hexdigest()
                    self.manifest[str(fp)] = {"dir": str(d), "name": name, "sha256": sha}
                    planted += 1
            except OSError:
                continue
        return planted

    def verify(self) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for fp_str, meta in self.manifest.items():
            fp = Path(fp_str)
            parent = Path(meta["dir"])
            if not fp.exists():
                # Check if renamed with ransomware extension
                renamed = [
                    p.name
                    for p in (parent.glob(f"{meta['name']}*") if parent.exists() else [])
                    if p.name != meta["name"]
                ]
                alerts.append(
                    {
                        "engine": "ransomware_shield",
                        "layer": "canary_grid",
                        "severity": "critical",
                        "confidence": 98,
                        "category": "ransomware",
                        "title": f"Canary Tripwire {'Renamed' if renamed else 'Deleted'}: {meta['name']}",
                        "file_path": fp_str,
                        "details": {"renamed_to": renamed, "expected_sha256": meta["sha256"]},
                    }
                )
            else:
                try:
                    actual = hashlib.sha256(fp.read_bytes()).hexdigest()
                except OSError:
                    continue
                if actual != meta["sha256"]:
                    alerts.append(
                        {
                            "engine": "ransomware_shield",
                            "layer": "canary_grid",
                            "severity": "critical",
                            "confidence": 98,
                            "category": "ransomware",
                            "title": f"Canary Tripwire Encrypted/Modified: {meta['name']}",
                            "file_path": fp_str,
                            "file_hash": actual,
                            "details": {"expected_sha256": meta["sha256"], "actual_sha256": actual},
                        }
                    )
        return alerts


class VelocityEntropyGuard:
    """Layer 2: Multi-signal ransomware extension, ransom-note & high-entropy burst detector."""

    def __init__(self, entropy_threshold: float = 7.45, burst_threshold: int = 5) -> None:
        self.entropy_threshold = entropy_threshold
        self.burst_threshold = burst_threshold

    def inspect_directory(
        self,
        folder: str | Path,
        max_files: int = 200,
        excluded_paths: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        root = Path(folder)
        if not root.exists():
            return []
        ransom_ext_hits: list[str] = []
        ransom_notes: list[str] = []
        high_entropy_files: list[tuple[str, float]] = []
        scanned = 0

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__", ".venv")]
            for fn in filenames:
                if scanned >= max_files:
                    break
                fp = Path(dirpath) / fn
                scanned += 1
                if RANSOM_NOTE_PATTERNS.search(fn):
                    ransom_notes.append(str(fp))
                ext = fp.suffix.lower()
                if ext in RANSOMWARE_EXTENSIONS:
                    ransom_ext_hits.append(str(fp))
                elif ext in BENIGN_HIGH_ENTROPY_EXTS:
                    continue
                elif is_authorized_miner_path(fp, excluded_paths):
                    continue
                try:
                    if fp.stat().st_size < 1024 or fp.stat().st_size > 2 * 1024 * 1024:
                        continue
                    ent = calc_entropy(fp.read_bytes()[:65536])
                    if ent >= self.entropy_threshold:
                        high_entropy_files.append((str(fp), round(ent, 2)))
                except OSError:
                    continue
            if scanned >= max_files:
                break

        alerts: list[dict[str, Any]] = []
        if ransom_ext_hits:
            alerts.append(
                {
                    "engine": "ransomware_shield",
                    "layer": "velocity_entropy",
                    "severity": "critical",
                    "confidence": 94,
                    "category": "ransomware",
                    "title": f"Known Ransomware Extension Burst ({len(ransom_ext_hits)} file(s))",
                    "file_path": ransom_ext_hits[0],
                    "details": {"files": ransom_ext_hits[:10]},
                }
            )
        if ransom_notes:
            alerts.append(
                {
                    "engine": "ransomware_shield",
                    "layer": "velocity_entropy",
                    "severity": "critical",
                    "confidence": 96,
                    "category": "ransomware",
                    "title": f"Ransom Note Dropped ({Path(ransom_notes[0]).name})",
                    "file_path": ransom_notes[0],
                    "details": {"notes": ransom_notes[:5]},
                }
            )
        if len(high_entropy_files) >= self.burst_threshold:
            alerts.append(
                {
                    "engine": "ransomware_shield",
                    "layer": "velocity_entropy",
                    "severity": "high",
                    "confidence": 88,
                    "category": "ransomware",
                    "title": f"Mass High-Entropy Encryption Burst ({len(high_entropy_files)} files >= {self.entropy_threshold} bits/byte)",
                    "file_path": high_entropy_files[0][0],
                    "details": {"samples": high_entropy_files[:10]},
                }
            )
        return alerts


class PreEncryptionSabotageGuard:
    """Layer 3: Detects pre-encryption sabotage commands and safely contains offending processes."""

    @staticmethod
    def match_cmdline(cmdline: str) -> dict[str, Any] | None:
        if not cmdline:
            return None
        for rule_id, title, regex, confidence in PRE_ENCRYPTION_SABOTAGE_RULES:
            if regex.search(cmdline):
                return {"rule_id": rule_id, "title": title, "confidence": confidence, "cmdline": cmdline[:260]}
        return None

    @staticmethod
    def is_protected_process(proc_name: str, pid: int) -> bool:
        if pid in (0, 4, os.getpid(), os.getppid()):
            return True
        return (proc_name or "").strip().lower() in PROTECTED_SYSTEM_PROCS

    def scan_processes(self) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        for proc in psutil.process_iter(["pid", "name", "cmdline", "exe"]):
            try:
                info = proc.info
                cmdline = " ".join(info.get("cmdline") or [])
                hit = self.match_cmdline(cmdline)
                if hit:
                    alerts.append(
                        {
                            "engine": "ransomware_shield",
                            "layer": "sabotage_killswitch",
                            "severity": "critical",
                            "confidence": hit["confidence"],
                            "category": "ransomware_sabotage",
                            "title": f"Pre-Encryption Sabotage: {hit['title']}",
                            "process_name": info.get("name") or "",
                            "pid": info.get("pid"),
                            "file_path": info.get("exe") or "",
                            "details": hit,
                        }
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return alerts

    def contain_process(self, pid: int, dry_run: bool = False) -> dict[str, Any]:
        """Safely suspend & terminate a verified malicious non-system process tree."""
        try:
            proc = psutil.Process(int(pid))
            name = proc.name()
        except Exception as exc:
            return {"ok": False, "terminated": False, "error": str(exc)}

        if self.is_protected_process(name, int(pid)):
            return {
                "ok": False,
                "terminated": False,
                "blocked_by_allowlist": True,
                "process_name": name,
                "pid": pid,
                "error": f"Refusing to terminate protected OS/agent process '{name}' (PID {pid})",
            }

        if dry_run:
            return {"ok": True, "terminated": False, "dry_run": True, "process_name": name, "pid": pid}

        try:
            children = proc.children(recursive=True)
            proc.suspend()
            for ch in children:
                try:
                    if not self.is_protected_process(ch.name(), ch.pid):
                        ch.kill()
                except Exception:
                    pass
            proc.kill()
            return {"ok": True, "terminated": True, "process_name": name, "pid": pid, "children_killed": len(children)}
        except Exception as exc:
            return {"ok": False, "terminated": False, "process_name": name, "pid": pid, "error": str(exc)}


class SafeZoneSnapshotVault:
    """Layer 5: AES-256-GCM encrypted immutable snapshots with SHA-256 verified rollback."""

    def __init__(self, vault_dir: Path, max_file_bytes: int = 5 * 1024 * 1024, max_files: int = 100) -> None:
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.max_file_bytes = max_file_bytes
        self.max_files = max_files
        self.key_file = self.vault_dir / ".snap.key"
        self.key = self._load_or_create_key()

    def _load_or_create_key(self) -> bytes:
        if self.key_file.exists():
            raw = self.key_file.read_bytes()
            if len(raw) == 32:
                return raw
        key = AESGCM.generate_key(bit_length=256)
        self.key_file.write_bytes(key)
        try:
            os.chmod(self.key_file, 0o600)
        except OSError:
            pass
        return key

    def create_snapshot(self, folder: str | Path) -> dict[str, Any]:
        root = Path(folder)
        if not root.exists() or not root.is_dir():
            raise FileNotFoundError(f"Snapshot folder not found: {root}")
        snap_id = f"snap_{uuid.uuid4().hex[:14]}"
        snap_dir = self.vault_dir / snap_id
        snap_dir.mkdir(parents=True, exist_ok=True)
        aesgcm = AESGCM(self.key)
        manifest_files: list[dict[str, Any]] = []
        total_bytes = 0

        for fp in sorted(root.rglob("*")):
            if not fp.is_file() or len(manifest_files) >= self.max_files:
                continue
            try:
                sz = fp.stat().st_size
                if sz > self.max_file_bytes:
                    continue
                data = fp.read_bytes()
            except OSError:
                continue
            rel = str(fp.relative_to(root)).replace("\\", "/")
            sha = hashlib.sha256(data).hexdigest()
            fid = uuid.uuid4().hex[:16]
            nonce = secrets.token_bytes(12)
            ct = aesgcm.encrypt(nonce, data, sha.encode("ascii"))
            (snap_dir / f"{fid}.aegiss").write_bytes(nonce + ct)
            manifest_files.append({"rel_path": rel, "blob": f"{fid}.aegiss", "sha256": sha, "size_bytes": len(data)})
            total_bytes += len(data)

        manifest_sha = hashlib.sha256(json.dumps(manifest_files, sort_keys=True).encode("utf-8")).hexdigest()
        meta = {
            "snapshot_id": snap_id,
            "folder_path": str(root.resolve()),
            "files_count": len(manifest_files),
            "total_bytes": total_bytes,
            "sha256_manifest": manifest_sha,
            "files": manifest_files,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        (snap_dir / "manifest.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta

    def restore_snapshot(self, snapshot_id: str, dest_dir: str | Path | None = None) -> dict[str, Any]:
        snap_dir = self.vault_dir / snapshot_id
        manifest_path = snap_dir / "manifest.json"
        if not manifest_path.exists():
            raise FileNotFoundError(f"Snapshot not found: {snapshot_id}")
        meta = json.loads(manifest_path.read_text(encoding="utf-8"))
        target_root = Path(dest_dir) if dest_dir else Path(meta["folder_path"])
        target_root.mkdir(parents=True, exist_ok=True)
        aesgcm = AESGCM(self.key)
        restored = 0

        for fentry in meta.get("files", []):
            blob_path = snap_dir / fentry["blob"]
            if not blob_path.exists():
                continue
            raw = blob_path.read_bytes()
            nonce, ct = raw[:12], raw[12:]
            data = aesgcm.decrypt(nonce, ct, fentry["sha256"].encode("ascii"))
            actual_sha = hashlib.sha256(data).hexdigest()
            if actual_sha != fentry["sha256"]:
                raise ValueError(f"Snapshot integrity check failed for {fentry['rel_path']}")
            dest_file = (target_root / fentry["rel_path"]).resolve()
            if not str(dest_file).startswith(str(target_root.resolve())):
                continue  # refuse path traversal
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            dest_file.write_bytes(data)
            restored += 1

        return {"ok": True, "snapshot_id": snapshot_id, "restored_files": restored, "target_dir": str(target_root)}
