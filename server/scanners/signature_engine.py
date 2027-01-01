"""Multi-engine signature scanner: hash DB + YARA-style regex + entropy + optional ClamAV."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import socket
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from agent.miner_allowlist import is_authorized_miner_path, is_path_excluded
from server import config
from server.proc_utils import run_hidden

MAX_SCAN_FILE_BYTES = 12 * 1024 * 1024  # 12 MB per file for fast non-blocking scans
ENTROPY_EXTENSIONS = frozenset({".exe", ".dll", ".scr", ".sys", ".bin", ".elf", ".so", ".ps1", ".vbs", ".js"})


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


class SignatureEngine:
    """Combines SHA-256 IOC hashes, compiled regex signatures, entropy heuristics, and ClamAV."""

    def __init__(self, rules_path: Path | None = None) -> None:
        self.rules_path = rules_path or config.SIGNATURES_PATH
        self.version = "unknown"
        self.hash_db: dict[str, dict[str, Any]] = {}
        self.patterns: list[tuple[dict[str, Any], re.Pattern[str]]] = []
        self.raw_bundle: dict[str, Any] = {}
        self.bundle_sha256 = ""
        self.reload()

    def reload(self) -> None:
        raw_bytes = self.rules_path.read_bytes()
        self.bundle_sha256 = sha256_bytes(raw_bytes)
        bundle = json.loads(raw_bytes.decode("utf-8"))
        self.raw_bundle = bundle
        self.version = str(bundle.get("version", "1.0.0"))
        self.hash_db = {item["sha256"].lower(): item for item in bundle.get("hashes", [])}
        compiled: list[tuple[dict[str, Any], re.Pattern[str]]] = []
        for pat in bundle.get("patterns", []):
            flags = re.IGNORECASE if pat.get("case_insensitive", True) else 0
            compiled.append((pat, re.compile(pat["regex"], flags | re.DOTALL)))
        # Merge validated dynamic rules synthesized by SECDAST autonomous developer agent
        secdast_rules_path = config.DATA_DIR / "secdast_rules.json"
        if secdast_rules_path.exists():
            try:
                extra = json.loads(secdast_rules_path.read_text(encoding="utf-8"))
                seen_ids = {p.get("id") for p, _ in compiled}
                for pat in extra.get("patterns", []) if isinstance(extra, dict) else []:
                    pid = pat.get("id")
                    if not pid or pid in seen_ids or not pat.get("regex"):
                        continue
                    try:
                        flags = re.IGNORECASE if pat.get("case_insensitive", True) else 0
                        compiled.append((pat, re.compile(pat["regex"], flags | re.DOTALL)))
                        seen_ids.add(pid)
                    except re.error:
                        continue
            except Exception:
                pass
        self.patterns = compiled

    def export_bundle(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "sha256": self.bundle_sha256,
            "rule_count": len(self.hash_db) + len(self.patterns),
            "bundle": self.raw_bundle,
        }

    def scan_bytes(
        self,
        data: bytes,
        filename: str = "memory",
        check_clamav: bool = False,
        excluded_paths: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        if is_path_excluded(filename, excluded_paths):
            return []
        is_miner_file = is_authorized_miner_path(filename, excluded_paths)
        findings: list[dict[str, Any]] = []
        digest = sha256_bytes(data)
        ext = Path(filename).suffix.lower()

        # 1. Exact SHA-256 hash match
        hash_hit = self.hash_db.get(digest)
        if hash_hit:
            findings.append(
                {
                    "engine": "signature",
                    "rule_id": hash_hit["id"],
                    "title": hash_hit["title"],
                    "category": hash_hit["category"],
                    "severity": hash_hit["severity"],
                    "file_path": filename,
                    "file_hash": digest,
                    "match": "sha256_exact",
                }
            )

        # 2. Text / binary pattern rules
        text = data[: 2 * 1024 * 1024].decode("latin-1", errors="ignore")
        for meta, regex in self.patterns:
            if is_miner_file and (
                meta.get("category") == "cryptominer" or str(meta.get("id", "")).startswith("SIG-MINER-")
            ):
                continue
            allowed_exts = meta.get("file_types", ["*"])
            if "*" not in allowed_exts and ext not in allowed_exts:
                continue
            if regex.search(text):
                findings.append(
                    {
                        "engine": "yara",
                        "rule_id": meta["id"],
                        "title": meta["title"],
                        "category": meta["category"],
                        "severity": meta["severity"],
                        "file_path": filename,
                        "file_hash": digest,
                        "match": "pattern",
                    }
                )

        # 3. High Shannon entropy heuristic for suspicious executables/scripts
        if not is_miner_file and ext in ENTROPY_EXTENSIONS and len(data) >= 1024:
            ent = shannon_entropy(data[:262144])
            if ent >= 7.35:
                findings.append(
                    {
                        "engine": "behavioral",
                        "rule_id": "HEUR-HIGH-ENTROPY",
                        "title": f"High-Entropy Packed/Encrypted File ({ent:.2f} bits/byte)",
                        "category": "packed_executable",
                        "severity": "medium",
                        "file_path": filename,
                        "file_hash": digest,
                        "match": f"entropy={ent:.2f}",
                    }
                )

        # 4. Optional ClamAV daemon INSTREAM check
        if check_clamav:
            clam_hit = self.scan_bytes_clamd(data)
            if clam_hit:
                findings.append(
                    {
                        "engine": "clamav",
                        "rule_id": "CLAMAV-FOUND",
                        "title": f"ClamAV: {clam_hit}",
                        "category": "malware",
                        "severity": "critical",
                        "file_path": filename,
                        "file_hash": digest,
                        "match": clam_hit,
                    }
                )

        return findings

    def scan_file(self, path: str | Path, check_clamav: bool = True) -> dict[str, Any]:
        target = Path(path)
        if not target.exists() or not target.is_file():
            return {"path": str(target), "status": "error", "error": "File not found", "findings": []}
        try:
            size = target.stat().st_size
            if size > MAX_SCAN_FILE_BYTES:
                # Hash full file, read head+tail for patterns
                digest = sha256_file(target)
                with target.open("rb") as fh:
                    sample = fh.read(2 * 1024 * 1024)
                findings = self.scan_bytes(sample, str(target), check_clamav=False)
                if digest in self.hash_db:
                    hit = self.hash_db[digest]
                    findings.insert(
                        0,
                        {
                            "engine": "signature",
                            "rule_id": hit["id"],
                            "title": hit["title"],
                            "category": hit["category"],
                            "severity": hit["severity"],
                            "file_path": str(target),
                            "file_hash": digest,
                            "match": "sha256_exact",
                        },
                    )
            else:
                data = target.read_bytes()
                digest = sha256_bytes(data)
                findings = self.scan_bytes(data, str(target), check_clamav=check_clamav)
            return {
                "path": str(target),
                "size_bytes": size,
                "sha256": digest,
                "status": "threat_found" if findings else "clean",
                "findings": findings,
            }
        except OSError as exc:
            return {"path": str(target), "status": "error", "error": str(exc), "findings": []}

    def scan_directory(
        self,
        root_path: str | Path,
        max_files: int = 250,
        check_clamav: bool = False,
    ) -> dict[str, Any]:
        root = Path(root_path)
        if not root.exists():
            return {"path": str(root), "status": "error", "error": "Path not found", "findings": [], "scanned": 0}
        if root.is_file():
            res = self.scan_file(root, check_clamav=check_clamav)
            return {
                "path": str(root),
                "status": res["status"],
                "scanned": 1,
                "threats_count": len(res["findings"]),
                "findings": res["findings"],
            }
        scanned = 0
        all_findings: list[dict[str, Any]] = []
        skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv"}
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            for name in filenames:
                if scanned >= max_files:
                    break
                full = Path(dirpath) / name
                res = self.scan_file(full, check_clamav=check_clamav)
                scanned += 1
                if res.get("findings"):
                    all_findings.extend(res["findings"])
            if scanned >= max_files:
                break
        return {
            "path": str(root),
            "status": "threat_found" if all_findings else "clean",
            "scanned": scanned,
            "threats_count": len(all_findings),
            "findings": all_findings,
        }

    def clamav_status(self) -> dict[str, Any]:
        clamd_ok = False
        try:
            with socket.create_connection((config.CLAMD_HOST, config.CLAMD_PORT), timeout=0.6) as s:
                s.sendall(b"zPING\x00")
                resp = s.recv(64)
                clamd_ok = b"PONG" in resp
        except OSError:
            clamd_ok = False
        clamscan_bin = shutil.which("clamscan")
        return {
            "clamd_online": clamd_ok,
            "clamd_endpoint": f"{config.CLAMD_HOST}:{config.CLAMD_PORT}",
            "clamscan_binary": clamscan_bin or "",
            "active": clamd_ok or bool(clamscan_bin),
        }

    def scan_bytes_clamd(self, data: bytes) -> str | None:
        try:
            with socket.create_connection((config.CLAMD_HOST, config.CLAMD_PORT), timeout=2.5) as s:
                s.sendall(b"zINSTREAM\x00")
                view = memoryview(data)
                chunk_size = 65536
                for offset in range(0, len(view), chunk_size):
                    chunk = view[offset : offset + chunk_size]
                    s.sendall(struct.pack("!I", len(chunk)) + chunk.tobytes())
                s.sendall(struct.pack("!I", 0))
                resp = s.recv(1024).decode("utf-8", errors="ignore").strip("\x00\r\n ")
                if "FOUND" in resp:
                    parts = resp.split(":", 1)
                    name = parts[1].replace("FOUND", "").strip() if len(parts) > 1 else resp
                    return name
        except OSError:
            return None
        return None

    def scan_path_clamscan(self, path: str | Path) -> list[str]:
        clamscan_bin = shutil.which("clamscan")
        if not clamscan_bin:
            return []
        try:
            proc = run_hidden(
                [clamscan_bin, "--no-summary", "--infected", str(path)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            hits = []
            for line in (proc.stdout or "").splitlines():
                if line.endswith("FOUND"):
                    hits.append(line)
            return hits
        except Exception:
            return []


signature_engine = SignatureEngine()
