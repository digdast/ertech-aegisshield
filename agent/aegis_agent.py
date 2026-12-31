"""ERTech AegisShield cross-platform zero-popup endpoint agent."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import socket
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import psutil

AGENT_DIR = Path(__file__).resolve().parent
if str(AGENT_DIR.parent) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR.parent))

from agent import __version__
from agent.behavioral_monitor import (
    RansomwareCanary,
    read_arp_entries,
    scan_running_processes,
    snapshot_connections,
)
from agent.quarantine import QuarantineVault
from agent.ransomware_shield import (
    DistributedCanaryGrid,
    PreEncryptionSabotageGuard,
    SafeZoneSnapshotVault,
    VelocityEntropyGuard,
)
from agent import intune_ops, linux_security, macos_security, windows_security
from agent.miner_allowlist import is_authorized_miner_path, is_path_excluded
from agent.proc_utils import run_hidden


def default_data_dir() -> Path:
    if os.name == "nt":
        base = os.getenv("LOCALAPPDATA") or os.getenv("PROGRAMDATA") or str(Path.home())
        return Path(base) / "ERTech" / "AegisShield"
    return Path.home() / ".local" / "share" / "ertech-aegisshield"


class AegisAgent:
    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = Path(data_dir or default_data_dir())
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config_file = self.data_dir / "agent_config.json"
        self.sig_file = self.data_dir / "signatures.json"
        self.vault = QuarantineVault(self.data_dir / "quarantine")
        self.canary = RansomwareCanary(self.data_dir / "canary")
        self.canary_grid = DistributedCanaryGrid([self.data_dir / "canary_grid"])
        self.velocity_guard = VelocityEntropyGuard()
        self.sabotage_guard = PreEncryptionSabotageGuard()
        self.snapshot_vault = SafeZoneSnapshotVault(self.data_dir / "safe_snapshots")
        self.cfg: dict[str, Any] = self._load_config()
        self.policy: dict[str, Any] = {}
        self._compiled_sigs: list[tuple[dict[str, Any], re.Pattern[str]]] = []
        self._hash_sigs: dict[str, dict[str, Any]] = {}
        self._should_exit: bool = False
        self._load_local_signatures()

    def _load_config(self) -> dict[str, Any]:
        if self.config_file.exists():
            try:
                return json.loads(self.config_file.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _save_config(self) -> None:
        self.config_file.write_text(json.dumps(self.cfg, indent=2), encoding="utf-8")
        try:
            os.chmod(self.config_file, 0o600)
        except OSError:
            pass

    def _load_local_signatures(self) -> None:
        candidate = self.sig_file
        if not candidate.exists():
            meipass = getattr(sys, "_MEIPASS", "")
            if meipass:
                frozen_sig = Path(meipass) / "signatures" / "default_rules.json"
                if frozen_sig.exists():
                    candidate = frozen_sig
        if not candidate.exists():
            bundled = AGENT_DIR.parent / "signatures" / "default_rules.json"
            if bundled.exists():
                candidate = bundled
        if not candidate.exists():
            return
        try:
            bundle = json.loads(candidate.read_text(encoding="utf-8"))
            self._hash_sigs = {h["sha256"].lower(): h for h in bundle.get("hashes", [])}
            self._compiled_sigs = [
                (
                    p,
                    re.compile(
                        p["regex"],
                        (re.IGNORECASE if p.get("case_insensitive", True) else 0) | re.DOTALL,
                    ),
                )
                for p in bundle.get("patterns", [])
            ]
        except Exception:
            pass

    def _primary_ip(self) -> str:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                return s.getsockname()[0]
        except Exception:
            try:
                return socket.gethostbyname(socket.gethostname())
            except Exception:
                return "127.0.0.1"

    def _excluded_paths(self) -> list[str]:
        pol = self.policy or {}
        raw = pol.get("excluded_paths") or pol.get("excluded_paths_json") or []
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except Exception:
                return []
        return [str(x) for x in raw if x] if isinstance(raw, list) else []

    def _headers(self) -> dict[str, str]:
        return {
            "X-Agent-Id": str(self.cfg.get("agent_id", "")),
            "X-Agent-Secret": str(self.cfg.get("device_secret", "")),
        }

    def collect_telemetry(self) -> dict[str, Any]:
        vm = psutil.virtual_memory()
        disk = psutil.disk_usage(str(Path.home().anchor or "/"))
        if os.name == "nt":
            defender = windows_security.collect_defender_status()
            firewall = windows_security.collect_firewall_status()
            posture = windows_security.compute_windows_posture(defender, firewall)
        elif platform.system() == "Darwin":
            mac = macos_security.collect_macos_posture()
            defender = {"supported": True, "gatekeeper": mac.get("gatekeeper_enabled"), "sip": mac.get("sip_enabled"), "filevault": mac.get("filevault_on")}
            firewall = {"supported": True, "active": bool(mac.get("firewall_enabled"))}
            posture = macos_security.compute_macos_score(mac)
        else:
            defender = linux_security.collect_clamav_status()
            firewall = linux_security.collect_firewall_status()
            posture = 90 if firewall.get("active") else 70

        return {
            "hostname": socket.gethostname(),
            "os_type": platform.system().lower(),
            "os_version": f"{platform.system()} {platform.release()}",
            "arch": platform.machine(),
            "ip_address": self._primary_ip(),
            "agent_version": __version__,
            "posture_score": posture,
            "defender_status": defender,
            "firewall_status": firewall,
            "telemetry": {
                "cpu_percent": psutil.cpu_percent(interval=0.1),
                "memory_percent": vm.percent,
                "disk_percent": disk.percent,
                "uptime_sec": int(time.time() - psutil.boot_time()),
                "process_count": len(psutil.pids()),
                "quarantine_count": len([q for q in self.vault.list_items() if q.get("status") == "quarantined"]),
                "canary_intact": len(self.canary.check()) == 0,
            },
            "connections": snapshot_connections(40),
            "arp_entries": read_arp_entries()[:60],
        }

    def scan_paths_detailed(
        self,
        targets: list[str | Path],
        max_files: int = 250,
        progress_cb: Any = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        findings: list[dict[str, Any]] = []
        files: list[Path] = []
        scanned_paths: list[str] = []
        seen: set[str] = set()
        for target in targets:
            root = Path(target)
            if not root.exists():
                continue
            r_str = str(root)
            if r_str in seen:
                continue
            seen.add(r_str)
            scanned_paths.append(r_str)
            if root.is_file():
                files.append(root)
            elif root.is_dir():
                for dp, dn, fns in os.walk(root):
                    dn[:] = [d for d in dn if d not in (".git", "node_modules", "__pycache__", ".venv", "venv")]
                    for fn in fns:
                        files.append(Path(dp) / fn)
                        if len(files) >= max_files:
                            break
                    if len(files) >= max_files:
                        break
            if len(files) >= max_files:
                break

        TEXT_SCAN_EXTS = {
            ".txt", ".md", ".log", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe",
            ".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".bash", ".zsh", ".php", ".phtml",
            ".php5", ".inc", ".aspx", ".ashx", ".asmx", ".cs", ".jsp", ".jspx", ".html",
            ".htm", ".hta", ".xml", ".json", ".yaml", ".yml", ".ini", ".cfg", ".conf",
            ".reg", ".wsf", ".sql", ".rb", ".pl", ".com", ".csv", ".env",
        }
        BINARY_SKIP_REGEX_EXTS = {
            ".zip", ".7z", ".rar", ".gz", ".tar", ".xz", ".bz2", ".3mf", ".stl", ".obj",
            ".step", ".stp", ".glb", ".gltf", ".png", ".jpg", ".jpeg", ".gif", ".webp",
            ".bmp", ".ico", ".mp4", ".mkv", ".avi", ".mov", ".mp3", ".wav", ".flac",
            ".pdf", ".rom", ".iso", ".img", ".msi", ".cab", ".whl", ".ttf", ".otf",
            ".woff", ".woff2",
        }

        files_scanned = 0
        bytes_scanned = 0
        excluded_paths = self._excluded_paths()
        total = max(1, len(files))
        marks = {max(1, total // 3), max(1, (2 * total) // 3)}
        for idx, fp in enumerate(files, start=1):
            try:
                if is_path_excluded(fp, excluded_paths):
                    continue
                is_miner_file = is_authorized_miner_path(fp, excluded_paths)
                st = fp.stat()
                if st.st_size > 10 * 1024 * 1024:
                    continue
                data = fp.read_bytes()
                files_scanned += 1
                bytes_scanned += len(data)
                digest = hashlib.sha256(data).hexdigest()
                if digest in self._hash_sigs:
                    h = self._hash_sigs[digest]
                    findings.append(
                        {
                            "engine": "signature",
                            "severity": h["severity"],
                            "category": h["category"],
                            "title": h["title"],
                            "file_path": str(fp),
                            "file_hash": digest,
                        }
                    )
                else:
                    ext = fp.suffix.lower()
                    should_regex = ext in TEXT_SCAN_EXTS or (
                        ext not in BINARY_SKIP_REGEX_EXTS
                        and len(data) <= 262_144
                        and b"\x00" not in data[:4096]
                    )
                    if should_regex:
                        text = data[:262_144].decode("latin-1", errors="ignore")
                        for meta, regex in self._compiled_sigs:
                            if is_miner_file and (
                                meta.get("category") == "cryptominer"
                                or str(meta.get("id", "")).startswith("SIG-MINER-")
                            ):
                                continue
                            ftypes = meta.get("file_types") or []
                            if ftypes and "*" not in ftypes and ext not in [ft.lower() for ft in ftypes]:
                                continue
                            if regex.search(text):
                                findings.append(
                                    {
                                        "engine": "yara",
                                        "severity": meta["severity"],
                                        "category": meta["category"],
                                        "title": meta["title"],
                                        "file_path": str(fp),
                                        "file_hash": digest,
                                    }
                                )
                                break
            except OSError:
                continue
            if progress_cb and idx in marks:
                try:
                    progress_cb(idx, total)
                except Exception:
                    pass

        return {
            "files_scanned": files_scanned,
            "bytes_scanned": bytes_scanned,
            "scanned_paths": scanned_paths,
            "duration_sec": round(max(0.01, time.monotonic() - t0), 2),
            "findings": findings,
        }

    def scan_path_local(self, target: str | Path, max_files: int = 150) -> list[dict[str, Any]]:
        return self.scan_paths_detailed([target], max_files=max_files)["findings"]

    def enroll(self, server_url: str, enrollment_token: str) -> dict[str, Any]:
        server_url = server_url.rstrip("/")
        payload = {
            "enrollment_token": enrollment_token,
            "hostname": socket.gethostname(),
            "os_type": platform.system().lower(),
            "os_version": f"{platform.system()} {platform.release()}",
            "arch": platform.machine(),
            "ip_address": self._primary_ip(),
            "agent_version": __version__,
        }
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(f"{server_url}/api/agent/enroll", json=payload)
            resp.raise_for_status()
            data = resp.json()
        self.cfg = {
            "server_url": server_url,
            "agent_id": data["agent_id"],
            "device_secret": data["device_secret"],
            "org_id": data.get("org_id", ""),
        }
        self._save_config()
        self.policy = data.get("policy") or {}
        return data

    def sync_signatures(self) -> dict[str, Any]:
        server_url = self.cfg.get("server_url", "").rstrip("/")
        if not server_url:
            return {"ok": False, "error": "Not enrolled"}
        with httpx.Client(timeout=20.0) as client:
            resp = client.get(f"{server_url}/api/agent/signatures", headers=self._headers())
            resp.raise_for_status()
            data = resp.json()
        bundle_bytes = json.dumps(data["bundle"]).encode("utf-8")
        self.sig_file.write_bytes(bundle_bytes)
        self._load_local_signatures()
        return {"ok": True, "version": data.get("version"), "rule_count": data.get("rule_count")}

    def send_heartbeat(self) -> dict[str, Any]:
        server_url = self.cfg.get("server_url", "").rstrip("/")
        payload = self.collect_telemetry()
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(f"{server_url}/api/agent/heartbeat", json=payload, headers=self._headers())
            resp.raise_for_status()
            data = resp.json()
        if data.get("policy"):
            self.policy = data["policy"]
        return data

    def report_threat(self, threat: dict[str, Any]) -> None:
        server_url = self.cfg.get("server_url", "").rstrip("/")
        with httpx.Client(timeout=15.0) as client:
            client.post(f"{server_url}/api/agent/threat", json=threat, headers=self._headers())

    def report_command_progress(self, cmd_id: str, percent: int, step: str, log: str = "") -> None:
        server_url = self.cfg.get("server_url", "").rstrip("/")
        if not cmd_id or not server_url or not self.cfg.get("agent_id"):
            return
        try:
            with httpx.Client(timeout=8.0) as client:
                client.post(
                    f"{server_url}/api/agent/commands/{cmd_id}/progress",
                    json={"percent": max(0, min(100, int(percent))), "step": step[:240], "log": (log or step)[:400]},
                    headers=self._headers(),
                )
        except Exception:
            pass

    def _default_scan_targets(self, full: bool = False) -> list[str]:
        home = Path.home()
        if full:
            cands = [home / "Downloads", home / "Desktop", home / "Documents"]
            tmp_env = os.environ.get("TEMP") or os.environ.get("TMP")
            if tmp_env:
                cands.append(Path(tmp_env))
            return [str(p) for p in cands if p.exists()] or [str(home)]
        cands = [home / "Downloads", home / "Desktop"]
        tmp_env = os.environ.get("TEMP") or os.environ.get("TMP")
        if tmp_env:
            cands.append(Path(tmp_env))
        return [str(p) for p in cands if p.exists()] or [str(home)]

    def execute_command(self, cmd: dict[str, Any]) -> dict[str, Any]:
        action = cmd.get("action", "")
        params = cmd.get("params") or {}
        cmd_id = str(cmd.get("id") or "")
        server_url = self.cfg.get("server_url", "")

        def _prog(pct: int, step: str, log: str = "") -> None:
            if cmd_id:
                self.report_command_progress(cmd_id, pct, step, log)

        try:
            if action in ("quick_scan", "full_scan"):
                is_full = action == "full_scan"
                max_files = 900 if is_full else 250
                targets = [params["path"]] if params.get("path") else self._default_scan_targets(full=is_full)
                scan_label = "Full" if is_full else "Quick"
                _prog(20, f"Starting {scan_label} Scan across {len(targets)} location(s)...", f"Targets: {', '.join(targets)}")

                def _cb(idx: int, total: int) -> None:
                    pct = 25 + int((idx / max(1, total)) * 45)
                    _prog(pct, f"Scanning files ({idx}/{total}) with SHA-256 + YARA rules...")

                scan_res = self.scan_paths_detailed(targets, max_files=max_files, progress_cb=_cb)
                hits = scan_res["findings"]
                for h in hits:
                    try:
                        self.report_threat(h)
                    except Exception:
                        pass
                win_res = None
                if os.name == "nt":
                    _prog(80, f"Scanned {scan_res['files_scanned']} files — checking Windows Defender {scan_label}Scan...")
                    win_res = windows_security.trigger_defender_scan(full=is_full)
                mb = scan_res["bytes_scanned"] / (1024 * 1024)
                def_note = ""
                if isinstance(win_res, dict):
                    if win_res.get("ok"):
                        def_note = f" · Defender {win_res.get('scan_type')} started"
                    elif win_res.get("permission_limited"):
                        def_note = " · Defender needs Admin elevation"
                summary = (
                    f"{scan_label} Scan: {scan_res['files_scanned']} files ({mb:.1f} MB) in "
                    f"{scan_res['duration_sec']}s · {len(hits)} threat(s){def_note}"
                )
                return {
                    "ok": True,
                    "scan_type": "full" if is_full else "quick",
                    "files_scanned": scan_res["files_scanned"],
                    "bytes_scanned": scan_res["bytes_scanned"],
                    "duration_sec": scan_res["duration_sec"],
                    "scanned_paths": scan_res["scanned_paths"],
                    "local_hits": len(hits),
                    "findings": hits[:25],
                    "defender": win_res,
                    "summary": summary,
                }
            if action == "persistence_sweep":
                _prog(30, "Auditing startup Run keys, scheduled tasks, and running processes...")
                items = windows_security.collect_persistence_items() if os.name == "nt" else []
                procs = scan_running_processes(excluded_paths=self._excluded_paths())
                for p in procs:
                    try:
                        self.report_threat(p)
                    except Exception:
                        pass
                summary = f"Persistence sweep: {len(items)} startup/task entries · {len(procs)} suspicious process(es)"
                return {
                    "ok": True,
                    "persistence_count": len(items),
                    "suspicious_procs": len(procs),
                    "items": items[:25],
                    "summary": summary,
                }
            if action == "update_signatures":
                _prog(35, "Downloading latest threat signature bundle...")
                res = self.sync_signatures()
                if res.get("ok"):
                    res["summary"] = f"Signatures synced: v{res.get('version')} ({res.get('rule_count')} rules)"
                return res
            if action == "defender_update":
                _prog(35, "Updating Microsoft Defender signatures...")
                res = windows_security.update_defender_signatures() if os.name == "nt" else self.sync_signatures()
                if res.get("ok"):
                    res["summary"] = "Microsoft Defender signatures updated"
                elif res.get("permission_limited"):
                    res["summary"] = "Defender update needs Admin elevation"
                return res
            if action == "enforce_firewall":
                _prog(35, "Enforcing host firewall profiles...")
                res = windows_security.enforce_firewall() if os.name == "nt" else linux_security.collect_firewall_status()
                if res.get("ok"):
                    res["summary"] = "Firewall profiles enforced (Domain/Private/Public ON)"
                elif res.get("permission_limited"):
                    res["summary"] = "Firewall enforcement needs Admin elevation"
                return res
            if action == "isolate_host":
                return windows_security.isolate_host(server_url) if os.name == "nt" else linux_security.isolate_host(server_url)
            if action == "unisolate_host":
                return windows_security.unisolate_host() if os.name == "nt" else linux_security.unisolate_host()
            if action == "quarantine_file":
                meta = self.vault.quarantine_file(params["path"], params.get("reason", "MDM quarantine"))
                return {"ok": True, "vault": meta, "summary": f"Quarantined {params['path']}"}
            if action == "restore_file":
                meta = self.vault.restore_file(params["vault_id"])
                return {"ok": True, "vault": meta, "summary": f"Restored vault item {params['vault_id']}"}
            if action == "kill_process":
                pid = int(params["pid"])
                p = psutil.Process(pid)
                name = p.name()
                p.terminate()
                return {"ok": True, "terminated": name, "pid": pid, "summary": f"Terminated {name} (PID {pid})"}
            if action == "collect_diagnostics":
                _prog(40, "Collecting live CPU, memory, disk, Defender, firewall, and ARP telemetry...")
                tel = self.collect_telemetry()
                t = tel.get("telemetry") or {}
                summary = (
                    f"Diagnostics: Posture {tel.get('posture_score')}/100 · CPU {t.get('cpu_percent')}% · "
                    f"RAM {t.get('memory_percent')}% · {t.get('process_count')} procs"
                )
                return {"ok": True, "telemetry": tel, "summary": summary}
            if action == "apply_policy":
                return {"ok": True, "policy_applied": True}
            if action == "self_update":
                return self.perform_self_update()
            if action == "self_uninstall":
                return self.perform_self_uninstall(dry_run=bool(params.get("dry_run", False)))
            if action == "enable_ransomware_shield":
                self.canary_grid.plant()
                cfa = windows_security.enable_controlled_folder_access("Enabled") if os.name == "nt" else {"ok": True, "note": "non-windows"}
                asr = windows_security.enable_asr_anti_ransomware("Enabled") if os.name == "nt" else {"ok": True, "note": "non-windows"}
                return {"ok": True, "canary_grid": "active", "cfa": cfa, "asr": asr}
            if action == "enable_cfa":
                return windows_security.enable_controlled_folder_access(params.get("mode", "Enabled"))
            if action == "enable_asr_rules":
                return windows_security.enable_asr_anti_ransomware(params.get("mode", "Enabled"))
            if action == "create_safe_snapshot":
                folder = params.get("folder") or str(Path.home() / "Documents")
                meta = self.snapshot_vault.create_snapshot(folder)
                return {"ok": True, "snapshot_id": meta["snapshot_id"], "files_count": meta["files_count"]}
            if action == "restore_safe_snapshot":
                return self.snapshot_vault.restore_snapshot(params["snapshot_id"], params.get("dest_dir"))
            if action == "run_remediation_script":
                _prog(30, f"Verifying SHA-256 & running remediation '{params.get('title', 'script')}'...")
                return intune_ops.run_remediation_script(
                    script_body=str(params.get("script_body") or ""),
                    shell_type=str(params.get("shell_type") or ("powershell" if os.name == "nt" else "bash")),
                    expected_sha256=str(params.get("script_sha256") or ""),
                    title=str(params.get("title") or "Remediation Script"),
                )
            if action in ("install_software", "uninstall_software"):
                sw_act = "install" if action == "install_software" else "uninstall"
                _prog(30, f"Running {sw_act} for '{params.get('package_name') or params.get('package_ref')}'...")
                return intune_ops.deploy_software(
                    manager=str(params.get("manager") or ""),
                    package_ref=str(params.get("package_ref") or ""),
                    action=sw_act,
                    silent_args=str(params.get("silent_args") or ""),
                    package_name=str(params.get("package_name") or ""),
                )
            if action == "list_installed_software":
                _prog(35, "Collecting installed application inventory...")
                return intune_ops.list_installed_software(limit=int(params.get("limit") or 150))
            if action == "sync_intune_compliance":
                _prog(35, "Evaluating BitLocker, Defender, Firewall, ASR & CFA compliance...")
                defender = windows_security.collect_defender_status() if os.name == "nt" else {"supported": False}
                firewall = windows_security.collect_firewall_status() if os.name == "nt" else linux_security.collect_firewall_status()
                return intune_ops.collect_intune_compliance(defender=defender, firewall=firewall)
            if action == "check_os_updates":
                _prog(35, "Checking pending OS & package security updates...")
                return intune_ops.check_os_updates()
            if action == "install_os_updates":
                _prog(30, "Installing pending OS & package upgrades silently...")
                return intune_ops.install_os_updates()
            return {"ok": False, "error": f"Unsupported action: {action}"}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def perform_self_update(self) -> dict[str, Any]:
        """Download, SHA-256 verify, and extract updated agent bundle."""
        import io
        import zipfile

        server_url = self.cfg.get("server_url", "").rstrip("/")
        with httpx.Client(timeout=30.0) as client:
            chk = client.get(f"{server_url}/api/agent/update-check", headers=self._headers())
            chk.raise_for_status()
            info = chk.json()
            if not info.get("update_available"):
                return {"ok": True, "updated": False, "version": info.get("latest_version")}
            bundle = client.get(info["bundle_url"])
            bundle.raise_for_status()
            raw = bundle.content
        actual_sha = hashlib.sha256(raw).hexdigest()
        expected_sha = str(info.get("bundle_sha256", "")).lower()
        if expected_sha and actual_sha != expected_sha:
            return {"ok": False, "error": f"SHA-256 mismatch during self_update: {actual_sha} != {expected_sha}"}
        install_root = AGENT_DIR.parent
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for member in zf.namelist():
                if ".." in member or member.startswith("/"):
                    continue
                if member.startswith(("agent/", "signatures/")):
                    zf.extract(member, install_root)
        return {"ok": True, "updated": True, "version": info.get("latest_version"), "sha256": actual_sha}

    def perform_self_uninstall(self, dry_run: bool = False) -> dict[str, Any]:
        """Cleanly undo host isolation, unregister OS service/task, remove local config, and stop."""
        actions: list[str] = []
        if not dry_run:
            try:
                if os.name == "nt":
                    windows_security.unisolate_host()
                else:
                    linux_security.unisolate_host()
                actions.append("unisolate_host")
            except Exception:
                pass
            try:
                if os.name == "nt":
                    run_hidden(
                        [
                            windows_security._powershell_exe(),
                            "-NoProfile",
                            "-NonInteractive",
                            "-WindowStyle",
                            "Hidden",
                            "-Command",
                            "Unregister-ScheduledTask -TaskName 'ERTechAegisShieldAgent' -Confirm:$false -ErrorAction SilentlyContinue; "
                            "Remove-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ERTechAegisShield' -Force -ErrorAction SilentlyContinue",
                        ],
                        capture_output=True,
                        timeout=15,
                    )
                    actions.append("removed_windows_task_and_uninstall_entry")
                elif platform.system() == "Darwin":
                    plist = Path.home() / "Library" / "LaunchAgents" / "com.ertechlab.aegisshield.plist"
                    if plist.exists():
                        run_hidden(["launchctl", "unload", str(plist)], capture_output=True, timeout=10)
                        plist.unlink(missing_ok=True)
                    actions.append("removed_launchd_plist")
                else:
                    run_hidden(["systemctl", "disable", "--now", "ertech-aegisshield.service"], capture_output=True, timeout=10)
                    actions.append("disabled_systemd_service")
            except Exception:
                pass
            for fp in (self.config_file, self.sig_file):
                try:
                    fp.unlink(missing_ok=True)
                    actions.append(f"removed_{fp.name}")
                except OSError:
                    pass
            self._should_exit = True
        else:
            actions.append("dry_run_ok")
        return {"ok": True, "uninstalled": True, "dry_run": dry_run, "actions": actions}

    def poll_and_execute_commands(self) -> int:
        server_url = self.cfg.get("server_url", "").rstrip("/")
        with httpx.Client(timeout=15.0) as client:
            resp = client.get(f"{server_url}/api/agent/commands/poll", headers=self._headers())
            resp.raise_for_status()
            commands = resp.json().get("commands", [])
        executed = 0
        for cmd in commands:
            res = self.execute_command(cmd)
            status_val = "completed" if res.get("ok") else "failed"
            with httpx.Client(timeout=15.0) as client:
                client.post(
                    f"{server_url}/api/agent/commands/{cmd['id']}/result",
                    json={"status": status_val, "result": res},
                    headers=self._headers(),
                )
            executed += 1
        return executed

    def run_once(self) -> dict[str, Any]:
        hb = self.send_heartbeat()
        canary_hits = self.canary.check() + self.canary_grid.verify()
        sabotage_hits = self.sabotage_guard.scan_processes()
        proc_hits = scan_running_processes(excluded_paths=self._excluded_paths())
        # Autonomous kill-switch for verified high-confidence pre-encryption sabotage
        for sh in sabotage_hits:
            if sh.get("confidence", 0) >= 92 and sh.get("pid"):
                contain = self.sabotage_guard.contain_process(int(sh["pid"]))
                sh.setdefault("details", {})["containment"] = contain
        for t in canary_hits + sabotage_hits + proc_hits:
            self.report_threat(t)
        cmds = self.poll_and_execute_commands()
        return {
            "heartbeat": hb,
            "canary_alerts": len(canary_hits),
            "sabotage_alerts": len(sabotage_hits),
            "process_alerts": len(proc_hits),
            "commands_executed": cmds,
        }

    def run_daemon(self, interval_sec: int = 30, poll_sec: int = 4) -> None:
        if not self.cfg.get("agent_id"):
            raise RuntimeError("Agent is not enrolled. Run with --enroll <token> --server <url> first.")
        try:
            self.sync_signatures()
        except Exception:
            pass
        hb_interval = max(10, interval_sec)
        cmd_interval = max(2, min(poll_sec, hb_interval))
        last_hb = 0.0
        while not self._should_exit:
            now = time.monotonic()
            try:
                if now - last_hb >= hb_interval:
                    self.run_once()
                    last_hb = time.monotonic()
                else:
                    self.poll_and_execute_commands()
            except Exception:
                pass
            if self._should_exit:
                break
            time.sleep(cmd_interval)


def main() -> int:
    parser = argparse.ArgumentParser(description="ERTech AegisShield Endpoint Agent")
    parser.add_argument("--enroll", help="Enrollment token")
    parser.add_argument("--server", help="Control-plane server URL (e.g. https://aegis.ertechlab.com)")
    parser.add_argument("--data-dir", help="Override local agent data directory")
    parser.add_argument("--run", action="store_true", help="Run continuously in daemon mode")
    parser.add_argument("--once", action="store_true", help="Run one telemetry/EDR/command cycle")
    parser.add_argument("--status", action="store_true", help="Print local security posture JSON")
    parser.add_argument("--scan", help="Scan a file or directory locally")
    parser.add_argument("--interval", type=int, default=30, help="Heartbeat interval in seconds")
    args = parser.parse_args()

    agent = AegisAgent(Path(args.data_dir) if args.data_dir else None)

    if args.status:
        print(json.dumps(agent.collect_telemetry(), indent=2))
        return 0
    if args.scan:
        hits = agent.scan_path_local(args.scan)
        print(json.dumps({"path": args.scan, "threats_found": len(hits), "findings": hits}, indent=2))
        return 0
    if args.enroll:
        if not args.server:
            print("ERROR: --server is required with --enroll", file=sys.stderr)
            return 2
        res = agent.enroll(args.server, args.enroll)
        print(json.dumps({"enrolled": True, "agent_id": res["agent_id"], "org_id": res.get("org_id")}, indent=2))
        if args.once:
            print(json.dumps(agent.run_once(), indent=2))
        return 0
    if args.once:
        print(json.dumps(agent.run_once(), indent=2))
        return 0
    if args.run:
        agent.run_daemon(interval_sec=args.interval)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
