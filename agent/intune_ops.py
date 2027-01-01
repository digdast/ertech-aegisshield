"""Cross-OS zero-popup Intune-class operations & SHA-256 verified remediation script runner.

All subprocess invocations go strictly through agent.proc_utils.run_hidden (CREATE_NO_WINDOW).
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from agent import windows_security
from agent.proc_utils import run_hidden

SAFE_PKG_REF_RE = re.compile(r"^[A-Za-z0-9._:@/+=-]{1,120}$")
SAFE_SILENT_ARG_RE = re.compile(r"^[A-Za-z0-9._:/=,\s-]{0,120}$")


def validate_package_ref(manager: str, package_ref: str) -> str:
    ref = (package_ref or "").strip()
    if manager in ("msi_url", "exe_url"):
        if not ref.startswith("https://") or len(ref) > 300:
            raise ValueError("Direct installer URLs must use https://")
        if any(ch in ref for ch in ('"', "'", ";", "|", "&", "`", "\n", "\r")):
            raise ValueError("Installer URL contains disallowed characters")
        return ref
    if not SAFE_PKG_REF_RE.match(ref):
        raise ValueError(f"Invalid package identifier: {ref!r}")
    return ref


def run_remediation_script(
    script_body: str,
    shell_type: str,
    expected_sha256: str,
    title: str = "Remediation Script",
    timeout: int = 120,
) -> dict[str, Any]:
    """Verify SHA-256 integrity of a remediation script and execute it silently."""
    body = script_body or ""
    if not expected_sha256:
        return {"ok": False, "error": "Missing expected_sha256; refusing unsigned script execution."}
    actual_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
    if actual_sha.lower() != expected_sha256.strip().lower():
        return {
            "ok": False,
            "error": f"SHA-256 integrity mismatch (expected {expected_sha256[:12]}..., got {actual_sha[:12]}...).",
            "summary": "Refused tampered remediation script (SHA-256 mismatch)",
        }

    t0 = time.monotonic()
    suffix = ".ps1" if shell_type == "powershell" else ".sh"
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=suffix, delete=False) as tf:
            tf.write(body)
            tmp_path = tf.name

        if os.name == "nt" and shell_type == "powershell":
            cmd = [
                windows_security._powershell_exe(),
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                tmp_path,
            ]
        elif shell_type == "bash" and shutil.which("bash"):
            cmd = ["bash", tmp_path]
        elif shutil.which("sh"):
            cmd = ["sh", tmp_path]
        else:
            return {"ok": False, "error": f"No compatible shell available for '{shell_type}' on {platform.system()}."}

        proc = run_hidden(cmd, capture_output=True, text=True, timeout=timeout)
        dur = round(max(0.01, time.monotonic() - t0), 2)
        stdout = (proc.stdout or "").strip()[:3000]
        stderr = (proc.stderr or "").strip()[:1500]
        ok = proc.returncode == 0
        first_line = (stdout.splitlines()[0] if stdout else stderr.splitlines()[0] if stderr else "Completed")[:120]
        summary = f"Script '{title[:48]}' {'OK' if ok else 'failed'} (exit {proc.returncode} in {dur}s) · {first_line}"
        return {
            "ok": ok,
            "exit_code": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "duration_sec": dur,
            "sha256": actual_sha,
            "summary": summary,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc), "summary": f"Script error: {exc}"}
    finally:
        if tmp_path:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except OSError:
                pass


def _find_winget() -> str | None:
    hit = shutil.which("winget")
    if hit:
        return hit
    if os.name == "nt":
        local_apps = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WindowsApps" / "winget.exe"
        if local_apps.exists():
            return str(local_apps)
    return None


def check_manager_os_compatibility(manager: str, current_os: str | None = None) -> tuple[bool, str]:
    """Verify package manager is supported on the current host OS before executing."""
    mgr = (manager or "").strip().lower()
    raw_os = (current_os or platform.system()).strip().lower()
    if "win" in raw_os or raw_os == "nt":
        host_os = "windows"
    elif "darwin" in raw_os or "mac" in raw_os:
        host_os = "macos"
    elif "bsd" in raw_os:
        host_os = "freebsd"
    else:
        host_os = "linux"

    os_labels = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "freebsd": "FreeBSD"}
    mgr_os = {
        "winget": ("windows",),
        "msi_url": ("windows",),
        "exe_url": ("windows",),
        "apt": ("linux",),
        "dnf": ("linux",),
        "brew": ("macos", "linux"),
    }
    allowed = mgr_os.get(mgr)
    if allowed and host_os not in allowed:
        req = " / ".join(os_labels.get(x, x) for x in allowed)
        return (
            False,
            f"Incompatible OS: '{mgr}' packages only run on {req}, but this endpoint runs {os_labels.get(host_os, host_os)}.",
        )
    return True, ""


def deploy_software(
    manager: str,
    package_ref: str,
    action: str = "install",
    silent_args: str = "",
    package_name: str = "",
    timeout: int = 240,
) -> dict[str, Any]:
    """Silently install or uninstall a validated software package via native OS package manager."""
    label = package_name or package_ref
    if action not in ("install", "uninstall"):
        return {"ok": False, "error": f"Invalid software action: {action}"}
    compat_ok, compat_msg = check_manager_os_compatibility(manager)
    if not compat_ok:
        return {
            "ok": False,
            "incompatible_os": True,
            "manager": manager,
            "error": compat_msg,
            "summary": f"Cannot {action} {label}: {compat_msg}",
        }
    try:
        ref = validate_package_ref(manager, package_ref)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "summary": f"Blocked invalid package ref: {exc}"}

    safe_args = [a for a in silent_args.split() if a] if (silent_args and SAFE_SILENT_ARG_RE.match(silent_args)) else []
    t0 = time.monotonic()

    try:
        if manager == "winget":
            wg = _find_winget()
            if not wg:
                return {"ok": False, "error": "winget is not installed on this Windows host.", "summary": "winget not available"}
            if action == "install":
                cmd = [
                    wg, "install", "--id", ref, "--exact", "--silent",
                    "--accept-package-agreements", "--accept-source-agreements",
                    "--disable-interactivity",
                ] + safe_args
            else:
                cmd = [wg, "uninstall", "--id", ref, "--exact", "--silent", "--disable-interactivity"]
            proc = run_hidden(cmd, capture_output=True, text=True, timeout=timeout)
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[:2500]
            low = out.lower()
            already_ok = (
                "already installed" in low
                or "no available upgrade" in low
                or "no applicable upgrade" in low
                or "found an existing package already installed" in low
            )
            not_found_uninstall = action == "uninstall" and "no installed package found" in low
            ok = proc.returncode == 0 or already_ok or not_found_uninstall
            status_word = "already installed" if (already_ok and action == "install") else ("not installed" if not_found_uninstall else f"{action}ed")
            return {
                "ok": ok,
                "manager": manager,
                "package_ref": ref,
                "action": action,
                "exit_code": proc.returncode,
                "duration_sec": round(time.monotonic() - t0, 2),
                "output": out[:2000],
                "summary": f"{label} ({ref}) — {status_word}" if ok else f"{label} {action} failed (exit {proc.returncode})",
            }

        if manager == "apt":
            apt_bin = shutil.which("apt-get")
            if not apt_bin:
                msg = f"Cannot {action} {label}: 'apt-get' is not installed on this host ({platform.system()})."
                return {"ok": False, "incompatible_os": True, "manager": manager, "error": msg, "summary": msg}
            sub = "install" if action == "install" else "remove"
            cmd = [apt_bin, sub, "-y", ref]
            proc = run_hidden(cmd, capture_output=True, text=True, timeout=timeout)
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[:2000]
            ok = proc.returncode == 0
            return {
                "ok": ok, "manager": manager, "package_ref": ref, "action": action,
                "exit_code": proc.returncode, "output": out,
                "summary": f"apt {sub} {label}: {'OK' if ok else f'exit {proc.returncode}'}",
            }

        if manager == "dnf":
            dnf_bin = shutil.which("dnf")
            if not dnf_bin:
                msg = f"Cannot {action} {label}: 'dnf' is not installed on this host ({platform.system()})."
                return {"ok": False, "incompatible_os": True, "manager": manager, "error": msg, "summary": msg}
            sub = "install" if action == "install" else "remove"
            cmd = [dnf_bin, sub, "-y", ref]
            proc = run_hidden(cmd, capture_output=True, text=True, timeout=timeout)
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[:2000]
            ok = proc.returncode == 0
            return {
                "ok": ok, "manager": manager, "package_ref": ref, "action": action,
                "exit_code": proc.returncode, "output": out,
                "summary": f"dnf {sub} {label}: {'OK' if ok else f'exit {proc.returncode}'}",
            }

        if manager == "brew":
            brew_bin = shutil.which("brew")
            if not brew_bin:
                msg = f"Cannot {action} {label}: Homebrew ('brew') is not installed on this host ({platform.system()})."
                return {"ok": False, "incompatible_os": True, "manager": manager, "error": msg, "summary": msg}
            sub = "install" if action == "install" else "uninstall"
            cmd = [brew_bin, sub, ref]
            proc = run_hidden(cmd, capture_output=True, text=True, timeout=timeout)
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[:2000]
            ok = proc.returncode == 0
            return {
                "ok": ok, "manager": manager, "package_ref": ref, "action": action,
                "exit_code": proc.returncode, "output": out,
                "summary": f"brew {sub} {label}: {'OK' if ok else f'exit {proc.returncode}'}",
            }

        if manager == "msi_url" and os.name == "nt":
            if action == "uninstall":
                return {"ok": False, "error": "Uninstall MSI URL apps via Installed Apps or winget ID."}
            import httpx

            with tempfile.NamedTemporaryFile(suffix=".msi", delete=False) as tf:
                tmp_msi = tf.name
            try:
                with httpx.Client(timeout=120.0, follow_redirects=True) as client:
                    resp = client.get(ref)
                    resp.raise_for_status()
                    Path(tmp_msi).write_bytes(resp.content)
                proc = run_hidden(["msiexec.exe", "/i", tmp_msi, "/qn", "/norestart"] + safe_args, capture_output=True, text=True, timeout=timeout)
                ok = proc.returncode in (0, 3010)
                return {
                    "ok": ok, "manager": manager, "package_ref": ref, "action": action,
                    "exit_code": proc.returncode, "output": (proc.stdout or proc.stderr or "")[:1500],
                    "summary": f"MSI install {label}: {'OK' if ok else f'exit {proc.returncode}'}",
                }
            finally:
                Path(tmp_msi).unlink(missing_ok=True)

        return {"ok": False, "error": f"Package manager '{manager}' is unsupported on {platform.system()}."}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "summary": f"{label} {action} error: {exc}"}


def list_installed_software(limit: int = 150) -> dict[str, Any]:
    """Enumerate installed applications natively on Windows, Linux, or macOS."""
    apps: list[dict[str, str]] = []
    try:
        if os.name == "nt":
            ps = (
                "$keys = @("
                "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'"
                "); "
                "$items = Get-ItemProperty $keys -ErrorAction SilentlyContinue | "
                "Where-Object { $_.DisplayName -and $_.DisplayName.Trim().Length -gt 0 } | "
                "Select-Object DisplayName,DisplayVersion,Publisher -Unique | "
                f"Sort-Object DisplayName | Select-Object -First {int(limit)}; "
                "@($items) | ForEach-Object { @{ name=[string]$_.DisplayName; version=[string]$_.DisplayVersion; publisher=[string]$_.Publisher } } | "
                "ConvertTo-Json -Compress"
            )
            proc = run_hidden(windows_security.PS_PREFIX + [ps], capture_output=True, text=True, timeout=25)
            out = (proc.stdout or "").strip()
            if out:
                parsed = json.loads(out)
                apps = parsed if isinstance(parsed, list) else [parsed]
        elif shutil.which("dpkg-query"):
            proc = run_hidden(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n"], capture_output=True, text=True, timeout=20)
            for line in (proc.stdout or "").splitlines()[:limit]:
                parts = line.split("\t")
                if parts:
                    apps.append({"name": parts[0], "version": parts[1] if len(parts) > 1 else "", "publisher": parts[2][:60] if len(parts) > 2 else ""})
        elif shutil.which("rpm"):
            proc = run_hidden(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\t%{VENDOR}\n"], capture_output=True, text=True, timeout=20)
            for line in (proc.stdout or "").splitlines()[:limit]:
                parts = line.split("\t")
                if parts:
                    apps.append({"name": parts[0], "version": parts[1] if len(parts) > 1 else "", "publisher": parts[2][:60] if len(parts) > 2 else ""})
        elif platform.system() == "Darwin":
            app_dir = Path("/Applications")
            if app_dir.exists():
                for p in sorted(app_dir.glob("*.app"))[:limit]:
                    apps.append({"name": p.stem, "version": "", "publisher": "macOS App"})
    except Exception as exc:
        return {"ok": False, "error": str(exc), "apps": [], "count": 0, "summary": f"Inventory error: {exc}"}

    return {
        "ok": True,
        "count": len(apps),
        "apps": apps,
        "summary": f"Inventory collected: {len(apps)} installed application(s)",
    }


def collect_intune_compliance(defender: dict[str, Any] | None = None, firewall: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run an Intune-style device compliance scorecard check natively."""
    defender = defender or {}
    firewall = firewall or {}
    checks: list[dict[str, Any]] = []

    if os.name == "nt":
        # Defender Realtime
        rt = bool(defender.get("realtime")) if not defender.get("permission_limited") else None
        checks.append({"check": "Antivirus Real-Time", "status": "pass" if rt else ("warn" if rt is None else "fail"), "detail": "Enabled" if rt else ("Permission limited" if rt is None else "Disabled")})
        # Firewall Profiles
        profs = firewall.get("profiles") or []
        if profs:
            all_on = all(bool(p.get("Enabled")) for p in profs)
            checks.append({"check": "Windows Firewall", "status": "pass" if all_on else "fail", "detail": f"{sum(1 for p in profs if p.get('Enabled'))}/{len(profs)} profiles enabled"})
        else:
            checks.append({"check": "Windows Firewall", "status": "warn", "detail": "Unable to read firewall profiles"})
        # Signature Freshness
        age = defender.get("sig_age_days")
        if age is not None:
            checks.append({"check": "AV Signature Freshness", "status": "pass" if int(age) <= 3 else "fail", "detail": f"{age} day(s) old"})
        # Tamper Protection & ASR & CFA
        tamper = defender.get("tamper")
        checks.append({"check": "Tamper Protection", "status": "pass" if tamper else "warn", "detail": "Enabled" if tamper else "Check/Admin"})
        asr = int(defender.get("asr_rules_count") or 0)
        checks.append({"check": "Anti-Ransomware ASR", "status": "pass" if asr >= 4 else "warn", "detail": f"{asr} rule(s) active"})
        cfa = int(defender.get("cfa_enabled") or 0)
        checks.append({"check": "Controlled Folder Access", "status": "pass" if cfa >= 1 else "warn", "detail": "Enabled" if cfa >= 1 else "Not enabled"})
        # BitLocker check
        bl_status = "warn"
        bl_detail = "Requires elevation to query"
        try:
            proc = run_hidden(
                windows_security.PS_PREFIX + ["try { $v = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop; \"$($v.ProtectionStatus)|$($v.EncryptionPercentage)\" } catch { 'LIMITED' }"],
                capture_output=True, text=True, timeout=12,
            )
            out = (proc.stdout or "").strip()
            if out and out != "LIMITED" and "|" in out:
                prot, pct = out.split("|", 1)
                bl_status = "pass" if prot.strip().lower() == "on" else "fail"
                bl_detail = f"Protection={prot.strip()}, Encrypted={pct.strip()}%"
        except Exception:
            pass
        checks.append({"check": "BitLocker Encryption (C:)", "status": bl_status, "detail": bl_detail})
    else:
        checks.append({"check": "Host Firewall", "status": "pass" if firewall.get("active") else "warn", "detail": "Active" if firewall.get("active") else "Check ufw/pf/nftables"})
        checks.append({"check": "OS Platform", "status": "pass", "detail": f"{platform.system()} {platform.release()}"})
        checks.append({"check": "Python Agent Security", "status": "pass", "detail": "Zero-popup daemon active"})

    points = {"pass": 100, "warn": 70, "fail": 0}
    score = int(sum(points.get(c["status"], 50) for c in checks) / max(1, len(checks)))
    fails = sum(1 for c in checks if c["status"] == "fail")
    compliant = fails == 0 and score >= 75
    return {
        "ok": True,
        "compliant": compliant,
        "compliance_score": score,
        "fails": fails,
        "checks": checks,
        "summary": f"Compliance {'COMPLIANT' if compliant else 'NON-COMPLIANT'} · {score}/100 ({sum(1 for c in checks if c['status']=='pass')}/{len(checks)} passed, {fails} failed)",
    }


def check_os_updates() -> dict[str, Any]:
    """Check pending package / OS updates natively."""
    updates: list[str] = []
    try:
        if os.name == "nt":
            wg = _find_winget()
            if wg:
                proc = run_hidden([wg, "upgrade", "--accept-source-agreements", "--disable-interactivity"], capture_output=True, text=True, timeout=45)
                for line in (proc.stdout or "").splitlines():
                    s = line.strip()
                    if s and not s.startswith(("-", "Name ", "The following", "upgrades available", "\\", "|", "/")):
                        if len(s) > 8 and not s.startswith("No installed"):
                            updates.append(s[:120])
                updates = updates[:30]
            else:
                return {"ok": True, "count": 0, "updates": [], "summary": "winget not installed; Windows Update check unavailable"}
        elif shutil.which("apt"):
            proc = run_hidden(["apt", "list", "--upgradable"], capture_output=True, text=True, timeout=30)
            updates = [l.strip()[:120] for l in (proc.stdout or "").splitlines()[1:31] if l.strip()]
        elif shutil.which("dnf"):
            proc = run_hidden(["dnf", "check-update"], capture_output=True, text=True, timeout=30)
            updates = [l.strip()[:120] for l in (proc.stdout or "").splitlines()[:30] if l.strip()]
        elif platform.system() == "Darwin":
            proc = run_hidden(["softwareupdate", "-l"], capture_output=True, text=True, timeout=30)
            updates = [l.strip()[:120] for l in (proc.stdout or "").splitlines()[:30] if l.strip()]
    except Exception as exc:
        return {"ok": False, "error": str(exc), "count": 0, "updates": [], "summary": f"Update check error: {exc}"}
    return {
        "ok": True,
        "count": len(updates),
        "updates": updates,
        "summary": f"OS Update check: {len(updates)} pending upgrade line(s) found",
    }


def install_os_updates(timeout: int = 240) -> dict[str, Any]:
    """Trigger safe silent package upgrades natively (winget upgrade --all / apt upgrade)."""
    try:
        if os.name == "nt":
            wg = _find_winget()
            if not wg:
                return {"ok": False, "error": "winget is not installed.", "summary": "winget not available"}
            proc = run_hidden(
                [wg, "upgrade", "--all", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"],
                capture_output=True, text=True, timeout=timeout,
            )
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[:2000]
            ok = proc.returncode == 0 or "no available upgrade" in out.lower()
            return {"ok": ok, "exit_code": proc.returncode, "output": out, "summary": f"winget upgrade --all: {'OK' if ok else f'exit {proc.returncode}'}"}
        if shutil.which("apt-get"):
            proc = run_hidden(["apt-get", "upgrade", "-y"], capture_output=True, text=True, timeout=timeout)
            return {"ok": proc.returncode == 0, "exit_code": proc.returncode, "output": (proc.stdout or proc.stderr or "")[:2000], "summary": f"apt upgrade: exit {proc.returncode}"}
        if shutil.which("dnf"):
            proc = run_hidden(["dnf", "upgrade", "-y"], capture_output=True, text=True, timeout=timeout)
            return {"ok": proc.returncode == 0, "exit_code": proc.returncode, "output": (proc.stdout or proc.stderr or "")[:2000], "summary": f"dnf upgrade: exit {proc.returncode}"}
        return {"ok": False, "error": f"Automatic upgrade unsupported on {platform.system()}."}
    except Exception as exc:
        return {"ok": False, "error": str(exc), "summary": f"OS update error: {exc}"}
