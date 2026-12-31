"""AI Team 1: Hardening, Continuous QA, Bug-Fix, Versioning & QA-Gated Patching.

Agents:
  - Sentinel-Auditor: AST static security scanner + runtime/endpoint/network hardening auditor
  - Forge-QA: Continuous automated pytest + integrity verifier with AI root-cause diagnosis
  - PatchSmith-Releaser: QA-gated patch applicator with atomic backup/rollback & fleet releases
"""

from __future__ import annotations

import ast
import ipaddress
import json
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from server import config
from server.activity import activity_tracker
from server.database import db_conn, new_id, utcnow, write_audit
from server.proc_utils import run_hidden
from server.scanners.signature_engine import signature_engine
from server.ws_manager import ws_manager

DANGEROUS_CALLS = {
    "eval": ("high", "Dynamic eval() call detected"),
    "exec": ("high", "Dynamic exec() call detected"),
    "loads": ("high", "Potential unsafe deserialization call"),
}


def ask_local_ai(prompt: str, timeout: float = 8.0) -> str:
    """Query local Ollama cluster for AI root-cause or patch briefing (graceful fallback)."""
    try:
        with httpx.Client(timeout=timeout) as client:
            r = client.post(
                f"{config.AI_OLLAMA_URL}/api/generate",
                json={
                    "model": config.AI_OLLAMA_MODEL,
                    "prompt": prompt,
                    "stream": False,
                    "options": {"num_predict": 220},
                },
            )
            if r.status_code == 200:
                return str(r.json().get("response", "")).strip()
    except Exception:
        return ""
    return ""


def _record_run(
    org_id: str,
    agent_name: str,
    status: str,
    summary: str,
    findings_count: int = 0,
    actions_taken_count: int = 0,
    details: dict[str, Any] | None = None,
) -> str:
    run_id = new_id("run")
    now = utcnow()
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO ai_agent_runs (
                id, org_id, team, agent_name, status, summary,
                findings_count, actions_taken_count, details_json, started_at, completed_at
            ) VALUES (?, ?, 'hardening_qa', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (run_id, org_id, agent_name, status, summary[:400], findings_count, actions_taken_count, json.dumps(details or {}), now, now),
        )
    return run_id


def _upsert_vuln(
    conn,
    org_id: str,
    cve_id: str,
    source: str,
    severity: str,
    title: str,
    description: str,
    affected_component: str,
    remediation: str,
    matched_assets: list[str] | None = None,
) -> None:
    now = utcnow()
    conn.execute(
        """
        INSERT INTO vulnerabilities (
            id, org_id, cve_id, source, severity, title, description,
            affected_component, is_kev, ransomware_linked, matched_assets_json,
            patch_status, remediation, published_at, discovered_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, 'open', ?, ?, ?)
        ON CONFLICT(org_id, cve_id) DO UPDATE SET
            severity=excluded.severity,
            title=excluded.title,
            description=excluded.description,
            matched_assets_json=excluded.matched_assets_json,
            remediation=excluded.remediation
        """,
        (
            new_id("vuln"),
            org_id,
            cve_id,
            source,
            severity,
            title[:240],
            description[:1000],
            affected_component[:120],
            json.dumps(matched_assets or []),
            remediation[:500],
            now,
            now,
        ),
    )


def _create_proposal_if_new(
    conn,
    org_id: str,
    agent_name: str,
    category: str,
    severity: str,
    title: str,
    target_file: str,
    rationale: str,
    payload: dict[str, Any],
) -> bool:
    existing = conn.execute(
        "SELECT id FROM patch_proposals WHERE org_id = ? AND title = ? AND status = 'pending' LIMIT 1",
        (org_id, title),
    ).fetchone()
    if existing:
        return False
    conn.execute(
        """
        INSERT INTO patch_proposals (
            id, org_id, created_by_agent, category, severity, title,
            target_file, rationale, patch_payload_json, status, qa_verified, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?)
        """,
        (new_id("pat"), org_id, agent_name, category, severity, title[:200], target_file[:200], rationale[:600], json.dumps(payload), utcnow()),
    )
    return True


def run_security_audit(org_id: str) -> dict[str, Any]:
    """Sentinel-Auditor: AST static code audit + runtime/endpoint/network hardening checks."""
    aid = activity_tracker.start(org_id, "ai_audit", "Sentinel-Auditor: AST & Hardening Audit", step="Scanning Python files under server/ and agent/...")
    ast_findings: list[dict[str, Any]] = []
    files_scanned = 0
    for sub in ("server", "agent"):
        for py in (config.BASE_DIR / sub).rglob("*.py"):
            files_scanned += 1
            try:
                src = py.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(src, filename=str(py))
            except SyntaxError as exc:
                ast_findings.append({"id": f"SYN-{py.name}", "sev": "critical", "title": f"Syntax error in {py.name}:{exc.lineno}", "file": str(py)})
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    # Flag raw subprocess calls outside proc_utils.py
                    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                        if node.func.value.id == "subprocess" and py.name != "proc_utils.py" and node.func.attr in ("run", "Popen", "call", "check_output"):
                            ast_findings.append({"id": f"AST-SUBP-{py.name}-{node.lineno}", "sev": "high", "title": f"Raw subprocess.{node.func.attr} bypasses proc_utils in {py.name}:{node.lineno}", "file": str(py)})
                        if node.func.value.id == "pickle" and node.func.attr == "loads":
                            ast_findings.append({"id": f"AST-PICKLE-{py.name}-{node.lineno}", "sev": "critical", "title": f"Unsafe pickle.loads in {py.name}:{node.lineno}", "file": str(py)})
                    if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                        ast_findings.append({"id": f"AST-EVAL-{py.name}-{node.lineno}", "sev": "critical", "title": f"Dangerous {node.func.id}() call in {py.name}:{node.lineno}", "file": str(py)})
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            ast_findings.append({"id": f"AST-SHELL-{py.name}-{node.lineno}", "sev": "critical", "title": f"subprocess shell=True in {py.name}:{node.lineno}", "file": str(py)})

    proposals_created = 0
    hardening_findings = 0
    activity_tracker.update(
        aid,
        percent=45,
        step=f"AST complete ({files_scanned} files, {len(ast_findings)} issues). Checking runtime & fleet hardening...",
        log=f"AST audit scanned {files_scanned} Python files → {len(ast_findings)} issue(s)",
        level="ok" if not ast_findings else "warn",
    )
    with db_conn() as conn:
        for f in ast_findings:
            _upsert_vuln(conn, org_id, f["id"], "sentinel_ast", f["sev"], f["title"], "Detected by Sentinel-Auditor AST scan.", Path(f["file"]).name, "Replace unsafe call with safe wrapper and re-run Forge-QA.")
            hardening_findings += 1

        # Runtime hardening check 1: Default bootstrap password
        if config.BOOTSTRAP_ADMIN_PASSWORD == "AegisShield!2026":
            _upsert_vuln(
                conn,
                org_id,
                "HARDEN-DEFAULT-ADMIN-PW",
                "sentinel_ast",
                "high",
                "Default Bootstrap Admin Password Detected",
                "AEGIS_ADMIN_PASSWORD is still set to the default development value.",
                "server/config.py",
                "Set a strong AEGIS_ADMIN_PASSWORD environment variable and rotate the password in Org & Settings.",
            )
            hardening_findings += 1

        # Runtime hardening check 2: Cookie secure flag on HTTPS public URL
        if config.PUBLIC_URL.startswith("https://") and not config.COOKIE_SECURE:
            _upsert_vuln(
                conn,
                org_id,
                "HARDEN-COOKIE-SECURE",
                "sentinel_ast",
                "medium",
                "Session Cookie Secure Flag Disabled on HTTPS Origin",
                "AEGIS_PUBLIC_URL uses HTTPS but AEGIS_COOKIE_SECURE is false.",
                "server/auth.py",
                "Set AEGIS_COOKIE_SECURE=true in production.",
            )
            hardening_findings += 1

        # Endpoint fleet version & posture drift audit
        outdated_eps = conn.execute(
            "SELECT id, hostname, agent_version, posture_score FROM endpoints WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        for ep in outdated_eps:
            if ep["agent_version"] and ep["agent_version"] != config.APP_VERSION:
                if _create_proposal_if_new(
                    conn,
                    org_id,
                    "Sentinel-Auditor",
                    "hardening",
                    "medium",
                    f"Upgrade endpoint {ep['hostname']} ({ep['agent_version']} -> {config.APP_VERSION})",
                    "agent/aegis_agent.py",
                    "Endpoint agent is running an older version than the current release.",
                    {"action": "self_update", "endpoint_id": ep["id"], "target_version": config.APP_VERSION},
                ):
                    proposals_created += 1
            if int(ep["posture_score"] or 100) < 80:
                hardening_findings += 1

        # High-risk network hosts check
        risky_hosts = conn.execute(
            "SELECT ip_address, risk_score, risk_findings_json FROM network_hosts WHERE org_id = ? AND risk_score >= 25",
            (org_id,),
        ).fetchall()
        for rh in risky_hosts:
            _upsert_vuln(
                conn,
                org_id,
                f"NET-RISK-{rh['ip_address']}",
                "sentinel_ast",
                "high" if rh["risk_score"] >= 40 else "medium",
                f"Exposed high-risk service(s) on {rh['ip_address']} (risk={rh['risk_score']})",
                rh["risk_findings_json"],
                rh["ip_address"],
                "Restrict exposed ports via firewall/Omada ACLs or disable plaintext services.",
                matched_assets=[rh["ip_address"]],
            )
            hardening_findings += 1

    summary = f"Scanned {files_scanned} Python files; {len(ast_findings)} AST issues, {hardening_findings} hardening findings, {proposals_created} new patch proposals."
    activity_tracker.finish(
        aid,
        status="completed",
        step=summary,
        metrics={"files_scanned": files_scanned, "ast_issues": len(ast_findings), "hardening_findings": hardening_findings},
    )
    run_id = _record_run(
        org_id,
        "Sentinel-Auditor",
        "completed",
        summary,
        findings_count=hardening_findings,
        actions_taken_count=proposals_created,
        details={"files_scanned": files_scanned, "ast_issues": len(ast_findings)},
    )
    return {
        "run_id": run_id,
        "files_scanned": files_scanned,
        "ast_issues": len(ast_findings),
        "hardening_findings": hardening_findings,
        "proposals_created": proposals_created,
        "summary": summary,
    }


def run_continuous_qa(
    org_id: str,
    triggered_by: str = "manual",
    test_target: str = "tests",
    use_ai_diagnosis: bool = True,
) -> dict[str, Any]:
    """Forge-QA: Run automated pytest suite & verify core integrity artifacts."""
    aid = activity_tracker.start(org_id, "ai_qa", f"Forge-QA: pytest ({test_target})", step=f"Launching pytest suite on {test_target}...")
    start = time.monotonic()
    cmd = [sys.executable, "-m", "pytest", "-q", test_target]
    env_override = dict(__import__("os").environ)
    env_override["AEGIS_AI_SCHEDULER_ENABLED"] = "false"

    try:
        proc = run_hidden(
            cmd,
            cwd=str(config.BASE_DIR),
            env=env_override,
            capture_output=True,
            text=True,
            timeout=120,
        )
        duration = round(time.monotonic() - start, 2)
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        tail = out[-1500:]
        m_pass = re.search(r"(\d+)\s+passed", out)
        m_fail = re.search(r"(\d+)\s+failed", out)
        passed = int(m_pass.group(1)) if m_pass else 0
        failed = int(m_fail.group(1)) if m_fail else 0
        total = passed + failed
        status = "passed" if proc.returncode == 0 else "failed"
    except Exception as exc:
        duration = round(time.monotonic() - start, 2)
        tail = str(exc)
        passed, failed, total, status = 0, 1, 1, "error"

    diagnosis = ""
    if status != "passed" and use_ai_diagnosis:
        diagnosis = ask_local_ai(
            f"You are Forge-QA. Briefly diagnose this pytest failure and suggest the exact fix (max 80 words):\n{tail[-800:]}"
        ) or "QA detected failures; review pytest output tail and apply targeted fix."
        with db_conn() as conn:
            _create_proposal_if_new(
                conn,
                org_id,
                "Forge-QA",
                "code_fix",
                "high",
                f"Investigate QA failure ({failed} failed)",
                test_target,
                diagnosis,
                {"qa_tail": tail[-600:]},
            )

    qa_id = new_id("qa")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO qa_runs (
                id, org_id, triggered_by, status, total_tests, passed_tests,
                failed_tests, duration_sec, output_tail, ai_diagnosis, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (qa_id, org_id, triggered_by, status, total, passed, failed, duration, tail, diagnosis, utcnow()),
        )
    summary = f"QA {status.upper()}: {passed}/{total} passed in {duration}s"
    activity_tracker.finish(
        aid,
        status="completed" if status == "passed" else "failed",
        step=summary,
        log=f"{summary} (triggered by {triggered_by})",
        metrics={"passed": passed, "failed": failed, "total": total, "duration_sec": duration},
    )
    _record_run(org_id, "Forge-QA", "completed" if status == "passed" else "failed", summary, failed, 0, {"qa_id": qa_id})
    result = {
        "qa_id": qa_id,
        "status": status,
        "total_tests": total,
        "passed_tests": passed,
        "failed_tests": failed,
        "duration_sec": duration,
        "output_tail": tail,
        "ai_diagnosis": diagnosis,
    }
    ws_manager.publish_sync(org_id, "qa_completed", result)
    return result


def apply_patch_proposal(org_id: str, proposal_id: str, actor: str, run_qa_gate: bool = True) -> dict[str, Any]:
    """PatchSmith-Releaser: Apply an approved patch proposal with backup & atomic rollback."""
    with db_conn() as conn:
        row = conn.execute(
            "SELECT * FROM patch_proposals WHERE id = ? AND org_id = ?",
            (proposal_id, org_id),
        ).fetchone()
        if not row:
            raise ValueError("Patch proposal not found")
        if row["status"] != "pending":
            raise ValueError(f"Proposal is already '{row['status']}'")
        prop = dict(row)
        payload = json.loads(prop.get("patch_payload_json") or "{}")

    cat = prop["category"]
    aid = activity_tracker.start(org_id, "patch", f"PatchSmith: {prop['title']}", step=f"Preparing backup & validating {cat} patch...")
    backup_dir = config.DATA_DIR / "backups" / proposal_id
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_path = ""
    qa_ok = True
    qa_note = "verified"

    try:
        if cat == "signature_rule":
            # Validate regex safely before touching rules file
            regex_str = str(payload["regex"])
            if len(regex_str) > 300:
                raise ValueError("Signature regex exceeds safe length limit (300 chars)")
            re.compile(regex_str)  # validates syntax
            sig_path = config.SIGNATURES_PATH
            backup_file = backup_dir / "default_rules.json.bak"
            shutil.copy2(sig_path, backup_file)
            backup_path = str(backup_file)
            bundle = json.loads(sig_path.read_text(encoding="utf-8"))
            bundle.setdefault("patterns", []).append(
                {
                    "id": str(payload.get("id") or f"SIG-AI-{proposal_id[-6:].upper()}"),
                    "title": str(payload.get("title") or prop["title"]),
                    "category": str(payload.get("category") or "ai_intel"),
                    "severity": prop["severity"],
                    "regex": regex_str,
                    "case_insensitive": bool(payload.get("case_insensitive", True)),
                    "file_types": payload.get("file_types") or ["*"],
                }
            )
            bundle["version"] = datetime.now(timezone.utc).strftime("%Y.%m.%d.%H%M%S")
            sig_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
            try:
                signature_engine.reload()
                # Quick smoke check: ensure EICAR still triggers
                eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
                assert signature_engine.scan_bytes(eicar, "eicar.com"), "EICAR smoke failed after reload"
            except Exception as inner:
                shutil.copy2(backup_file, sig_path)
                signature_engine.reload()
                raise RuntimeError(f"Rolled back signature patch: {inner}") from inner

        elif cat == "ioc_block":
            ip_s = str(payload["ip_address"]).strip()
            addr = ipaddress.ip_address(ip_s)
            if addr.is_private or addr.is_loopback or addr.is_link_local or ip_s in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
                raise ValueError(f"Refusing to block protected IP {ip_s}")
            with db_conn() as conn:
                conn.execute(
                    """
                    INSERT INTO blocked_ips (id, org_id, ip_address, reason, source, created_at)
                    VALUES (?, ?, ?, ?, 'patchsmith', ?)
                    ON CONFLICT(org_id, ip_address) DO UPDATE SET reason=excluded.reason
                    """,
                    (new_id("blk"), org_id, ip_s, prop["title"][:256], utcnow()),
                )

        elif cat == "hardening" and payload.get("action") == "self_update":
            ep_id = str(payload.get("endpoint_id", ""))
            with db_conn() as conn:
                conn.execute(
                    """
                    INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at)
                    VALUES (?, ?, ?, 'self_update', ?, 'pending', 'PatchSmith-Releaser', ?)
                    """,
                    (new_id("cmd"), org_id, ep_id, json.dumps({"target_version": config.APP_VERSION}), utcnow()),
                )

        elif cat in ("code_fix", "hardening") and payload.get("target_text") and payload.get("replacement_text"):
            target = (config.BASE_DIR / str(prop["target_file"])).resolve()
            if not str(target).startswith(str(config.BASE_DIR.resolve())) or not target.exists():
                raise ValueError("Target file outside repo root or missing")
            orig = target.read_text(encoding="utf-8")
            if payload["target_text"] not in orig:
                raise ValueError("Target snippet no longer matches file content")
            backup_file = backup_dir / f"{target.name}.bak"
            shutil.copy2(target, backup_file)
            backup_path = str(backup_file)
            target.write_text(orig.replace(payload["target_text"], payload["replacement_text"], 1), encoding="utf-8")
            # Syntax + optional pytest QA gate with automatic rollback
            comp = run_hidden([sys.executable, "-m", "py_compile", str(target)], capture_output=True, text=True, timeout=15)
            if comp.returncode != 0:
                shutil.copy2(backup_file, target)
                qa_ok = False
                qa_note = f"ROLLED BACK (py_compile failed): {(comp.stderr or comp.stdout)[:300]}"
            elif run_qa_gate:
                qa = run_continuous_qa(org_id, triggered_by=f"patch_gate:{proposal_id}", test_target="tests/test_scanners_and_ids.py", use_ai_diagnosis=False)
                qa_note = f"QA {qa['status']}: {qa['passed_tests']}/{qa['total_tests']} passed"
                if qa["status"] != "passed":
                    shutil.copy2(backup_file, target)
                    qa_ok = False
                    qa_note = f"ROLLED BACK ({qa_note})"
        else:
            # Advisory / dependency proposal marked applied as tracked acknowledgment
            qa_note = "Proposal tracked and acknowledged"

        final_status = "applied" if qa_ok else "rolled_back"
        with db_conn() as conn:
            conn.execute(
                """
                UPDATE patch_proposals
                SET status = ?, qa_verified = ?, qa_output = ?, backup_path = ?, applied_at = ?
                WHERE id = ?
                """,
                (final_status, 1 if qa_ok else 0, qa_note[:1000], backup_path, utcnow(), proposal_id),
            )
            write_audit(conn, org_id, actor, f"patch_{final_status}", proposal_id, {"title": prop["title"], "qa": qa_note})
        _record_run(org_id, "PatchSmith-Releaser", "completed" if qa_ok else "failed", f"{final_status.upper()}: {prop['title']}", 0, 1 if qa_ok else 0)
        activity_tracker.finish(aid, status="completed" if qa_ok else "failed", step=f"{final_status.upper()} — {qa_note}")
        return {"ok": qa_ok, "status": final_status, "qa_output": qa_note, "backup_path": backup_path}

    except Exception as exc:
        with db_conn() as conn:
            conn.execute(
                "UPDATE patch_proposals SET status = 'rolled_back', qa_output = ?, backup_path = ? WHERE id = ?",
                (str(exc)[:1000], backup_path, proposal_id),
            )
        activity_tracker.finish(aid, status="failed", step=f"ROLLED BACK: {exc}", log=str(exc))
        return {"ok": False, "status": "rolled_back", "qa_output": str(exc)}
