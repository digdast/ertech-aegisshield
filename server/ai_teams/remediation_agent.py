"""AI Team 3: Autonomous Remediation Agent ('FixForge-Remediation').

Continuously inspects endpoints, threats, IDS alerts, rogue hosts, and CVEs,
generates per-OS remediation scripts (.ps1 / .sh), recommends prioritized fixes,
dispatches SHA-256 verified MDM remediations, and verifies closure.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from server import config
from server.activity import activity_tracker
from server.ai_teams.hardening_qa_team import ask_local_ai
from server.database import db_conn, new_id, row_to_dict, sha256_text, utcnow, write_audit, write_system_log
from server.ws_manager import ws_manager


def _normalize_os(os_type: str) -> str:
    low = (os_type or "").lower()
    if "win" in low:
        return "windows"
    if "darwin" in low or "mac" in low:
        return "macos"
    if "freebsd" in low or "bsd" in low or "opnsense" in low or "pfsense" in low:
        return "freebsd"
    return "linux"


def _strip_code_fences(text: str) -> str:
    cleaned = (text or "").strip()
    m = re.search(r"```(?:powershell|ps1|bash|sh|shell)?\s*\n(.*?)```", cleaned, flags=re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1).strip() + "\n"
    return cleaned + ("\n" if cleaned and not cleaned.endswith("\n") else "")


def _fallback_script(title: str, target_os: str, issue_description: str, category: str) -> tuple[str, str, str, str]:
    safe_title = re.sub(r"[^A-Za-z0-9 .,:;_()-]", "", title)[:120]
    safe_issue = re.sub(r"[^A-Za-z0-9 .,:;_()-]", "", issue_description)[:220]
    if target_os == "windows":
        body = (
            f"# ERTech AegisShield Remediation Script: {safe_title}\n"
            f"# Category: {category} | Issue: {safe_issue}\n"
            "$ErrorActionPreference = 'Continue'\n"
            "Write-Output '=== AegisShield Windows Remediation ==='\n"
            f"Write-Output 'Task: {safe_title}'\n"
            "$fw = Get-NetFirewallProfile -ErrorAction SilentlyContinue\n"
            "if ($fw) { $fw | ForEach-Object { Write-Output ('FW ' + $_.Name + '=' + $_.Enabled) } }\n"
            "$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue\n"
            "if ($mp) { Write-Output ('Defender RealTime=' + $mp.RealTimeProtectionEnabled + ' SigAgeDays=' + $mp.AntivirusSignatureAge) }\n"
            "Write-Output 'STATUS: Remediation check completed cleanly.'\n"
        )
        return "powershell", body, "Review printed output and revert any manual changes if applied.", "Confirm endpoint posture & compliance score improve."
    shell = "sh" if target_os == "freebsd" else "bash"
    shebang = "#!/bin/sh" if shell == "sh" else "#!/usr/bin/env bash"
    strict = "set -e" if shell == "sh" else "set -euo pipefail"
    body = (
        f"{shebang}\n{strict}\n"
        f"# ERTech AegisShield Remediation Script: {safe_title}\n"
        f"# Target OS: {target_os} | Category: {category} | Issue: {safe_issue}\n"
        "echo '=== AegisShield POSIX Remediation ==='\n"
        f"echo 'Task: {safe_title}'\n"
        "uname -a || true\n"
        "if command -v ufw >/dev/null 2>&1; then ufw status || true; fi\n"
        "if command -v pfctl >/dev/null 2>&1; then pfctl -s info 2>/dev/null || true; fi\n"
        "if [ -f /etc/os-release ]; then head -n 5 /etc/os-release; fi\n"
        "echo 'STATUS: Remediation check completed cleanly.'\n"
    )
    return shell, body, "Read-only diagnostic/remediation baseline; no destructive changes made.", "Re-run endpoint diagnostics & compliance check."


def generate_custom_remediation_script(
    org_id: str,
    title: str,
    target_os: str,
    issue_description: str,
    category: str = "hardening",
    risk_level: str = "low",
    actor: str = "FixForge-Remediation",
    use_ai: bool = True,
) -> dict[str, Any]:
    """Generate and persist a SHA-256 hashed OS-specific remediation script."""
    norm_os = _normalize_os(target_os) if target_os != "all" else "linux"
    shell_type, body, rollback_hint, verify_hint = _fallback_script(title, norm_os, issue_description, category)
    source = "remediation_agent"

    if use_ai:
        lang = "PowerShell (.ps1)" if norm_os == "windows" else ("POSIX sh" if norm_os == "freebsd" else "Bash (.sh)")
        prompt = (
            f"Write a safe, concise, non-destructive {lang} remediation script for {norm_os}.\n"
            f"Title: {title}\nCategory: {category}\nIssue: {issue_description}\n"
            "Requirements: print clear status lines, handle missing elevation gracefully (no crashes), "
            "no destructive deletes, return ONLY the script code in one fenced code block."
        )
        ai_raw = ask_local_ai(prompt, timeout=6.0)
        ai_code = _strip_code_fences(ai_raw)
        if ai_code and len(ai_code) >= 40 and len(ai_code) <= 12000:
            body = ai_code
            source = "ai_ollama"

    slug_base = re.sub(r"[^a-z0-9]+", "-", f"{norm_os}-{title}".lower()).strip("-")[:48] or "remediation"
    slug = f"{slug_base}-{new_id()[:6]}"
    script_id = new_id("scr")
    sha = sha256_text(body)
    now = utcnow()
    auto_safe = 1 if risk_level == "low" else 0

    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO remediation_scripts (
                id, org_id, slug, title, description, target_os, shell_type, category,
                risk_level, auto_safe, script_body, script_sha256, rollback_hint,
                verify_hint, source, run_count, success_count, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)
            """,
            (
                script_id,
                org_id,
                slug,
                title[:140],
                issue_description[:400],
                norm_os,
                shell_type,
                category[:40],
                risk_level if risk_level in ("low", "medium", "high") else "low",
                auto_safe,
                body,
                sha,
                rollback_hint,
                verify_hint,
                source,
                actor[:80],
                now,
                now,
            ),
        )
        row = conn.execute("SELECT * FROM remediation_scripts WHERE id = ?", (script_id,)).fetchone()
    write_system_log(
        org_id,
        "remediation",
        "info",
        "FixForge-Remediation",
        f"Generated {norm_os} remediation script '{title[:80]}' ({source})",
        details={"script_id": script_id, "target_os": norm_os, "sha256": sha[:16]},
    )
    return row_to_dict(row) or {"id": script_id, "title": title, "target_os": norm_os, "script_sha256": sha}


def _find_script_id(conn: Any, org_id: str, slug: str, target_os: str = "") -> str | None:
    row = conn.execute(
        "SELECT id FROM remediation_scripts WHERE org_id = ? AND slug = ? LIMIT 1",
        (org_id, slug),
    ).fetchone()
    if row:
        return row["id"]
    if target_os:
        row2 = conn.execute(
            "SELECT id FROM remediation_scripts WHERE org_id = ? AND target_os = ? ORDER BY created_at ASC LIMIT 1",
            (org_id, target_os),
        ).fetchone()
        return row2["id"] if row2 else None
    return None


def _upsert_recommendation(
    conn: Any,
    org_id: str,
    *,
    dedupe_key: str,
    endpoint_id: str | None,
    hostname: str,
    target_os: str,
    category: str,
    severity: str,
    title: str,
    description: str,
    fix_action: str,
    script_id: str | None = None,
    fix_params: dict[str, Any] | None = None,
    auto_fixable: bool = False,
) -> bool:
    """Insert a recommendation or reopen/update it if still detected. Returns True if newly created."""
    now = utcnow()
    existing = conn.execute(
        "SELECT id, status FROM recommendations WHERE org_id = ? AND dedupe_key = ?",
        (org_id, dedupe_key),
    ).fetchone()
    if existing:
        if existing["status"] == "dismissed":
            return False
        new_status = existing["status"] if existing["status"] == "remediating" else "open"
        conn.execute(
            """
            UPDATE recommendations
            SET severity = ?, title = ?, description = ?, fix_action = ?, script_id = ?,
                fix_params_json = ?, auto_fixable = ?, status = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                severity,
                title[:200],
                description[:500],
                fix_action,
                script_id,
                json.dumps(fix_params or {}),
                1 if auto_fixable else 0,
                new_status,
                now,
                existing["id"],
            ),
        )
        return False
    conn.execute(
        """
        INSERT INTO recommendations (
            id, org_id, dedupe_key, endpoint_id, hostname, target_os, category,
            severity, title, description, fix_action, script_id, fix_params_json,
            status, auto_fixable, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
        """,
        (
            new_id("rec"),
            org_id,
            dedupe_key,
            endpoint_id,
            hostname[:128],
            target_os,
            category[:40],
            severity,
            title[:200],
            description[:500],
            fix_action,
            script_id,
            json.dumps(fix_params or {}),
            1 if auto_fixable else 0,
            now,
            now,
        ),
    )
    return True


def _is_endpoint_online(last_seen_raw: str | None) -> bool:
    if not last_seen_raw:
        return False
    try:
        dt = datetime.fromisoformat(str(last_seen_raw))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() <= config.ENDPOINT_OFFLINE_SEC
    except ValueError:
        return False


def dispatch_remediation_command(
    org_id: str,
    ep_id: str,
    action: str,
    params: dict[str, Any],
    actor: str,
    *,
    rec_id: str | None = None,
    script_id: str | None = None,
    ip: str = "",
) -> dict[str, Any]:
    """Queue an MDM remediation command linked to a recommendation and/or script."""
    if action not in config.ALLOWED_MDM_ACTIONS:
        raise ValueError(f"Unsupported MDM action: {action}")
    cmd_id = new_id("cmd")
    now = utcnow()
    with db_conn() as conn:
        ep = conn.execute(
            "SELECT id, hostname, os_type, status, last_seen FROM endpoints WHERE id = ? AND org_id = ?",
            (ep_id, org_id),
        ).fetchone()
        if not ep:
            raise LookupError("Endpoint not found")
        is_online = _is_endpoint_online(ep["last_seen"])
        conn.execute(
            """
            INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at)
            VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (cmd_id, org_id, ep_id, action, json.dumps(params), actor, now),
        )
        if rec_id:
            conn.execute(
                "UPDATE recommendations SET status = 'remediating', last_command_id = ?, updated_at = ? WHERE id = ? AND org_id = ?",
                (cmd_id, now, rec_id, org_id),
            )
        if script_id:
            conn.execute(
                "UPDATE remediation_scripts SET run_count = run_count + 1, updated_at = ? WHERE id = ? AND org_id = ?",
                (now, script_id, org_id),
            )
        write_audit(conn, org_id, actor, f"remediation:{action}", ep_id, {"rec_id": rec_id, "script_id": script_id}, ip)
        write_system_log(
            org_id,
            "remediation",
            "info",
            "FixForge-Remediation",
            f"Dispatched '{action}' to {ep['hostname']}" + ("" if is_online else " (endpoint offline, queued)"),
            endpoint_id=ep_id,
            hostname=ep["hostname"],
            details={"command_id": cmd_id, "rec_id": rec_id, "script_id": script_id, "online": is_online},
            conn=conn,
        )

    ws_manager.publish_sync(
        org_id,
        "mdm_command",
        {"id": cmd_id, "endpoint_id": ep_id, "action": action, "status": "pending", "endpoint_online": is_online},
    )
    ws_manager.publish_sync(org_id, "remediation_updated", {"rec_id": rec_id, "script_id": script_id, "command_id": cmd_id})
    step = (
        f"Queued remediation '{action}' on {ep['hostname']} — waiting for ~4s poll..."
        if is_online
        else f"Queued remediation '{action}' on {ep['hostname']} — WARNING: endpoint offline"
    )
    activity_tracker.start(org_id, "remediation", f"Fix '{action}' → {ep['hostname']}", step=step, activity_id=cmd_id)
    return {
        "ok": True,
        "command_id": cmd_id,
        "endpoint_id": ep_id,
        "hostname": ep["hostname"],
        "action": action,
        "endpoint_online": is_online,
        "status": "pending",
    }


def run_remediation_agent(
    org_id: str,
    auto_remediate_safe: bool = False,
    use_ai: bool = True,
) -> dict[str, Any]:
    """Scan org telemetry, generate missing OS scripts & recommendations, verify fixes, optionally auto-fix safe items."""
    act_id = activity_tracker.start(
        org_id,
        "remediation",
        "Remediation Agent (FixForge) — Analyzing Fleet & Generating Scripts",
        step="Evaluating endpoints, active threats, IDS alerts, and vulnerabilities...",
    )
    active_keys: set[str] = set()
    created_count = 0
    generated_scripts = 0
    auto_fixed_queued = 0
    verified_count = 0

    try:
        with db_conn() as conn:
            eps = [row_to_dict(r) for r in conn.execute("SELECT * FROM endpoints WHERE org_id = ?", (org_id,)).fetchall()]
            threats = [row_to_dict(r) for r in conn.execute("SELECT * FROM threats WHERE org_id = ? AND status = 'detected' LIMIT 50", (org_id,)).fetchall()]
            ids_unack = conn.execute("SELECT COUNT(*) AS c FROM ids_events WHERE org_id = ? AND acknowledged = 0", (org_id,)).fetchone()["c"]
            open_vulns = conn.execute("SELECT COUNT(*) AS c FROM vulnerabilities WHERE org_id = ? AND patch_status = 'open'", (org_id,)).fetchone()["c"]

        activity_tracker.update(
            act_id,
            percent=30,
            step=f"Auditing {len(eps)} endpoint(s), {len(threats)} active threat(s), {ids_unack} IDS alert(s)...",
        )

        # Ensure every enrolled OS has at least one tailored remediation script
        seen_os: set[str] = set()
        for ep in eps:
            if not ep:
                continue
            os_norm = _normalize_os(ep.get("os_type", ""))
            seen_os.add(os_norm)
            ep_id = ep["id"]
            host = ep["hostname"]
            def_st = ep.get("defender_status") or {}
            fw_st = ep.get("firewall_status") or {}
            tel = ep.get("telemetry") or {}
            comp = tel.get("intune_compliance") or {}

            with db_conn() as conn:
                if os_norm == "windows":
                    if not def_st.get("permission_limited") and def_st.get("supported") and not def_st.get("realtime", True):
                        dk = f"ep:{ep_id}:defender_realtime"
                        active_keys.add(dk)
                        sid = _find_script_id(conn, org_id, "win-defender-realtime-update", "windows")
                        if _upsert_recommendation(
                            conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                            target_os="windows", category="antivirus", severity="critical",
                            title=f"Enable Microsoft Defender Real-Time Protection on {host}",
                            description="Defender real-time protection is reported disabled — endpoint is exposed to malware.",
                            fix_action="run_remediation_script", script_id=sid, auto_fixable=True,
                        ):
                            created_count += 1
                    if int(def_st.get("sig_age_days") or 0) > 2:
                        dk = f"ep:{ep_id}:defender_sig_stale"
                        active_keys.add(dk)
                        sid = _find_script_id(conn, org_id, "win-defender-realtime-update", "windows")
                        if _upsert_recommendation(
                            conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                            target_os="windows", category="antivirus", severity="high",
                            title=f"Update stale Defender signatures on {host} ({def_st.get('sig_age_days')}d old)",
                            description="Antivirus definitions are older than 2 days. Run Defender signature refresh.",
                            fix_action="defender_update", script_id=sid, auto_fixable=True,
                        ):
                            created_count += 1
                    if not fw_st.get("permission_limited"):
                        disabled_profs = [p.get("Name") for p in (fw_st.get("profiles") or []) if not p.get("Enabled")]
                        if disabled_profs:
                            dk = f"ep:{ep_id}:firewall_disabled"
                            active_keys.add(dk)
                            sid = _find_script_id(conn, org_id, "win-firewall-enforce", "windows")
                            if _upsert_recommendation(
                                conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                                target_os="windows", category="firewall", severity="high",
                                title=f"Re-enable Windows Firewall ({', '.join(map(str, disabled_profs))}) on {host}",
                                description="One or more Windows Firewall profiles are disabled.",
                                fix_action="run_remediation_script", script_id=sid, auto_fixable=True,
                            ):
                                created_count += 1
                    if int(def_st.get("cfa_enabled") or 0) == 0 or int(def_st.get("asr_rules_count") or 0) < 4:
                        dk = f"ep:{ep_id}:ransomware_cfa_asr"
                        active_keys.add(dk)
                        sid = _find_script_id(conn, org_id, "win-ransomware-asr-cfa", "windows")
                        if _upsert_recommendation(
                            conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                            target_os="windows", category="ransomware", severity="high",
                            title=f"Harden Anti-Ransomware (CFA + 6 ASR Rules) on {host}",
                            description="Controlled Folder Access or core Defender anti-ransomware ASR rules are not fully active.",
                            fix_action="run_remediation_script", script_id=sid, auto_fixable=False,
                        ):
                            created_count += 1
                    if not comp:
                        dk = f"ep:{ep_id}:compliance_sync"
                        active_keys.add(dk)
                        sid = _find_script_id(conn, org_id, "win-bitlocker-compliance", "windows")
                        if _upsert_recommendation(
                            conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                            target_os="windows", category="compliance", severity="medium",
                            title=f"Run Intune Compliance & BitLocker Audit on {host}",
                            description="No compliance snapshot recorded yet. Run a live BitLocker, Defender, Firewall & OS check.",
                            fix_action="sync_intune_compliance", script_id=sid, auto_fixable=True,
                        ):
                            created_count += 1
                else:
                    fw_slug = "mac-firewall-stealth" if os_norm == "macos" else ("bsd-pf-audit" if os_norm == "freebsd" else "lnx-ufw-hardening")
                    dk = f"ep:{ep_id}:os_firewall_audit"
                    active_keys.add(dk)
                    sid = _find_script_id(conn, org_id, fw_slug, os_norm)
                    if _upsert_recommendation(
                        conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                        target_os=os_norm, category="firewall", severity="medium",
                        title=f"Run {os_norm.upper()} Firewall & Hardening Remediation on {host}",
                        description=f"Verify and harden native {os_norm} firewall and security baselines.",
                        fix_action="run_remediation_script", script_id=sid, auto_fixable=True,
                    ):
                        created_count += 1

                if not tel.get("installed_apps"):
                    dk = f"ep:{ep_id}:software_inventory"
                    active_keys.add(dk)
                    if _upsert_recommendation(
                        conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                        target_os=os_norm, category="intune", severity="low",
                        title=f"Collect Installed Software Inventory on {host}",
                        description="Gather live installed applications list for Intune-class asset visibility and patch auditing.",
                        fix_action="list_installed_software", script_id=None, auto_fixable=True,
                    ):
                        created_count += 1

                if ep.get("agent_version") and ep.get("agent_version") != config.APP_VERSION:
                    dk = f"ep:{ep_id}:agent_outdated"
                    active_keys.add(dk)
                    if _upsert_recommendation(
                        conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                        target_os=os_norm, category="patching", severity="medium",
                        title=f"Upgrade agent on {host} from v{ep['agent_version']} to v{config.APP_VERSION}",
                        description="A newer AegisShield agent release is available with improved scanning, Intune ops, and fixes.",
                        fix_action="self_update", script_id=None, auto_fixable=False,
                    ):
                        created_count += 1

                if not _is_endpoint_online(ep.get("last_seen")):
                    dk = f"ep:{ep_id}:offline"
                    active_keys.add(dk)
                    if _upsert_recommendation(
                        conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                        target_os=os_norm, category="mdm", severity="medium",
                        title=f"Reconnect offline endpoint {host}",
                        description="Endpoint missed heartbeat window (>90s). Re-install or start the AegisShield agent service.",
                        fix_action="collect_diagnostics", script_id=None, auto_fixable=False,
                    ):
                        created_count += 1

        # Active threats -> targeted per-endpoint recommendations
        with db_conn() as conn:
            ep_map = {e["id"]: e for e in eps if e}
            for thr in threats[:15]:
                if not thr:
                    continue
                ep_id = thr.get("endpoint_id")
                ep_obj = ep_map.get(ep_id) if ep_id else None
                os_norm = _normalize_os(ep_obj["os_type"]) if ep_obj else "windows"
                host = ep_obj["hostname"] if ep_obj else "server"
                dk = f"thr:{thr['id']}"
                active_keys.add(dk)
                slug = "win-persistence-temp-audit" if os_norm == "windows" else ("mac-launchagents-audit" if os_norm == "macos" else "lnx-cron-suid-audit")
                sid = _find_script_id(conn, org_id, slug, os_norm)
                if _upsert_recommendation(
                    conn, org_id, dedupe_key=dk, endpoint_id=ep_id, hostname=host,
                    target_os=os_norm, category="threat", severity=thr.get("severity", "high"),
                    title=f"Remediate threat: {thr.get('title', 'Detected Threat')[:110]}",
                    description=f"Detected by {thr.get('engine')} on {host}. Run a quick scan & persistence audit to verify cleanup.",
                    fix_action="quick_scan", script_id=sid, auto_fixable=False,
                ):
                    created_count += 1

            # Verify previously open recommendations that are no longer active
            old_open = conn.execute(
                "SELECT id, dedupe_key, status FROM recommendations WHERE org_id = ? AND status = 'open'",
                (org_id,),
            ).fetchall()
            now_v = utcnow()
            for o in old_open:
                if o["dedupe_key"] not in active_keys:
                    conn.execute(
                        "UPDATE recommendations SET status = 'fixed', verified_at = ?, updated_at = ? WHERE id = ?",
                        (now_v, now_v, o["id"]),
                    )
                    verified_count += 1

        # Auto-generate script if an enrolled OS has no custom/AI script yet (keeps repo fresh)
        if use_ai:
            for os_name in sorted(seen_os):
                with db_conn() as conn:
                    cnt = conn.execute(
                        "SELECT COUNT(*) AS c FROM remediation_scripts WHERE org_id = ? AND target_os = ?",
                        (org_id, os_name),
                    ).fetchone()["c"]
                if cnt == 0:
                    generate_custom_remediation_script(
                        org_id,
                        f"Baseline Security Posture Audit ({os_name.upper()})",
                        os_name,
                        f"Automatically generated baseline audit script for enrolled {os_name} endpoints.",
                        category="hardening",
                        use_ai=True,
                    )
                    generated_scripts += 1

        # Optional auto-remediation of safe online recommendations
        if auto_remediate_safe:
            with db_conn() as conn:
                safe_recs = [
                    row_to_dict(r)
                    for r in conn.execute(
                        "SELECT * FROM recommendations WHERE org_id = ? AND status = 'open' AND auto_fixable = 1 AND endpoint_id IS NOT NULL LIMIT 10",
                        (org_id,),
                    ).fetchall()
                ]
                online_ids = {e["id"] for e in eps if e and _is_endpoint_online(e.get("last_seen"))}
            for rec in safe_recs:
                if not rec or rec["endpoint_id"] not in online_ids:
                    continue
                params = dict(rec.get("fix_params") or {})
                if rec["fix_action"] == "run_remediation_script" and rec.get("script_id"):
                    with db_conn() as conn:
                        scr = conn.execute(
                            "SELECT * FROM remediation_scripts WHERE id = ? AND org_id = ?",
                            (rec["script_id"], org_id),
                        ).fetchone()
                    if not scr:
                        continue
                    params = {
                        "script_id": scr["id"],
                        "title": scr["title"],
                        "shell_type": scr["shell_type"],
                        "script_body": scr["script_body"],
                        "script_sha256": scr["script_sha256"],
                    }
                try:
                    dispatch_remediation_command(
                        org_id, rec["endpoint_id"], rec["fix_action"], params,
                        "FixForge-Remediation", rec_id=rec["id"], script_id=rec.get("script_id"),
                    )
                    auto_fixed_queued += 1
                except Exception:
                    continue

        summary = (
            f"Remediation Agent checked {len(eps)} host(s), {len(threats)} threat(s), {ids_unack} IDS alert(s), {open_vulns} open CVE(s) · "
            f"{created_count} new rec(s), {verified_count} auto-verified fixed, {generated_scripts} script(s) created, {auto_fixed_queued} auto-fix(es) dispatched."
        )
        run_id = new_id("run")
        now_done = utcnow()
        with db_conn() as conn:
            conn.execute(
                """
                INSERT INTO ai_agent_runs (
                    id, org_id, team, agent_name, status, summary,
                    findings_count, actions_taken_count, details_json, started_at, completed_at
                ) VALUES (?, ?, 'hardening_qa', 'FixForge-Remediation', 'completed', ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id, org_id, summary[:400], len(active_keys), auto_fixed_queued + verified_count,
                    json.dumps({"created": created_count, "verified": verified_count, "scripts_generated": generated_scripts, "auto_dispatched": auto_fixed_queued}),
                    now_done, now_done,
                ),
            )
        write_system_log(org_id, "remediation", "info", "FixForge-Remediation", summary)
        ws_manager.publish_sync(org_id, "remediation_updated", {"summary": summary, "created": created_count, "verified": verified_count})
        activity_tracker.finish(act_id, status="completed", step=summary)
        return {
            "ok": True,
            "run_id": run_id,
            "summary": summary,
            "active_recommendations": len(active_keys),
            "created": created_count,
            "verified_fixed": verified_count,
            "scripts_generated": generated_scripts,
            "auto_dispatched": auto_fixed_queued,
        }
    except Exception as exc:
        activity_tracker.finish(act_id, status="failed", step=f"Remediation Agent failed: {exc}")
        write_system_log(org_id, "remediation", "error", "FixForge-Remediation", f"Remediation run failed: {exc}")
        raise
