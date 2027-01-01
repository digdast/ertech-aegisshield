"""AegisFixer — Autonomous Fix-First AI Agent & Consolidated Resolution Email Reporter.

Primary Mission:
1. Automatically fix active security issues FIRST (via SECOPS, SECADMIN, and FixForge).
2. Send ZERO raw alert spam emails.
3. Send ONE clean consolidated "Security Issue(s) Fixed" email with 1-click Rollback / Re-Verify & Mute links.
"""

from __future__ import annotations

import threading
import time
from typing import Any

from server.activity import activity_tracker
from server.ai_teams.remediation_agent import run_remediation_agent
from server.ai_teams.secops_secadmin import (
    compute_fabric_metrics,
    run_secadmin_agent,
    run_secops_agent,
)
from server.database import db_conn, write_system_log
from server.notifications.email_alerts import get_email_config, send_security_alert_email
from server.ws_manager import ws_manager

_fixer_lock = threading.Lock()
_last_reactive_ts: dict[str, float] = {}


def run_aegis_fixer(
    org_id: str,
    *,
    send_email: bool = True,
    force_email: bool = False,
    triggered_by: str = "AegisFixer",
    trigger_reason: str = "",
) -> dict[str, Any]:
    """Execute auto-remediation first, then send ONE clean resolution email if anything was fixed."""
    with _fixer_lock:
        before = compute_fabric_metrics(org_id)
        aid = activity_tracker.start(
            org_id,
            "secagents",
            "AegisFixer: Autonomous Fix-First Remediation Cycle",
            step="Hunting & fixing active threats, IDS alerts, policies, and CVEs before notifying...",
        )
        secops_res = run_secops_agent(org_id, auto_fix=True, actor=triggered_by)
        activity_tracker.update(aid, percent=40, step="SECOPS complete — running SECADMIN hardening & CVE closure...")
        secadmin_res = run_secadmin_agent(org_id, auto_fix=True, actor=triggered_by)
        activity_tracker.update(aid, percent=70, step="SECADMIN complete — running FixForge OS remediation checks...")
        try:
            fixforge_res = run_remediation_agent(org_id, auto_fix=False, use_ai=False)
        except Exception as exc:
            fixforge_res = {"error": str(exc), "fixed_count": 0, "recommendations_created": 0}
        after = compute_fabric_metrics(org_id)

        ops_actions = secops_res.get("actions") or []
        adm_actions = secadmin_res.get("actions") or []
        all_actions = ops_actions + adm_actions
        fixed_count = len(all_actions)

        # Build concise summary of concrete actions taken
        summary_lines = [a.get("title") or a.get("what_changed") or "Hardening fix" for a in all_actions[:8]]
        if len(all_actions) > 8:
            summary_lines.append(f"...and {len(all_actions) - 8} more fix(es)")

        email_result: dict[str, Any] = {"ok": False, "skipped": True, "reason": "no_issues_fixed"}
        if send_email and (fixed_count > 0 or force_email):
            title = (
                f"AegisFixer resolved {fixed_count} security issue(s) (Fabric {before['fabric_score']}% → {after['fabric_score']}%)"
                if fixed_count > 0
                else f"AegisFixer Verified Fleet Healthy — Fabric {after['fabric_score']}%"
            )
            details: dict[str, Any] = {
                "Agent": "AegisFixer (Fix-First Autonomous Defender)",
                "Triggered By": trigger_reason or triggered_by,
                "Protection Fabric": f"{before['fabric_score']}% → {after['fabric_score']}%",
                "Issues Auto-Fixed": str(fixed_count),
                "Open Threats Now": str(after["active_threats"]),
                "Open CVEs Now": str(after["open_vulnerabilities"]),
                "Unack IDS Alerts": str(after["unack_ids"]),
            }
            if summary_lines:
                details["Fixes Applied"] = " | ".join(summary_lines[:5])
            if secops_res.get("run_id"):
                details["SECOPS Run ID"] = secops_res["run_id"]
            if secadmin_res.get("run_id"):
                details["SECADMIN Run ID"] = secadmin_res["run_id"]

            primary_run_id = (secops_res.get("run_id") if ops_actions else secadmin_res.get("run_id")) or ""
            email_result = send_security_alert_email(
                org_id,
                severity="low" if after["fabric_score"] >= 90 else "high",
                category="fixer:resolved" if fixed_count > 0 else "fixer:healthy",
                title=title,
                details=details,
                hostname="Fleet / All Hosts",
                force=force_email,
                subject_prefix="AegisShield FIXED" if fixed_count > 0 else "AegisShield OK",
                action_type="rollback_run" if (fixed_count > 0 and primary_run_id) else "verify_scan",
                action_label="Roll Back Latest Fix" if (fixed_count > 0 and primary_run_id) else "Re-Verify & Run Quick Scan",
                action_target_ref=primary_run_id,
                action_params={"run_id": primary_run_id, "secops_run_id": secops_res.get("run_id", ""), "secadmin_run_id": secadmin_res.get("run_id", "")},
            )

        try:
            write_system_log(
                org_id,
                "fixer",
                "info",
                "AegisFixer",
                f"Fix-First cycle done: {fixed_count} fix(es) applied, Fabric {before['fabric_score']}% → {after['fabric_score']}%, email={'sent' if email_result.get('ok') else email_result.get('reason', 'skipped')}",
                details={"fixed_count": fixed_count, "email_ok": bool(email_result.get("ok"))},
            )
        except Exception:
            pass
        activity_tracker.finish(
            aid,
            status="completed",
            step=f"Resolved {fixed_count} issue(s) · Fabric {before['fabric_score']}% → {after['fabric_score']}% · Email: {'sent' if email_result.get('ok') else email_result.get('reason', 'skipped')}",
            metrics={"fixed_count": fixed_count, "fabric_after": after["fabric_score"]},
        )
        ws_manager.publish_sync(org_id, "secagents_updated", {"actor": "AegisFixer", "fixed_count": fixed_count, "fabric_score": after["fabric_score"]})

        return {
            "ok": True,
            "fixed_count": fixed_count,
            "fabric_before": before["fabric_score"],
            "fabric_after": after["fabric_score"],
            "actions_applied": all_actions,
            "secops_run_id": secops_res.get("run_id"),
            "secadmin_run_id": secadmin_res.get("run_id"),
            "fixforge": {"recommendations": fixforge_res.get("recommendations_created", 0)},
            "email": email_result,
        }


def trigger_auto_fix_and_notify_async(
    org_id: str,
    *,
    trigger_reason: str = "security_event",
    debounce_sec: float = 90.0,
) -> bool:
    """Debounced background AegisFixer trigger used by IDS & threat endpoints (prevents spam storms)."""
    cfg = get_email_config(org_id, include_secrets=False)
    if cfg.get("alert_mode") != "post_remediation":
        return False
    now = time.monotonic()
    last = _last_reactive_ts.get(org_id, 0.0)
    if now - last < debounce_sec:
        return False
    _last_reactive_ts[org_id] = now

    threading.Thread(
        target=run_aegis_fixer,
        args=(org_id,),
        kwargs={"send_email": True, "force_email": False, "triggered_by": "AegisFixer-auto", "trigger_reason": trigger_reason},
        daemon=True,
    ).start()
    return True
