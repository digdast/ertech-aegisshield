"""Background single-flight scheduler for autonomous AI Hardening/QA & Threat-Intel teams."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from server import config
from server.ai_teams.aegis_fixer import run_aegis_fixer
from server.ai_teams.hardening_qa_team import run_security_audit
from server.ai_teams.remediation_agent import run_remediation_agent
from server.ai_teams.secdast_agent import run_secdast_cycle
from server.ai_teams.secops_secadmin import run_secadmin_agent, run_secops_agent
from server.ai_teams.threat_intel_team import run_threat_intel_scrape
from server.database import db_conn, utcnow

_state: dict[str, Any] = {
    "running": False,
    "last_audit_at": None,
    "last_intel_at": None,
    "last_remediation_at": None,
    "last_secagents_at": None,
    "last_fixer_at": None,
    "last_secdast_at": None,
    "last_audit_mono": 0.0,
    "last_intel_mono": 0.0,
    "last_remediation_mono": 0.0,
    "last_secagents_mono": 0.0,
    "last_fixer_mono": 0.0,
    "last_secdast_mono": 0.0,
}


def scheduler_status() -> dict[str, Any]:
    now_m = time.monotonic()
    return {
        "enabled": config.AI_SCHEDULER_ENABLED,
        "running": _state["running"],
        "qa_interval_sec": config.AI_QA_INTERVAL_SEC,
        "intel_interval_sec": config.AI_INTEL_INTERVAL_SEC,
        "remediation_interval_sec": config.AI_REMEDIATION_INTERVAL_SEC,
        "secagents_interval_sec": config.AI_SECAGENTS_INTERVAL_SEC,
        "last_audit_at": _state["last_audit_at"],
        "last_intel_at": _state["last_intel_at"],
        "last_remediation_at": _state["last_remediation_at"],
        "last_secagents_at": _state["last_secagents_at"],
        "next_audit_in_sec": max(0, int(config.AI_QA_INTERVAL_SEC - (now_m - _state["last_audit_mono"]))) if _state["last_audit_mono"] else config.AI_QA_INTERVAL_SEC,
        "next_intel_in_sec": max(0, int(config.AI_INTEL_INTERVAL_SEC - (now_m - _state["last_intel_mono"]))) if _state["last_intel_mono"] else config.AI_INTEL_INTERVAL_SEC,
        "next_remediation_in_sec": max(0, int(config.AI_REMEDIATION_INTERVAL_SEC - (now_m - _state["last_remediation_mono"]))) if _state["last_remediation_mono"] else config.AI_REMEDIATION_INTERVAL_SEC,
        "next_secagents_in_sec": max(0, int(config.AI_SECAGENTS_INTERVAL_SEC - (now_m - _state["last_secagents_mono"]))) if _state["last_secagents_mono"] else config.AI_SECAGENTS_INTERVAL_SEC,
    }


def _primary_org_id() -> str | None:
    with db_conn() as conn:
        row = conn.execute("SELECT id FROM organizations ORDER BY created_at ASC LIMIT 1").fetchone()
    return row["id"] if row else None


async def ai_scheduler_loop() -> None:
    if not config.AI_SCHEDULER_ENABLED:
        return
    _state["running"] = True
    # Short startup delay so server becomes responsive immediately
    await asyncio.sleep(5.0)
    try:
        while True:
            org_id = _primary_org_id()
            now_m = time.monotonic()
            if org_id:
                if _state["last_audit_mono"] == 0.0 or (now_m - _state["last_audit_mono"]) >= config.AI_QA_INTERVAL_SEC:
                    try:
                        await asyncio.to_thread(run_security_audit, org_id)
                        _state["last_audit_at"] = utcnow()
                    except Exception:
                        pass
                    _state["last_audit_mono"] = time.monotonic()

                if _state["last_intel_mono"] == 0.0 or (now_m - _state["last_intel_mono"]) >= config.AI_INTEL_INTERVAL_SEC:
                    try:
                        await asyncio.to_thread(run_threat_intel_scrape, org_id, True)
                        _state["last_intel_at"] = utcnow()
                    except Exception:
                        pass
                    _state["last_intel_mono"] = time.monotonic()

                if _state["last_remediation_mono"] == 0.0 or (now_m - _state["last_remediation_mono"]) >= config.AI_REMEDIATION_INTERVAL_SEC:
                    try:
                        await asyncio.to_thread(run_remediation_agent, org_id, False, False)
                        _state["last_remediation_at"] = utcnow()
                    except Exception:
                        pass
                    _state["last_remediation_mono"] = time.monotonic()

                if _state["last_secagents_mono"] == 0.0 or (now_m - _state["last_secagents_mono"]) >= config.AI_SECAGENTS_INTERVAL_SEC:
                    try:
                        await asyncio.to_thread(run_secops_agent, org_id, False, "SECOPS-scheduler")
                        await asyncio.to_thread(run_secadmin_agent, org_id, False, "SECADMIN-scheduler")
                        _state["last_secagents_at"] = utcnow()
                    except Exception:
                        pass
                    _state["last_secagents_mono"] = time.monotonic()

                if _state["last_fixer_mono"] == 0.0 or (now_m - _state["last_fixer_mono"]) >= config.AI_FIXER_INTERVAL_SEC:
                    try:
                        await asyncio.to_thread(run_aegis_fixer, org_id, send_email=True, triggered_by="AegisFixer-scheduler")
                        _state["last_fixer_at"] = utcnow()
                    except Exception:
                        pass
                    _state["last_fixer_mono"] = time.monotonic()

                if _state["last_secdast_mono"] == 0.0 or (now_m - _state["last_secdast_mono"]) >= config.AI_SECDAST_INTERVAL_SEC:
                    try:
                        await asyncio.to_thread(run_secdast_cycle, org_id, sync_github=True, actor="SECDAST-scheduler")
                        _state["last_secdast_at"] = utcnow()
                    except Exception:
                        pass
                    _state["last_secdast_mono"] = time.monotonic()

            await asyncio.sleep(30.0)
    finally:
        _state["running"] = False
