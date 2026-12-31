"""API routes for Autonomous AI Teams, Vulnerabilities, QA-Gated Patching, Versioning & Agent Updates."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from server import config
from server.ai_teams.hardening_qa_team import (
    apply_patch_proposal,
    run_continuous_qa,
    run_security_audit,
)
from server.ai_teams.scheduler import scheduler_status
from server.ai_teams.threat_intel_team import run_threat_intel_scrape
from server.api.installer_routes import _build_agent_bundle, _server_url_from_request
from server.auth import client_ip, get_current_agent, get_current_user, require_role
from server.database import db_conn, new_id, row_to_dict, utcnow, write_audit
from server.scanners.signature_engine import signature_engine

router = APIRouter(tags=["ai-teams"])


class VulnStatusUpdate(BaseModel):
    patch_status: str = Field(pattern="^(open|patched|mitigated|accepted)$")


class ReleaseCreateRequest(BaseModel):
    version: str = Field(pattern=r"^\d+\.\d+\.\d+(-[a-zA-Z0-9.]+)?$")
    channel: str = Field(default="stable", pattern="^(canary|stable)$")
    changelog: str = Field(min_length=3, max_length=1000)


class Team1RunRequest(BaseModel):
    run_qa: bool = True
    test_target: str = Field(default="tests", max_length=120)


class Team2RunRequest(BaseModel):
    auto_patch: bool = True


@router.get("/api/ai/status")
async def get_ai_status(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    org_id = user["org_id"]
    with db_conn() as conn:
        open_vulns = conn.execute("SELECT COUNT(*) AS c FROM vulnerabilities WHERE org_id = ? AND patch_status = 'open'", (org_id,)).fetchone()["c"]
        kev_vulns = conn.execute("SELECT COUNT(*) AS c FROM vulnerabilities WHERE org_id = ? AND is_kev = 1 AND patch_status = 'open'", (org_id,)).fetchone()["c"]
        pending_patches = conn.execute("SELECT COUNT(*) AS c FROM patch_proposals WHERE org_id = ? AND status = 'pending'", (org_id,)).fetchone()["c"]
        latest_qa = row_to_dict(conn.execute("SELECT * FROM qa_runs WHERE org_id = ? ORDER BY created_at DESC LIMIT 1", (org_id,)).fetchone())
        latest_rel = row_to_dict(conn.execute("SELECT * FROM releases WHERE org_id = ? ORDER BY created_at DESC LIMIT 1", (org_id,)).fetchone())
        recent_runs = [
            row_to_dict(r)
            for r in conn.execute("SELECT * FROM ai_agent_runs WHERE org_id = ? ORDER BY started_at DESC LIMIT 20", (org_id,)).fetchall()
        ]
    return {
        "scheduler": scheduler_status(),
        "teams": {
            "hardening_qa": {
                "name": "Team 1: Hardening, Continuous QA & Patching",
                "agents": ["Sentinel-Auditor", "Forge-QA", "PatchSmith-Releaser"],
            },
            "threat_intel": {
                "name": "Team 2: Internet Vulnerability & Threat-Intel Scrapers",
                "agents": ["CISA-KEV-Harvester", "OSV-Dependency-Scout", "AbuseCH-IOC-Scraper", "VulnPatch-Correlator"],
            },
        },
        "counts": {
            "open_vulnerabilities": open_vulns,
            "open_kev": kev_vulns,
            "pending_patches": pending_patches,
        },
        "latest_qa": latest_qa,
        "latest_release": latest_rel,
        "recent_runs": recent_runs,
    }


@router.post("/api/ai/team1/run")
async def trigger_team1(
    body: Team1RunRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    # Confine test_target strictly inside tests/
    safe_target = body.test_target.strip()
    if not safe_target.startswith("tests") or ".." in safe_target:
        raise HTTPException(status_code=400, detail="test_target must reside under tests/")
    audit_res = await asyncio.to_thread(run_security_audit, user["org_id"])
    qa_res = None
    if body.run_qa:
        qa_res = await asyncio.to_thread(run_continuous_qa, user["org_id"], user["email"], safe_target)
    return {"audit": audit_res, "qa": qa_res}


@router.post("/api/ai/team2/run")
async def trigger_team2(
    body: Team2RunRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    return await asyncio.to_thread(run_threat_intel_scrape, user["org_id"], body.auto_patch)


@router.get("/api/ai/vulnerabilities")
async def list_vulnerabilities(
    source: str = "",
    severity: str = "",
    kev_only: bool = False,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    sql = "SELECT * FROM vulnerabilities WHERE org_id = ?"
    params: list[Any] = [user["org_id"]]
    if source:
        sql += " AND source = ?"
        params.append(source)
    if severity:
        sql += " AND severity = ?"
        params.append(severity)
    if kev_only:
        sql += " AND is_kev = 1"
    sql += " ORDER BY is_kev DESC, discovered_at DESC LIMIT 200"
    with db_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    return {"vulnerabilities": [row_to_dict(r) for r in rows]}


@router.patch("/api/ai/vulnerabilities/{vuln_id}")
async def update_vulnerability(
    vuln_id: str,
    body: VulnStatusUpdate,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    with db_conn() as conn:
        res = conn.execute(
            "UPDATE vulnerabilities SET patch_status = ? WHERE id = ? AND org_id = ?",
            (body.patch_status, vuln_id, user["org_id"]),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Vulnerability not found")
    return {"ok": True, "patch_status": body.patch_status}


@router.get("/api/ai/patches")
async def list_patches(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM patch_proposals WHERE org_id = ? ORDER BY created_at DESC LIMIT 100",
            (user["org_id"],),
        ).fetchall()
    return {"patches": [row_to_dict(r) for r in rows]}


@router.post("/api/ai/patches/{patch_id}/apply")
async def apply_patch(
    patch_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(apply_patch_proposal, user["org_id"], patch_id, user["email"], True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/api/ai/patches/{patch_id}/reject")
async def reject_patch(
    patch_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute(
            "UPDATE patch_proposals SET status = 'rejected' WHERE id = ? AND org_id = ? AND status = 'pending'",
            (patch_id, user["org_id"]),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Pending patch proposal not found")
    return {"ok": True}


@router.get("/api/ai/qa-runs")
async def list_qa_runs(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM qa_runs WHERE org_id = ? ORDER BY created_at DESC LIMIT 30",
            (user["org_id"],),
        ).fetchall()
    return {"qa_runs": [dict(r) for r in rows]}


@router.get("/api/ai/releases")
async def list_releases(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM releases WHERE org_id = ? ORDER BY created_at DESC LIMIT 30",
            (user["org_id"],),
        ).fetchall()
    return {"releases": [dict(r) for r in rows]}


@router.post("/api/ai/releases", status_code=201)
async def create_release(
    body: ReleaseCreateRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    _, bundle_sha256, _ = _build_agent_bundle()
    rel_id = new_id("rel")
    now = utcnow()
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO releases (
                id, org_id, version, channel, bundle_sha256, sig_version,
                changelog, rollout_status, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
            """,
            (rel_id, user["org_id"], body.version, body.channel, bundle_sha256, signature_engine.version, body.changelog, user["email"], now),
        )
        write_audit(conn, user["org_id"], user["email"], "release_created", rel_id, {"version": body.version, "channel": body.channel}, client_ip(request))
    return {"id": rel_id, "version": body.version, "channel": body.channel, "bundle_sha256": bundle_sha256}


@router.post("/api/ai/releases/{release_id}/rollout")
async def rollout_release(
    release_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    with db_conn() as conn:
        rel = conn.execute("SELECT * FROM releases WHERE id = ? AND org_id = ?", (release_id, user["org_id"])).fetchone()
        if not rel:
            raise HTTPException(status_code=404, detail="Release not found")
        eps = conn.execute(
            "SELECT id, hostname, agent_version FROM endpoints WHERE org_id = ? AND COALESCE(agent_version, '') != ?",
            (user["org_id"], rel["version"]),
        ).fetchall()
        queued = 0
        now = utcnow()
        for ep in eps:
            conn.execute(
                """
                INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at)
                VALUES (?, ?, ?, 'self_update', ?, 'pending', ?, ?)
                """,
                (new_id("cmd"), user["org_id"], ep["id"], json.dumps({"target_version": rel["version"], "bundle_sha256": rel["bundle_sha256"]}), user["email"], now),
            )
            queued += 1
        write_audit(conn, user["org_id"], user["email"], "release_rollout", release_id, {"version": rel["version"], "queued": queued}, client_ip(request))
    return {"ok": True, "version": rel["version"], "commands_queued": queued}


@router.get("/api/agent/update-check")
async def agent_update_check(
    request: Request,
    agent: dict[str, Any] = Depends(get_current_agent),
) -> dict[str, Any]:
    _, bundle_sha256, _ = _build_agent_bundle()
    base_url = _server_url_from_request(request)
    with db_conn() as conn:
        rel = conn.execute(
            "SELECT version, channel, bundle_sha256, sig_version, changelog FROM releases WHERE org_id = ? AND rollout_status = 'active' ORDER BY created_at DESC LIMIT 1",
            (agent["org_id"],),
        ).fetchone()
    latest_ver = rel["version"] if rel else config.APP_VERSION
    return {
        "current_version": agent.get("agent_version") or "unknown",
        "latest_version": latest_ver,
        "update_available": (agent.get("agent_version") or "") != latest_ver,
        "bundle_url": f"{base_url}/api/installers/bundle.zip",
        "bundle_sha256": bundle_sha256,
        "sig_version": signature_engine.version,
    }
