"""Recommendations, Auto-Fix, Remediation Agent (FixForge) & Script Repository API routes."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from server.ai_teams.remediation_agent import (
    dispatch_remediation_command,
    generate_custom_remediation_script,
    run_remediation_agent,
)
from server.ai_teams.scheduler import scheduler_status
from server.auth import client_ip, get_current_user, require_role
from server.database import db_conn, new_id, row_to_dict, sha256_text, utcnow, write_system_log
from server.ws_manager import ws_manager

router = APIRouter(prefix="/api", tags=["remediations"])


class AgentRunRequest(BaseModel):
    auto_remediate_safe: bool = False
    use_ai: bool = True


class ScriptCreateRequest(BaseModel):
    title: str = Field(min_length=2, max_length=140)
    description: str = Field(default="", max_length=400)
    target_os: str = Field(pattern="^(windows|linux|macos|freebsd|all)$")
    shell_type: str = Field(pattern="^(powershell|bash|sh)$")
    category: str = Field(default="hardening", max_length=40)
    risk_level: str = Field(default="low", pattern="^(low|medium|high)$")
    auto_safe: bool = False
    script_body: str = Field(min_length=4, max_length=32000)
    rollback_hint: str = Field(default="", max_length=300)
    verify_hint: str = Field(default="", max_length=300)


class ScriptUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=2, max_length=140)
    description: str | None = Field(default=None, max_length=400)
    category: str | None = Field(default=None, max_length=40)
    risk_level: str | None = Field(default=None, pattern="^(low|medium|high)$")
    auto_safe: bool | None = None
    script_body: str | None = Field(default=None, min_length=4, max_length=32000)
    rollback_hint: str | None = Field(default=None, max_length=300)
    verify_hint: str | None = Field(default=None, max_length=300)


class ScriptGenerateRequest(BaseModel):
    title: str = Field(min_length=2, max_length=140)
    target_os: str = Field(pattern="^(windows|linux|macos|freebsd|all)$")
    issue_description: str = Field(min_length=4, max_length=600)
    category: str = Field(default="hardening", max_length=40)
    risk_level: str = Field(default="low", pattern="^(low|medium|high)$")
    use_ai: bool = True


class ScriptDeployRequest(BaseModel):
    endpoint_ids: list[str] = Field(min_length=1, max_length=100)


@router.get("/recommendations")
async def list_recommendations(
    status_filter: str = Query(default="", alias="status"),
    target_os: str = Query(default=""),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    org_id = user["org_id"]
    clauses = ["org_id = ?"]
    params: list[Any] = [org_id]
    if status_filter:
        clauses.append("status = ?")
        params.append(status_filter)
    if target_os:
        clauses.append("target_os = ?")
        params.append(target_os)
    where = " AND ".join(clauses)
    with db_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM recommendations WHERE {where} ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'remediating' THEN 1 WHEN 'failed' THEN 2 WHEN 'fixed' THEN 3 ELSE 4 END, CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, updated_at DESC LIMIT 120",
            tuple(params),
        ).fetchall()
        counts_rows = conn.execute(
            "SELECT status, COUNT(*) AS c FROM recommendations WHERE org_id = ? GROUP BY status",
            (org_id,),
        ).fetchall()
    counts = {r["status"]: r["c"] for r in counts_rows}
    return {
        "recommendations": [row_to_dict(r) for r in rows],
        "counts": {
            "open": counts.get("open", 0),
            "remediating": counts.get("remediating", 0),
            "fixed": counts.get("fixed", 0),
            "failed": counts.get("failed", 0),
            "dismissed": counts.get("dismissed", 0),
        },
        "scheduler": scheduler_status(),
    }


@router.post("/recommendations/{rec_id}/fix")
async def fix_recommendation(
    rec_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    org_id = user["org_id"]
    with db_conn() as conn:
        rec = row_to_dict(
            conn.execute("SELECT * FROM recommendations WHERE id = ? AND org_id = ?", (rec_id, org_id)).fetchone()
        )
        if not rec:
            raise HTTPException(status_code=404, detail="Recommendation not found")
        if not rec.get("endpoint_id"):
            raise HTTPException(status_code=400, detail="Recommendation is not bound to an endpoint")
        action = rec["fix_action"] or "collect_diagnostics"
        params = dict(rec.get("fix_params") or {})
        script_id = rec.get("script_id")
        if action == "run_remediation_script":
            if not script_id:
                raise HTTPException(status_code=400, detail="No remediation script attached to this recommendation")
            scr = conn.execute("SELECT * FROM remediation_scripts WHERE id = ? AND org_id = ?", (script_id, org_id)).fetchone()
            if not scr:
                raise HTTPException(status_code=404, detail="Attached remediation script not found")
            params = {
                "script_id": scr["id"],
                "title": scr["title"],
                "shell_type": scr["shell_type"],
                "script_body": scr["script_body"],
                "script_sha256": scr["script_sha256"],
            }
    try:
        return dispatch_remediation_command(
            org_id, rec["endpoint_id"], action, params, user["email"],
            rec_id=rec_id, script_id=script_id, ip=client_ip(request),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/recommendations/{rec_id}/verify")
async def verify_recommendation(
    rec_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    now = utcnow()
    with db_conn() as conn:
        rec = conn.execute("SELECT id, title, hostname FROM recommendations WHERE id = ? AND org_id = ?", (rec_id, user["org_id"])).fetchone()
        if not rec:
            raise HTTPException(status_code=404, detail="Recommendation not found")
        conn.execute(
            "UPDATE recommendations SET status = 'fixed', verified_at = ?, updated_at = ? WHERE id = ?",
            (now, now, rec_id),
        )
    write_system_log(user["org_id"], "remediation", "info", user["email"], f"Verified fixed: {rec['title']}", hostname=rec["hostname"])
    ws_manager.publish_sync(user["org_id"], "remediation_updated", {"rec_id": rec_id, "status": "fixed"})
    return {"ok": True, "id": rec_id, "status": "fixed", "verified_at": now}


@router.post("/recommendations/{rec_id}/dismiss")
async def dismiss_recommendation(
    rec_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    with db_conn() as conn:
        res = conn.execute(
            "UPDATE recommendations SET status = 'dismissed', updated_at = ? WHERE id = ? AND org_id = ?",
            (utcnow(), rec_id, user["org_id"]),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Recommendation not found")
    ws_manager.publish_sync(user["org_id"], "remediation_updated", {"rec_id": rec_id, "status": "dismissed"})
    return {"ok": True, "id": rec_id, "status": "dismissed"}


@router.post("/recommendations/auto-fix-all")
async def auto_fix_all_safe(
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    org_id = user["org_id"]
    with db_conn() as conn:
        recs = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM recommendations WHERE org_id = ? AND status = 'open' AND auto_fixable = 1 AND endpoint_id IS NOT NULL",
                (org_id,),
            ).fetchall()
        ]
    dispatched = []
    skipped = 0
    for rec in recs:
        if not rec:
            continue
        params = dict(rec.get("fix_params") or {})
        script_id = rec.get("script_id")
        if rec["fix_action"] == "run_remediation_script" and script_id:
            with db_conn() as conn:
                scr = conn.execute("SELECT * FROM remediation_scripts WHERE id = ? AND org_id = ?", (script_id, org_id)).fetchone()
            if not scr:
                skipped += 1
                continue
            params = {
                "script_id": scr["id"],
                "title": scr["title"],
                "shell_type": scr["shell_type"],
                "script_body": scr["script_body"],
                "script_sha256": scr["script_sha256"],
            }
        try:
            d = dispatch_remediation_command(
                org_id, rec["endpoint_id"], rec["fix_action"], params,
                user["email"], rec_id=rec["id"], script_id=script_id, ip=client_ip(request),
            )
            dispatched.append(d)
        except Exception:
            skipped += 1
    return {"ok": True, "dispatched_count": len(dispatched), "skipped": skipped, "dispatched": dispatched}


@router.post("/remediations/agent/run")
async def trigger_remediation_agent(
    body: AgentRunRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    return run_remediation_agent(user["org_id"], auto_remediate_safe=body.auto_remediate_safe, use_ai=body.use_ai)


@router.get("/remediations/scripts")
async def list_remediation_scripts(
    target_os: str = Query(default=""),
    category: str = Query(default=""),
    q: str = Query(default=""),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    clauses = ["org_id = ?"]
    params: list[Any] = [user["org_id"]]
    if target_os:
        clauses.append("target_os = ?")
        params.append(target_os)
    if category:
        clauses.append("category = ?")
        params.append(category)
    if q:
        like = f"%{q.strip()}%"
        clauses.append("(title LIKE ? OR description LIKE ? OR script_body LIKE ?)")
        params.extend([like, like, like])
    with db_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM remediation_scripts WHERE {' AND '.join(clauses)} ORDER BY target_os ASC, category ASC, updated_at DESC",
            tuple(params),
        ).fetchall()
    return {"scripts": [row_to_dict(r) for r in rows]}


@router.post("/remediations/scripts", status_code=201)
async def create_remediation_script(
    body: ScriptCreateRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    sid = new_id("scr")
    now = utcnow()
    sha = sha256_text(body.script_body)
    slug = f"custom-{sid[-8:]}"
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO remediation_scripts (
                id, org_id, slug, title, description, target_os, shell_type, category,
                risk_level, auto_safe, script_body, script_sha256, rollback_hint,
                verify_hint, source, run_count, success_count, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'custom', 0, 0, ?, ?, ?)
            """,
            (
                sid, user["org_id"], slug, body.title, body.description, body.target_os,
                body.shell_type, body.category, body.risk_level, 1 if body.auto_safe else 0,
                body.script_body, sha, body.rollback_hint, body.verify_hint, user["email"], now, now,
            ),
        )
        row = conn.execute("SELECT * FROM remediation_scripts WHERE id = ?", (sid,)).fetchone()
    write_system_log(user["org_id"], "remediation", "info", user["email"], f"Saved custom {body.target_os} script '{body.title}'")
    return {"script": row_to_dict(row)}


@router.post("/remediations/scripts/generate", status_code=201)
async def generate_remediation_script_route(
    body: ScriptGenerateRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    scr = generate_custom_remediation_script(
        user["org_id"],
        title=body.title,
        target_os=body.target_os,
        issue_description=body.issue_description,
        category=body.category,
        risk_level=body.risk_level,
        actor=user["email"],
        use_ai=body.use_ai,
    )
    return {"ok": True, "script": scr}


@router.put("/remediations/scripts/{script_id}")
async def update_remediation_script(
    script_id: str,
    body: ScriptUpdateRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    with db_conn() as conn:
        existing = conn.execute("SELECT * FROM remediation_scripts WHERE id = ? AND org_id = ?", (script_id, user["org_id"])).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Script not found")
        new_body = body.script_body if body.script_body is not None else existing["script_body"]
        new_sha = sha256_text(new_body)
        conn.execute(
            """
            UPDATE remediation_scripts
            SET title = ?, description = ?, category = ?, risk_level = ?, auto_safe = ?,
                script_body = ?, script_sha256 = ?, rollback_hint = ?, verify_hint = ?, updated_at = ?
            WHERE id = ? AND org_id = ?
            """,
            (
                body.title if body.title is not None else existing["title"],
                body.description if body.description is not None else existing["description"],
                body.category if body.category is not None else existing["category"],
                body.risk_level if body.risk_level is not None else existing["risk_level"],
                (1 if body.auto_safe else 0) if body.auto_safe is not None else existing["auto_safe"],
                new_body,
                new_sha,
                body.rollback_hint if body.rollback_hint is not None else existing["rollback_hint"],
                body.verify_hint if body.verify_hint is not None else existing["verify_hint"],
                utcnow(),
                script_id,
                user["org_id"],
            ),
        )
        row = conn.execute("SELECT * FROM remediation_scripts WHERE id = ?", (script_id,)).fetchone()
    return {"script": row_to_dict(row)}


@router.delete("/remediations/scripts/{script_id}")
async def delete_remediation_script(
    script_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    with db_conn() as conn:
        res = conn.execute("DELETE FROM remediation_scripts WHERE id = ? AND org_id = ?", (script_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Script not found")
    return {"ok": True, "deleted": script_id}


@router.post("/remediations/scripts/{script_id}/deploy")
async def deploy_remediation_script(
    script_id: str,
    body: ScriptDeployRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    org_id = user["org_id"]
    with db_conn() as conn:
        scr = conn.execute("SELECT * FROM remediation_scripts WHERE id = ? AND org_id = ?", (script_id, org_id)).fetchone()
        if not scr:
            raise HTTPException(status_code=404, detail="Script not found")
    params = {
        "script_id": scr["id"],
        "title": scr["title"],
        "shell_type": scr["shell_type"],
        "script_body": scr["script_body"],
        "script_sha256": scr["script_sha256"],
    }
    dispatched = []
    for ep_id in body.endpoint_ids:
        try:
            d = dispatch_remediation_command(
                org_id, ep_id, "run_remediation_script", params,
                user["email"], script_id=script_id, ip=client_ip(request),
            )
            dispatched.append(d)
        except LookupError:
            continue
    if not dispatched:
        raise HTTPException(status_code=404, detail="No valid endpoints found")
    return {"ok": True, "deployed_count": len(dispatched), "dispatched": dispatched}
