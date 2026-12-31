"""API routes for autonomous SECOPS & SECADMIN AI Agents, 1-Click Rollback & /learn Knowledge Brain."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from server.ai_teams.secops_secadmin import (
    compute_fabric_metrics,
    drive_fabric_to_100,
    learn_security_topic,
    rollback_action,
    rollback_run,
    run_secadmin_agent,
    run_secops_agent,
)
from server.auth import get_current_user, require_role
from server.database import db_conn, row_to_dict

router = APIRouter(prefix="/api/secagents", tags=["secagents"])


class SecAgentRunRequest(BaseModel):
    auto_fix: bool = True


class LearnTopicRequest(BaseModel):
    topic: str = Field(min_length=3, max_length=140)
    domain: str = Field(default="secops", max_length=40)
    agent_role: str = Field(default="BOTH", pattern="^(SECOPS|SECADMIN|BOTH)$")
    use_ai: bool = True


@router.get("/overview")
async def secagents_overview(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    org_id = user["org_id"]
    metrics = compute_fabric_metrics(org_id)
    with db_conn() as conn:
        actions = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM sec_agent_actions WHERE org_id = ? ORDER BY created_at DESC LIMIT 60",
                (org_id,),
            ).fetchall()
        ]
        applied_count = conn.execute(
            "SELECT COUNT(*) AS c FROM sec_agent_actions WHERE org_id = ? AND status = 'applied'",
            (org_id,),
        ).fetchone()["c"]
        rolled_back_count = conn.execute(
            "SELECT COUNT(*) AS c FROM sec_agent_actions WHERE org_id = ? AND status = 'rolled_back'",
            (org_id,),
        ).fetchone()["c"]
        runs = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM ai_agent_runs WHERE org_id = ? AND agent_name IN ('SECOPS','SECADMIN') ORDER BY started_at DESC LIMIT 20",
                (org_id,),
            ).fetchall()
        ]
        recs = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM recommendations WHERE org_id = ? AND status = 'open' ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, updated_at DESC LIMIT 15",
                (org_id,),
            ).fetchall()
        ]
        dom_rows = conn.execute(
            "SELECT domain, COUNT(*) AS c FROM agent_knowledge WHERE org_id = ? GROUP BY domain ORDER BY domain",
            (org_id,),
        ).fetchall()
    return {
        "metrics": metrics,
        "applied_actions_count": applied_count,
        "rolled_back_count": rolled_back_count,
        "domains": {r["domain"]: r["c"] for r in dom_rows},
        "actions": actions,
        "runs": runs,
        "recommendations": recs,
    }


@router.post("/secops/run")
async def trigger_secops(
    body: SecAgentRunRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    return run_secops_agent(user["org_id"], auto_fix=body.auto_fix, actor=user["email"])


@router.post("/secadmin/run")
async def trigger_secadmin(
    body: SecAgentRunRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    return run_secadmin_agent(user["org_id"], auto_fix=body.auto_fix, actor=user["email"])


@router.post("/drive-100")
async def trigger_drive_100(
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    return drive_fabric_to_100(user["org_id"], actor=user["email"])


@router.get("/actions")
async def list_secagent_actions(
    agent_role: str = Query(default=""),
    status_filter: str = Query(default="", alias="status"),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    clauses = ["org_id = ?"]
    params: list[Any] = [user["org_id"]]
    if agent_role:
        clauses.append("agent_role = ?")
        params.append(agent_role.upper())
    if status_filter:
        clauses.append("status = ?")
        params.append(status_filter)
    with db_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM sec_agent_actions WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT 120",
            tuple(params),
        ).fetchall()
    return {"actions": [row_to_dict(r) for r in rows]}


@router.post("/actions/{action_id}/rollback")
async def api_rollback_action(
    action_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    try:
        return rollback_action(user["org_id"], action_id, user["email"])
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/runs/{run_id}/rollback")
async def api_rollback_run(
    run_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    try:
        return rollback_run(user["org_id"], run_id, user["email"])
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/knowledge")
async def list_knowledge(
    domain: str = Query(default=""),
    agent_role: str = Query(default=""),
    q: str = Query(default=""),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    clauses = ["org_id = ?"]
    params: list[Any] = [user["org_id"]]
    if domain:
        clauses.append("domain = ?")
        params.append(domain)
    if agent_role:
        clauses.append("(agent_role = ? OR agent_role = 'BOTH')")
        params.append(agent_role.upper())
    if q:
        like = f"%{q.strip()}%"
        clauses.append("(topic LIKE ? OR summary LIKE ? OR domain LIKE ?)")
        params.extend([like, like, like])
    with db_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM agent_knowledge WHERE {' AND '.join(clauses)} ORDER BY domain ASC, topic ASC",
            tuple(params),
        ).fetchall()
    return {"lessons": [row_to_dict(r) for r in rows]}


@router.post("/learn", status_code=201)
async def api_learn_topic(
    body: LearnTopicRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    return learn_security_topic(
        user["org_id"],
        topic=body.topic,
        domain=body.domain,
        agent_role=body.agent_role,
        use_ai=body.use_ai,
        actor=user["email"],
    )
