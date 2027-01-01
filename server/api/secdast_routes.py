"""SECDAST Autonomous Developer & Continuous Improvement API routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from server.ai_teams.secdast_agent import (
    get_secdast_overview,
    rollback_secdast_improvement,
    run_secdast_cycle,
    sync_improvements_to_github,
)
from server.auth import get_current_user, require_role

router = APIRouter(prefix="/api/secdast", tags=["secdast"])


class SecdastRunRequest(BaseModel):
    sync_github: bool = True


@router.get("/overview")
async def secdast_overview(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return get_secdast_overview(user["org_id"])


@router.post("/run")
async def secdast_run(
    body: SecdastRunRequest = SecdastRunRequest(),
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    return run_secdast_cycle(user["org_id"], sync_github=body.sync_github, actor=user["email"])


@router.post("/improvements/{imp_id}/rollback")
async def secdast_rollback(
    imp_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    try:
        return rollback_secdast_improvement(user["org_id"], imp_id, actor=user["email"])
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/sync-github")
async def secdast_sync_github(
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    return sync_improvements_to_github(user["org_id"])
