"""Microsoft Intune-class MDM Software Deployment, App Inventory, OS Updates & Compliance API routes."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from agent.intune_ops import validate_package_ref
from server.activity import activity_tracker
from server.auth import client_ip, get_current_user, require_role
from server.database import db_conn, new_id, row_to_dict, utcnow, write_audit, write_system_log
from server.ws_manager import ws_manager

router = APIRouter(prefix="/api/intune", tags=["intune"])


class PackageCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    vendor: str = Field(default="", max_length=80)
    category: str = Field(default="utility", max_length=40)
    target_os: str = Field(pattern="^(windows|linux|macos|freebsd)$")
    manager: str = Field(pattern="^(winget|apt|dnf|brew|msi_url|exe_url)$")
    package_ref: str = Field(min_length=1, max_length=300)
    version: str = Field(default="latest", max_length=40)
    silent_args: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=300)
    icon: str = Field(default="📦", max_length=8)


class DeploySoftwareRequest(BaseModel):
    package_id: str | None = None
    name: str = Field(default="", max_length=120)
    manager: str = Field(default="", max_length=20)
    package_ref: str = Field(default="", max_length=300)
    silent_args: str = Field(default="", max_length=120)
    action: str = Field(default="install", pattern="^(install|uninstall)$")
    endpoint_ids: list[str] = Field(min_length=1, max_length=100)


class OSUpdateRequest(BaseModel):
    mode: str = Field(default="check", pattern="^(check|install)$")


@router.get("/overview")
async def intune_overview(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    org_id = user["org_id"]
    with db_conn() as conn:
        eps = [row_to_dict(r) for r in conn.execute("SELECT id, hostname, os_type, os_version, posture_score, telemetry_json, last_seen, status FROM endpoints WHERE org_id = ?", (org_id,)).fetchall()]
        pkg_count = conn.execute("SELECT COUNT(*) AS c FROM software_packages WHERE org_id = ?", (org_id,)).fetchone()["c"]
        dep_rows = conn.execute("SELECT status, COUNT(*) AS c FROM software_deployments WHERE org_id = ? GROUP BY status", (org_id,)).fetchall()
    dep_counts = {r["status"]: r["c"] for r in dep_rows}

    compliant = 0
    non_compliant = 0
    pending_eval = 0
    compliance_rows = []
    for ep in eps:
        if not ep:
            continue
        tel = ep.get("telemetry") or {}
        comp = tel.get("intune_compliance")
        apps = tel.get("installed_apps") or []
        updates = tel.get("os_updates") or {}
        if isinstance(comp, dict) and comp:
            if comp.get("compliant"):
                compliant += 1
            else:
                non_compliant += 1
        else:
            pending_eval += 1
        compliance_rows.append(
            {
                "id": ep["id"],
                "hostname": ep["hostname"],
                "os_type": ep["os_type"],
                "os_version": ep["os_version"],
                "posture_score": ep["posture_score"],
                "compliance": comp or None,
                "apps_count": len(apps) if isinstance(apps, list) else 0,
                "installed_apps": apps if isinstance(apps, list) else [],
                "os_updates": updates if isinstance(updates, dict) else {},
                "last_seen": ep["last_seen"],
                "status": ep["status"],
            }
        )
    return {
        "packages_count": pkg_count,
        "deployments": dep_counts,
        "compliance_summary": {
            "compliant": compliant,
            "non_compliant": non_compliant,
            "pending_eval": pending_eval,
        },
        "endpoints": compliance_rows,
    }


@router.get("/packages")
async def list_packages(
    target_os: str = Query(default=""),
    category: str = Query(default=""),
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
    with db_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM software_packages WHERE {' AND '.join(clauses)} ORDER BY target_os ASC, category ASC, name ASC",
            tuple(params),
        ).fetchall()
    return {"packages": [row_to_dict(r) for r in rows]}


@router.post("/packages", status_code=201)
async def create_package(
    body: PackageCreateRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    try:
        safe_ref = validate_package_ref(body.manager, body.package_ref)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    pid = new_id("pkg")
    now = utcnow()
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO software_packages (
                id, org_id, name, vendor, category, target_os, manager,
                package_ref, version, silent_args, description, icon, is_builtin, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                pid, user["org_id"], body.name, body.vendor, body.category, body.target_os,
                body.manager, safe_ref, body.version, body.silent_args, body.description, body.icon, now,
            ),
        )
        row = conn.execute("SELECT * FROM software_packages WHERE id = ?", (pid,)).fetchone()
    write_system_log(user["org_id"], "software", "info", user["email"], f"Added software package '{body.name}' ({body.manager}:{safe_ref})")
    return {"package": row_to_dict(row)}


@router.delete("/packages/{pkg_id}")
async def delete_package(
    pkg_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    with db_conn() as conn:
        res = conn.execute("DELETE FROM software_packages WHERE id = ? AND org_id = ?", (pkg_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Package not found")
    return {"ok": True, "deleted": pkg_id}


@router.post("/deploy", status_code=201)
async def deploy_software_route(
    body: DeploySoftwareRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    org_id = user["org_id"]
    pkg_id = body.package_id
    if pkg_id:
        with db_conn() as conn:
            pkg = conn.execute("SELECT * FROM software_packages WHERE id = ? AND org_id = ?", (pkg_id, org_id)).fetchone()
        if not pkg:
            raise HTTPException(status_code=404, detail="Package not found")
        name = pkg["name"]
        manager = pkg["manager"]
        pkg_ref = pkg["package_ref"]
        silent_args = body.silent_args or pkg["silent_args"]
    else:
        if not (body.manager and body.package_ref):
            raise HTTPException(status_code=400, detail="Provide package_id or (manager + package_ref)")
        try:
            pkg_ref = validate_package_ref(body.manager, body.package_ref)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        name = body.name or pkg_ref
        manager = body.manager
        silent_args = body.silent_args

    action_cmd = "install_software" if body.action == "install" else "uninstall_software"
    now = utcnow()
    deployments = []
    with db_conn() as conn:
        for ep_id in body.endpoint_ids:
            ep = conn.execute("SELECT id, hostname, os_type FROM endpoints WHERE id = ? AND org_id = ?", (ep_id, org_id)).fetchone()
            if not ep:
                continue
            cmd_id = new_id("cmd")
            dep_id = new_id("dep")
            params = {
                "deployment_id": dep_id,
                "package_id": pkg_id,
                "package_name": name,
                "manager": manager,
                "package_ref": pkg_ref,
                "silent_args": silent_args,
                "action": body.action,
            }
            conn.execute(
                """
                INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at)
                VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (cmd_id, org_id, ep_id, action_cmd, json.dumps(params), user["email"], now),
            )
            conn.execute(
                """
                INSERT INTO software_deployments (
                    id, org_id, package_id, package_name, endpoint_id, hostname, target_os,
                    action, command_id, status, deployed_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (dep_id, org_id, pkg_id, name, ep_id, ep["hostname"], ep["os_type"], body.action, cmd_id, user["email"], now),
            )
            write_audit(conn, org_id, user["email"], f"intune:{body.action}", ep_id, {"package": name, "ref": pkg_ref}, client_ip(request))
            write_system_log(
                org_id, "software", "info", user["email"],
                f"Queued {body.action} of '{name}' ({manager}:{pkg_ref}) on {ep['hostname']}",
                endpoint_id=ep_id, hostname=ep["hostname"], conn=conn,
            )
            activity_tracker.start(
                org_id, "software", f"{body.action.title()} '{name}' → {ep['hostname']}",
                step=f"Queued {manager} {body.action} ({pkg_ref}) — waiting for agent poll...",
                activity_id=cmd_id,
            )
            deployments.append({"id": dep_id, "command_id": cmd_id, "endpoint_id": ep_id, "hostname": ep["hostname"], "status": "pending"})

    if not deployments:
        raise HTTPException(status_code=404, detail="No valid endpoints found")
    ws_manager.publish_sync(org_id, "software_deployment_updated", {"count": len(deployments), "package": name})
    return {"ok": True, "deployed_count": len(deployments), "deployments": deployments}


@router.get("/deployments")
async def list_deployments(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM software_deployments WHERE org_id = ? ORDER BY created_at DESC LIMIT 80",
            (user["org_id"],),
        ).fetchall()
    return {"deployments": [row_to_dict(r) for r in rows]}


def _queue_intune_ep_cmd(org_id: str, ep_id: str, action: str, params: dict[str, Any], user_email: str, ip: str) -> dict[str, Any]:
    cmd_id = new_id("cmd")
    now = utcnow()
    with db_conn() as conn:
        ep = conn.execute("SELECT id, hostname FROM endpoints WHERE id = ? AND org_id = ?", (ep_id, org_id)).fetchone()
        if not ep:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        conn.execute(
            "INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)",
            (cmd_id, org_id, ep_id, action, json.dumps(params), user_email, now),
        )
        write_audit(conn, org_id, user_email, f"intune:{action}", ep_id, params, ip)
        write_system_log(org_id, "intune", "info", user_email, f"Queued '{action}' on {ep['hostname']}", endpoint_id=ep_id, hostname=ep["hostname"], conn=conn)
    activity_tracker.start(org_id, "intune", f"Intune '{action}' → {ep['hostname']}", step=f"Queued '{action}' — waiting for agent poll...", activity_id=cmd_id)
    ws_manager.publish_sync(org_id, "mdm_command", {"id": cmd_id, "endpoint_id": ep_id, "action": action, "status": "pending"})
    return {"ok": True, "command_id": cmd_id, "endpoint_id": ep_id, "hostname": ep["hostname"], "action": action}


@router.post("/endpoints/{ep_id}/inventory")
async def trigger_inventory(
    ep_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    return _queue_intune_ep_cmd(user["org_id"], ep_id, "list_installed_software", {}, user["email"], client_ip(request))


@router.post("/endpoints/{ep_id}/compliance")
async def trigger_compliance(
    ep_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    return _queue_intune_ep_cmd(user["org_id"], ep_id, "sync_intune_compliance", {}, user["email"], client_ip(request))


@router.post("/endpoints/{ep_id}/os-updates")
async def trigger_os_updates(
    ep_id: str,
    body: OSUpdateRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    action = "install_os_updates" if body.mode == "install" else "check_os_updates"
    return _queue_intune_ep_cmd(user["org_id"], ep_id, action, {}, user["email"], client_ip(request))
