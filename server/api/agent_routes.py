"""Endpoint agent enrollment, heartbeat, signature sync, threats, and MDM command polling."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from server.auth import (
    client_ip,
    enforce_org_quota,
    enforce_rate_limit,
    generate_token,
    get_current_agent,
    hash_token,
)
from server.database import db_conn, new_id, row_to_dict, utcnow, write_audit, write_system_log
from server.scanners.ids_engine import ids_engine
from server.scanners.signature_engine import signature_engine
from server.activity import activity_tracker
from server.api.saas_routes import dispatch_org_webhooks
from server.ws_manager import ws_manager

router = APIRouter(prefix="/api/agent", tags=["agent"])


class EnrollRequest(BaseModel):
    enrollment_token: str = Field(min_length=8, max_length=200)
    hostname: str = Field(min_length=1, max_length=128)
    os_type: str = Field(min_length=1, max_length=40)
    os_version: str = Field(default="", max_length=120)
    arch: str = Field(default="", max_length=40)
    ip_address: str = Field(default="", max_length=64)
    mac_address: str = Field(default="", max_length=32)
    agent_version: str = Field(default="1.0.0", max_length=32)


class HeartbeatRequest(BaseModel):
    hostname: str = Field(default="", max_length=128)
    ip_address: str = Field(default="", max_length=64)
    mac_address: str = Field(default="", max_length=32)
    agent_version: str = Field(default="1.0.0", max_length=32)
    posture_score: int = Field(default=100, ge=0, le=100)
    defender_status: dict[str, Any] = Field(default_factory=dict)
    firewall_status: dict[str, Any] = Field(default_factory=dict)
    telemetry: dict[str, Any] = Field(default_factory=dict)
    connections: list[dict[str, Any]] = Field(default_factory=list)
    arp_entries: list[dict[str, str]] = Field(default_factory=list)


class ThreatReport(BaseModel):
    engine: str = Field(min_length=1, max_length=40)
    severity: str = Field(pattern="^(critical|high|medium|low)$")
    category: str = Field(default="malware", max_length=64)
    title: str = Field(min_length=1, max_length=240)
    file_path: str = Field(default="", max_length=512)
    file_hash: str = Field(default="", max_length=128)
    process_name: str = Field(default="", max_length=128)
    pid: int | None = None
    status: str = Field(default="detected", pattern="^(detected|quarantined|remediated|false_positive)$")
    details: dict[str, Any] = Field(default_factory=dict)


class CommandProgressRequest(BaseModel):
    percent: int = Field(ge=0, le=100)
    step: str = Field(min_length=1, max_length=240)
    log: str = Field(default="", max_length=400)


class CommandResultRequest(BaseModel):
    status: str = Field(pattern="^(completed|failed)$")
    result: dict[str, Any] = Field(default_factory=dict)


def _match_vlan_tag(org_id: str, ip_str: str) -> str:
    if not ip_str:
        return ""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ""
    with db_conn() as conn:
        rows = conn.execute("SELECT vlan_tag, cidr FROM vlans WHERE org_id = ?", (org_id,)).fetchall()
    for r in rows:
        try:
            if addr in ipaddress.ip_network(r["cidr"], strict=False):
                return str(r["vlan_tag"])
        except ValueError:
            continue
    return ""


@router.post("/enroll", status_code=201, dependencies=[Depends(enforce_rate_limit("enroll", 30, 60))])
async def enroll_agent(body: EnrollRequest, request: Request) -> dict[str, Any]:
    tok_hash = hash_token(body.enrollment_token.strip())
    now = utcnow()
    with db_conn() as conn:
        tok = conn.execute(
            "SELECT * FROM enrollment_tokens WHERE token_hash = ?",
            (tok_hash,),
        ).fetchone()
        if not tok:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid enrollment token")
        if tok["revoked"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Enrollment token has been revoked")
        if tok["uses"] >= tok["max_uses"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Enrollment token usage limit reached")
        try:
            exp = datetime.fromisoformat(tok["expires_at"])
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < datetime.now(timezone.utc):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Enrollment token expired")
        except ValueError:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Enrollment token invalid expiry")

        org_id = tok["org_id"]
        enforce_org_quota(conn, org_id, "endpoints")
        policy_id = tok["policy_id"]
        ip_addr = body.ip_address or client_ip(request)
        vlan_tag = _match_vlan_tag(org_id, ip_addr)
        agent_id = new_id("ep")
        device_secret = generate_token(32)

        conn.execute(
            "UPDATE enrollment_tokens SET uses = uses + 1 WHERE id = ?",
            (tok["id"],),
        )
        conn.execute(
            """
            INSERT INTO endpoints (
                id, org_id, hostname, os_type, os_version, arch, ip_address, mac_address,
                vlan_id, agent_version, device_secret_hash, policy_id, status, risk_score,
                posture_score, last_seen, enrolled_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', 0, 100, ?, ?)
            """,
            (
                agent_id,
                org_id,
                body.hostname[:128],
                body.os_type.lower()[:40],
                body.os_version[:120],
                body.arch[:40],
                ip_addr[:64],
                body.mac_address[:32],
                vlan_tag,
                body.agent_version[:32],
                hash_token(device_secret),
                policy_id,
                now,
                now,
            ),
        )
        policy_row = (
            conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
            if policy_id
            else None
        )
        write_audit(
            conn,
            org_id,
            f"agent:{agent_id}",
            "endpoint_enrolled",
            agent_id,
            {"hostname": body.hostname, "os": body.os_type, "ip": ip_addr},
            client_ip(request),
        )

    ws_manager.publish_sync(
        org_id,
        "endpoint_enrolled",
        {"id": agent_id, "hostname": body.hostname, "os_type": body.os_type, "ip_address": ip_addr, "vlan_id": vlan_tag},
    )
    return {
        "agent_id": agent_id,
        "device_secret": device_secret,
        "org_id": org_id,
        "policy": row_to_dict(policy_row) if policy_row else None,
    }


@router.get("/signatures")
async def get_signatures(agent: dict[str, Any] = Depends(get_current_agent)) -> dict[str, Any]:
    return signature_engine.export_bundle()


@router.post("/heartbeat")
async def agent_heartbeat(
    body: HeartbeatRequest,
    request: Request,
    agent: dict[str, Any] = Depends(get_current_agent),
) -> dict[str, Any]:
    org_id = agent["org_id"]
    ep_id = agent["id"]
    ip_addr = body.ip_address or agent.get("ip_address") or client_ip(request)
    vlan_tag = _match_vlan_tag(org_id, ip_addr)
    now = utcnow()

    is_isolated = bool((body.firewall_status or {}).get("isolated")) or agent["status"] == "isolated"
    new_status = "isolated" if is_isolated else ("at_risk" if body.posture_score < 60 else "online")
    risk_score = max(0, 100 - body.posture_score)

    with db_conn() as conn:
        # Preserve persisted Intune inventory / compliance / OS update snapshots across heartbeats
        prev_row = conn.execute("SELECT telemetry_json FROM endpoints WHERE id = ?", (ep_id,)).fetchone()
        merged_tel = dict(body.telemetry or {})
        if prev_row and prev_row["telemetry_json"]:
            try:
                prev_tel = json.loads(prev_row["telemetry_json"])
                for keep_key in (
                    "installed_apps", "installed_apps_at",
                    "intune_compliance", "intune_compliance_at",
                    "os_updates", "os_updates_at",
                ):
                    if keep_key in prev_tel and keep_key not in merged_tel:
                        merged_tel[keep_key] = prev_tel[keep_key]
            except Exception:
                pass
        conn.execute(
            """
            UPDATE endpoints
            SET hostname = COALESCE(NULLIF(?, ''), hostname),
                ip_address = ?,
                mac_address = COALESCE(NULLIF(?, ''), mac_address),
                vlan_id = COALESCE(NULLIF(?, ''), vlan_id),
                agent_version = ?,
                status = ?,
                risk_score = ?,
                posture_score = ?,
                defender_status_json = ?,
                firewall_status_json = ?,
                telemetry_json = ?,
                last_seen = ?
            WHERE id = ?
            """,
            (
                body.hostname[:128],
                ip_addr[:64],
                body.mac_address[:32],
                vlan_tag,
                body.agent_version[:32],
                new_status,
                risk_score,
                body.posture_score,
                json.dumps(body.defender_status),
                json.dumps(body.firewall_status),
                json.dumps(merged_tel),
                now,
                ep_id,
            ),
        )
        policy_row = (
            conn.execute("SELECT * FROM policies WHERE id = ?", (agent["policy_id"],)).fetchone()
            if agent.get("policy_id")
            else None
        )

    # Feed live connection snapshots & ARP tables to central IDS
    for conn_ev in body.connections[:50]:
        try:
            ids_engine.ingest_connection(
                org_id=org_id,
                src_ip=str(conn_ev.get("src_ip") or ip_addr),
                dst_ip=str(conn_ev.get("dst_ip") or ""),
                dst_port=int(conn_ev.get("dst_port") or 0),
                protocol=str(conn_ev.get("protocol") or "tcp"),
                endpoint_id=ep_id,
                src_port=int(conn_ev.get("src_port") or 0) if conn_ev.get("src_port") else None,
            )
        except Exception:
            continue
    if body.arp_entries:
        ids_engine.ingest_arp_entries(org_id, body.arp_entries[:60], endpoint_id=ep_id, vlan_id=vlan_tag or None)

    ws_manager.publish_sync(
        org_id,
        "endpoint_heartbeat",
        {"id": ep_id, "hostname": body.hostname or agent["hostname"], "status": new_status, "posture_score": body.posture_score, "last_seen": now},
    )
    return {
        "ok": True,
        "status": new_status,
        "policy": row_to_dict(policy_row) if policy_row else None,
    }


@router.post("/threat", status_code=201)
async def report_threat(
    body: ThreatReport,
    background_tasks: BackgroundTasks,
    agent: dict[str, Any] = Depends(get_current_agent),
) -> dict[str, Any]:
    from agent.miner_allowlist import (
        is_authorized_miner_path,
        is_authorized_miner_process,
        is_miner_or_entropy_rule,
    )

    org_id = agent["org_id"]
    ep_id = agent["id"]
    excluded_paths: list[str] = []
    if agent.get("policy_id"):
        with db_conn() as conn:
            pol_row = conn.execute(
                "SELECT excluded_paths_json FROM policies WHERE id = ?",
                (agent["policy_id"],),
            ).fetchone()
        if pol_row and pol_row["excluded_paths_json"]:
            try:
                parsed = json.loads(pol_row["excluded_paths_json"])
                if isinstance(parsed, list):
                    excluded_paths = [str(x) for x in parsed if x]
            except Exception:
                excluded_paths = []

    details = body.details or {}
    rule_id = str(details.get("rule_id") or "")
    cmdline = str(details.get("cmdline") or "")
    if is_miner_or_entropy_rule(rule_id, body.category, body.title) and (
        is_authorized_miner_process(body.process_name, body.file_path, cmdline, excluded_paths)
        or is_authorized_miner_path(body.file_path, excluded_paths)
    ):
        return {
            "id": "ignored_authorized_miner",
            "status": "allowed_miner",
            "ignored": True,
            "reason": "Authorized Bitcoin/crypto miner allowlisted",
        }

    tid = new_id("thr")
    now = utcnow()
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO threats (
                id, org_id, endpoint_id, engine, severity, category, title,
                file_path, file_hash, process_name, pid, status, details_json, detected_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tid,
                org_id,
                ep_id,
                body.engine[:40],
                body.severity,
                body.category[:64],
                body.title[:240],
                body.file_path[:512],
                body.file_hash[:128],
                body.process_name[:128],
                body.pid,
                body.status,
                json.dumps(body.details),
                now,
            ),
        )
        if body.severity in ("critical", "high") and body.status == "detected":
            bump = 25 if body.severity == "critical" else 12
            conn.execute(
                "UPDATE endpoints SET risk_score = MIN(100, risk_score + ?), status = 'at_risk' WHERE id = ?",
                (bump, ep_id),
            )
    # Trigger automated Fortinet-style playbooks (e.g., canary ransomware auto-isolate)
    pb_actions = ids_engine.evaluate_trigger(
        org_id=org_id,
        source=body.engine,
        severity=body.severity,
        reason=body.title,
        endpoint_id=ep_id,
        src_ip=agent.get("ip_address") or "",
    )
    payload = {
        "id": tid,
        "endpoint_id": ep_id,
        "hostname": agent["hostname"],
        "engine": body.engine,
        "severity": body.severity,
        "title": body.title,
        "status": body.status,
        "playbook_actions": pb_actions,
        "detected_at": now,
    }
    ws_manager.publish_sync(org_id, "threat_detected", payload)
    if body.severity in ("critical", "high"):
        background_tasks.add_task(dispatch_org_webhooks, org_id, "threat_detected", payload)
        try:
            from server.notifications.email_alerts import get_email_config, send_security_alert_async

            ecfg = get_email_config(org_id, include_secrets=False)
            if ecfg.get("alert_mode") == "post_remediation":
                from server.ai_teams.aegis_fixer import trigger_auto_fix_and_notify_async

                trigger_auto_fix_and_notify_async(org_id, trigger_reason=f"Threat: {body.title[:80]}")
            else:
                send_security_alert_async(
                    org_id,
                    severity=body.severity,
                    category=f"threat:{body.category}",
                    title=body.title[:140],
                    details={"Engine": body.engine, "File": body.file_path, "Process": body.process_name, "Status": body.status, "Playbooks": ", ".join(pb_actions)},
                    hostname=agent["hostname"],
                    src_ip=agent.get("ip_address") or "",
                    action_type="remediate_threat",
                    action_label="Fix This Issue & Run Quick Scan",
                    action_endpoint_id=ep_id,
                    action_target_ref=tid,
                    action_params={"threat_id": tid, "endpoint_id": ep_id},
                )
        except Exception:
            pass
    return payload


@router.get("/commands/poll")
async def poll_commands(agent: dict[str, Any] = Depends(get_current_agent)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM mdm_commands
            WHERE endpoint_id = ? AND status = 'pending'
            ORDER BY created_at ASC
            LIMIT 10
            """,
            (agent["id"],),
        ).fetchall()
        commands = []
        for r in rows:
            d = row_to_dict(r)
            if d:
                conn.execute("UPDATE mdm_commands SET status = 'dispatched' WHERE id = ?", (d["id"],))
                activity_tracker.update(
                    d["id"],
                    percent=15,
                    step=f"Dispatched to {agent['hostname']} — starting '{d['action']}'...",
                    log=f"Agent {agent['hostname']} picked up '{d['action']}'",
                )
                commands.append(d)
    return {"commands": commands}


@router.post("/commands/{cmd_id}/progress")
async def report_command_progress(
    cmd_id: str,
    body: CommandProgressRequest,
    agent: dict[str, Any] = Depends(get_current_agent),
) -> dict[str, Any]:
    with db_conn() as conn:
        cmd = conn.execute(
            "SELECT id, action FROM mdm_commands WHERE id = ? AND endpoint_id = ?",
            (cmd_id, agent["id"]),
        ).fetchone()
        if not cmd:
            raise HTTPException(status_code=404, detail="Command not found")
    activity_tracker.update(
        cmd_id,
        percent=body.percent,
        step=body.step,
        log=body.log or body.step,
    )
    return {"ok": True}


@router.post("/commands/{cmd_id}/result")
async def submit_command_result(
    cmd_id: str,
    body: CommandResultRequest,
    agent: dict[str, Any] = Depends(get_current_agent),
) -> dict[str, Any]:
    now = utcnow()
    removed_endpoint = False
    summary = str((body.result or {}).get("summary") or "").strip()
    remediation_changed = False
    software_changed = False
    with db_conn() as conn:
        cmd = conn.execute(
            "SELECT * FROM mdm_commands WHERE id = ? AND endpoint_id = ?",
            (cmd_id, agent["id"]),
        ).fetchone()
        if not cmd:
            raise HTTPException(status_code=404, detail="Command not found")
        conn.execute(
            "UPDATE mdm_commands SET status = ?, result_json = ?, completed_at = ? WHERE id = ?",
            (body.status, json.dumps(body.result), now, cmd_id),
        )
        cmd_params = {}
        try:
            cmd_params = json.loads(cmd["params_json"] or "{}")
        except Exception:
            cmd_params = {}

        # Update linked recommendation status (auto-close on verified command completion)
        rec_rows = conn.execute(
            "SELECT id, script_id FROM recommendations WHERE last_command_id = ? AND org_id = ?",
            (cmd_id, agent["org_id"]),
        ).fetchall()
        for rr in rec_rows:
            if body.status == "completed":
                conn.execute(
                    "UPDATE recommendations SET status = 'fixed', last_result_json = ?, verified_at = ?, updated_at = ? WHERE id = ?",
                    (json.dumps(body.result), now, now, rr["id"]),
                )
            else:
                conn.execute(
                    "UPDATE recommendations SET status = 'failed', last_result_json = ?, updated_at = ? WHERE id = ?",
                    (json.dumps(body.result), now, rr["id"]),
                )
            remediation_changed = True

        # Increment remediation script success counter
        if cmd["action"] == "run_remediation_script" and body.status == "completed" and cmd_params.get("script_id"):
            conn.execute(
                "UPDATE remediation_scripts SET success_count = success_count + 1, updated_at = ? WHERE id = ? AND org_id = ?",
                (now, cmd_params["script_id"], agent["org_id"]),
            )
            remediation_changed = True

        # Update Intune software deployment tracking
        if cmd["action"] in ("install_software", "uninstall_software"):
            sw_status = ("installed" if cmd["action"] == "install_software" else "uninstalled") if body.status == "completed" else "failed"
            conn.execute(
                """
                UPDATE software_deployments
                SET status = ?, output_summary = ?, result_json = ?, completed_at = ?
                WHERE command_id = ? AND org_id = ?
                """,
                (sw_status, summary[:300], json.dumps(body.result), now, cmd_id, agent["org_id"]),
            )
            software_changed = True

        # Persist Intune compliance, installed apps inventory, or OS updates into endpoint telemetry
        if body.status == "completed" and cmd["action"] in ("list_installed_software", "sync_intune_compliance", "check_os_updates"):
            ep_trow = conn.execute("SELECT telemetry_json FROM endpoints WHERE id = ?", (agent["id"],)).fetchone()
            tel_obj = {}
            try:
                tel_obj = json.loads((ep_trow["telemetry_json"] if ep_trow else "{}") or "{}")
            except Exception:
                tel_obj = {}
            if cmd["action"] == "list_installed_software":
                tel_obj["installed_apps"] = (body.result or {}).get("apps", [])
                tel_obj["installed_apps_at"] = now
            elif cmd["action"] == "sync_intune_compliance":
                tel_obj["intune_compliance"] = body.result
                tel_obj["intune_compliance_at"] = now
            elif cmd["action"] == "check_os_updates":
                tel_obj["os_updates"] = body.result
                tel_obj["os_updates_at"] = now
            conn.execute("UPDATE endpoints SET telemetry_json = ? WHERE id = ?", (json.dumps(tel_obj), agent["id"]))
            software_changed = True

        # Write persistent unified system log
        log_cat = (
            "remediation" if cmd["action"] == "run_remediation_script" or remediation_changed
            else ("software" if cmd["action"] in ("install_software", "uninstall_software") else ("intune" if cmd["action"] in ("list_installed_software", "sync_intune_compliance", "check_os_updates", "install_os_updates") else "mdm"))
        )
        write_system_log(
            agent["org_id"],
            log_cat,
            "info" if body.status == "completed" else "error",
            agent["hostname"],
            summary or f"MDM '{cmd['action']}' {body.status} on {agent['hostname']}",
            endpoint_id=agent["id"],
            hostname=agent["hostname"],
            details={"command_id": cmd_id, "action": cmd["action"], "status": body.status},
            conn=conn,
        )
        if body.status == "completed":
            if cmd["action"] == "isolate_host":
                conn.execute("UPDATE endpoints SET status = 'isolated' WHERE id = ?", (agent["id"],))
            elif cmd["action"] == "unisolate_host":
                conn.execute("UPDATE endpoints SET status = 'online' WHERE id = ?", (agent["id"],))
            elif cmd["action"] == "self_uninstall":
                from server.api.soc_routes import detach_and_delete_endpoint

                detach_and_delete_endpoint(conn, agent["org_id"], agent["id"])
                write_audit(
                    conn,
                    agent["org_id"],
                    f"agent:{agent['id']}",
                    "mdm:self_uninstall_completed",
                    agent["id"],
                    {"hostname": agent["hostname"], "result": body.result},
                )
                removed_endpoint = True
            elif cmd["action"] == "quarantine_file" and isinstance(body.result.get("vault"), dict):
                v = body.result["vault"]
                conn.execute(
                    """
                    INSERT INTO quarantine_items (
                        id, org_id, endpoint_id, original_path, vault_id, sha256,
                        size_bytes, status, quarantined_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'quarantined', ?)
                    """,
                    (
                        new_id("qi"),
                        agent["org_id"],
                        agent["id"],
                        v.get("original_path", ""),
                        v.get("vault_id", ""),
                        v.get("sha256", ""),
                        int(v.get("size_bytes", 0)),
                        now,
                    ),
                )
    if removed_endpoint:
        ws_manager.publish_sync(
            agent["org_id"],
            "endpoint_removed",
            {"id": agent["id"], "hostname": agent["hostname"], "reason": "self_uninstall"},
        )
    if remediation_changed:
        ws_manager.publish_sync(agent["org_id"], "remediation_updated", {"command_id": cmd_id, "status": body.status})
    if software_changed:
        ws_manager.publish_sync(agent["org_id"], "software_deployment_updated", {"command_id": cmd_id, "status": body.status})
    ws_manager.publish_sync(
        agent["org_id"],
        "command_result",
        {"id": cmd_id, "endpoint_id": agent["id"], "action": cmd["action"], "status": body.status, "result": body.result},
    )
    activity_tracker.finish(
        cmd_id,
        status="completed" if body.status == "completed" else "failed",
        step=summary or f"{agent['hostname']} finished '{cmd['action']}' ({body.status})",
    )
    return {"ok": True, "endpoint_removed": removed_endpoint}
