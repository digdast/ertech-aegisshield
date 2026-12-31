"""Private Network Relay Sensor routes for NAT-traversing multi-tenant cross-VLAN scanning & IDS."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from server.activity import activity_tracker
from server.auth import (
    client_ip,
    enforce_org_quota,
    enforce_rate_limit,
    generate_token,
    get_current_relay,
    get_current_user,
    hash_token,
    require_role,
)
from server.database import db_conn, new_id, row_to_dict, utcnow, write_audit
from server.scanners.ids_engine import ids_engine
from server.ws_manager import ws_manager

router = APIRouter(tags=["relay"])


class RelayEnrollRequest(BaseModel):
    enrollment_token: str = Field(min_length=8, max_length=200)
    name: str = Field(default="", max_length=100)
    site_name: str = Field(default="Default Site", max_length=100)
    hostname: str = Field(min_length=1, max_length=128)
    os_type: str = Field(default="linux", max_length=40)
    ip_address: str = Field(default="", max_length=64)
    version: str = Field(default="2.0.0", max_length=32)
    reachable_cidrs: list[str] = Field(default_factory=list)
    capabilities: dict[str, Any] = Field(default_factory=dict)


class RelayHeartbeatRequest(BaseModel):
    hostname: str = Field(default="", max_length=128)
    ip_address: str = Field(default="", max_length=64)
    version: str = Field(default="2.0.0", max_length=32)
    reachable_cidrs: list[str] = Field(default_factory=list)
    capabilities: dict[str, Any] = Field(default_factory=dict)


class RelayIDSPushRequest(BaseModel):
    suricata_events: list[dict[str, Any]] = Field(default_factory=list)
    arp_entries: list[dict[str, str]] = Field(default_factory=list)
    vlan_id: str | None = None


@router.post("/api/relay/enroll", status_code=201, dependencies=[Depends(enforce_rate_limit("relay_enroll", 20, 60))])
async def enroll_relay(body: RelayEnrollRequest, request: Request) -> dict[str, Any]:
    tok_hash = hash_token(body.enrollment_token.strip())
    now = utcnow()
    with db_conn() as conn:
        tok = conn.execute("SELECT * FROM enrollment_tokens WHERE token_hash = ?", (tok_hash,)).fetchone()
        if not tok:
            raise HTTPException(status_code=401, detail="Invalid enrollment token")
        if tok["revoked"]:
            raise HTTPException(status_code=403, detail="Enrollment token has been revoked")
        if tok["uses"] >= tok["max_uses"]:
            raise HTTPException(status_code=403, detail="Enrollment token usage limit reached")
        try:
            exp = datetime.fromisoformat(tok["expires_at"])
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < datetime.now(timezone.utc):
                raise HTTPException(status_code=403, detail="Enrollment token expired")
        except ValueError:
            raise HTTPException(status_code=403, detail="Enrollment token invalid expiry")

        org_id = tok["org_id"]
        enforce_org_quota(conn, org_id, "relays")

        relay_id = new_id("rly")
        relay_secret = f"rsec_{generate_token(32)}"
        hmac_key = generate_token(32)
        ip_addr = body.ip_address or client_ip(request)
        display_name = body.name.strip() or f"{body.site_name} ({body.hostname})"

        conn.execute("UPDATE enrollment_tokens SET uses = uses + 1 WHERE id = ?", (tok["id"],))
        conn.execute(
            """
            INSERT INTO relay_sensors (
                id, org_id, name, site_name, hostname, os_type, ip_address, version,
                relay_secret_hash, hmac_key_enc, reachable_cidrs_json, capabilities_json,
                status, last_seen, enrolled_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, ?)
            """,
            (
                relay_id,
                org_id,
                display_name[:100],
                body.site_name[:100],
                body.hostname[:128],
                body.os_type.lower()[:40],
                ip_addr[:64],
                body.version[:32],
                hash_token(relay_secret),
                hmac_key,
                json.dumps(body.reachable_cidrs[:32]),
                json.dumps(body.capabilities),
                now,
                now,
            ),
        )
        write_audit(
            conn,
            org_id,
            f"relay:{relay_id}",
            "relay_enrolled",
            relay_id,
            {"site": body.site_name, "hostname": body.hostname, "cidrs": body.reachable_cidrs[:8]},
            ip_addr,
        )

    ws_manager.publish_sync(
        org_id,
        "relay_enrolled",
        {"id": relay_id, "name": display_name, "site_name": body.site_name, "hostname": body.hostname},
    )
    return {
        "relay_id": relay_id,
        "relay_secret": relay_secret,
        "hmac_key": hmac_key,
        "org_id": org_id,
    }


@router.post("/api/relay/heartbeat")
async def relay_heartbeat(
    body: RelayHeartbeatRequest,
    request: Request,
    relay: dict[str, Any] = Depends(get_current_relay),
) -> dict[str, Any]:
    now = utcnow()
    ip_addr = body.ip_address or relay.get("ip_address") or client_ip(request)
    with db_conn() as conn:
        conn.execute(
            """
            UPDATE relay_sensors
            SET hostname = COALESCE(NULLIF(?, ''), hostname),
                ip_address = ?,
                version = ?,
                reachable_cidrs_json = ?,
                capabilities_json = ?,
                status = 'online',
                last_seen = ?
            WHERE id = ?
            """,
            (
                body.hostname[:128],
                ip_addr[:64],
                body.version[:32],
                json.dumps(body.reachable_cidrs[:32]),
                json.dumps(body.capabilities),
                now,
                relay["id"],
            ),
        )
    ws_manager.publish_sync(
        relay["org_id"],
        "relay_heartbeat",
        {"id": relay["id"], "site_name": relay["site_name"], "status": "online", "last_seen": now},
    )
    return {"ok": True, "status": "online"}


@router.get("/api/relay/jobs/poll")
async def poll_relay_jobs(relay: dict[str, Any] = Depends(get_current_relay)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM relay_jobs
            WHERE relay_id = ? AND status = 'pending'
            ORDER BY created_at ASC
            LIMIT 5
            """,
            (relay["id"],),
        ).fetchall()
        jobs = []
        for r in rows:
            d = row_to_dict(r)
            if d:
                conn.execute("UPDATE relay_jobs SET status = 'dispatched' WHERE id = ?", (d["id"],))
                activity_tracker.update(d["id"], percent=50, step=f"Dispatched to Relay {relay['site_name']} — scanning LAN...", log=f"Relay {relay['site_name']} picked up {d['job_type']} job")
                jobs.append(d)
    return {"jobs": jobs}


@router.post("/api/relay/jobs/{job_id}/result")
async def submit_relay_job_result(
    job_id: str,
    request: Request,
    relay: dict[str, Any] = Depends(get_current_relay),
) -> dict[str, Any]:
    raw_body = await request.body()
    # Verify HMAC-SHA256 payload integrity
    sig_hdr = request.headers.get("X-Aegis-HMAC", "").strip().lower()
    expected_key = (relay.get("hmac_key_enc") or "").encode("utf-8")
    if expected_key:
        expected_sig = hmac.new(expected_key, raw_body, hashlib.sha256).hexdigest()
        if not sig_hdr or not hmac.compare_digest(sig_hdr, expected_sig):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-Aegis-HMAC payload signature",
            )
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    now = utcnow()
    org_id = relay["org_id"]
    hosts = payload.get("hosts") or []
    cross_findings = payload.get("cross_vlan_findings") or []
    job_status = "completed" if payload.get("ok", True) else "failed"

    with db_conn() as conn:
        job = conn.execute(
            "SELECT * FROM relay_jobs WHERE id = ? AND relay_id = ? AND org_id = ?",
            (job_id, relay["id"], org_id),
        ).fetchone()
        if not job:
            raise HTTPException(status_code=404, detail="Relay job not found")

        managed_eps = {
            r["ip_address"]: r["id"]
            for r in conn.execute(
                "SELECT id, ip_address FROM endpoints WHERE org_id = ? AND ip_address IS NOT NULL",
                (org_id,),
            ).fetchall()
        }

        open_ports_total = 0
        risks_total = 0
        for h in hosts[:500]:
            ip_s = str(h.get("ip_address", "")).strip()
            if not ip_s:
                continue
            open_p = h.get("open_ports") or []
            risks = h.get("risk_findings") or []
            open_ports_total += len(open_p)
            risks_total += len(risks)
            managed_id = managed_eps.get(ip_s)
            is_rogue = 0 if managed_id or ip_s == "127.0.0.1" else int(h.get("is_rogue", 1))
            conn.execute(
                """
                INSERT INTO network_hosts (
                    id, org_id, vlan_id, ip_address, mac_address, vendor, hostname,
                    os_guess, open_ports_json, banners_json, tls_findings_json,
                    risk_findings_json, risk_score, is_rogue, managed_endpoint_id,
                    first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(org_id, ip_address) DO UPDATE SET
                    vlan_id=excluded.vlan_id,
                    mac_address=CASE WHEN excluded.mac_address != '' THEN excluded.mac_address ELSE network_hosts.mac_address END,
                    vendor=CASE WHEN excluded.vendor != 'Unknown' THEN excluded.vendor ELSE network_hosts.vendor END,
                    hostname=CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE network_hosts.hostname END,
                    open_ports_json=excluded.open_ports_json,
                    banners_json=excluded.banners_json,
                    tls_findings_json=excluded.tls_findings_json,
                    risk_findings_json=excluded.risk_findings_json,
                    risk_score=excluded.risk_score,
                    is_rogue=excluded.is_rogue,
                    managed_endpoint_id=excluded.managed_endpoint_id,
                    last_seen=excluded.last_seen
                """,
                (
                    new_id("host"),
                    org_id,
                    str(h.get("vlan_id") or ""),
                    ip_s,
                    str(h.get("mac_address") or ""),
                    str(h.get("vendor") or "Unknown"),
                    str(h.get("hostname") or "")[:128],
                    str(h.get("os_guess") or "Unknown"),
                    json.dumps(open_p),
                    json.dumps(h.get("banners") or {}),
                    json.dumps(h.get("tls_findings") or []),
                    json.dumps(risks),
                    int(h.get("risk_score") or 0),
                    is_rogue,
                    managed_id,
                    now,
                    now,
                ),
            )

        for vid in payload.get("scanned_vlan_ids") or []:
            conn.execute("UPDATE vlans SET last_scanned = ? WHERE id = ? AND org_id = ?", (now, vid, org_id))

        conn.execute(
            "UPDATE relay_jobs SET status = ?, result_json = ?, completed_at = ? WHERE id = ?",
            (
                job_status,
                json.dumps({"hosts_found": len(hosts), "open_ports_found": open_ports_total, "risks_found": risks_total}),
                now,
                job_id,
            ),
        )
        if job["scan_id"]:
            conn.execute(
                """
                UPDATE vlan_scans
                SET status = ?, hosts_found = ?, open_ports_found = ?, risks_found = ?,
                    cross_vlan_findings_json = ?, completed_at = ?
                WHERE id = ? AND org_id = ?
                """,
                (
                    job_status,
                    len(hosts),
                    open_ports_total,
                    risks_total,
                    json.dumps(cross_findings),
                    now,
                    job["scan_id"],
                    org_id,
                ),
            )

    ws_manager.publish_sync(
        org_id,
        "vlan_scan_completed",
        {
            "scan_id": job["scan_id"],
            "relay_id": relay["id"],
            "status": job_status,
            "hosts_found": len(hosts),
            "open_ports_found": open_ports_total,
            "risks_found": risks_total,
        },
    )
    activity_tracker.finish(
        job_id,
        status=job_status,
        step=f"HMAC verified — {len(hosts)} host(s), {open_ports_total} open port(s), {risks_total} risk(s)",
        log=f"Relay {relay['site_name']} returned HMAC-SHA256 verified results ({len(hosts)} hosts)",
    )
    return {"ok": True, "hosts_ingested": len(hosts), "open_ports_found": open_ports_total}


@router.post("/api/relay/ids/push")
async def push_relay_ids(
    body: RelayIDSPushRequest,
    relay: dict[str, Any] = Depends(get_current_relay),
) -> dict[str, Any]:
    org_id = relay["org_id"]
    created = 0
    if body.suricata_events:
        created += len(ids_engine.ingest_suricata_eve(org_id, body.suricata_events[:100]))
    if body.arp_entries:
        created += len(ids_engine.ingest_arp_entries(org_id, body.arp_entries[:100], vlan_id=body.vlan_id))
    return {"ok": True, "alerts_created": created}


@router.get("/api/relays")
async def list_relays(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM relay_sensors WHERE org_id = ? ORDER BY last_seen DESC",
            (user["org_id"],),
        ).fetchall()
        job_counts = {
            r["relay_id"]: r["c"]
            for r in conn.execute(
                "SELECT relay_id, COUNT(*) AS c FROM relay_jobs WHERE org_id = ? GROUP BY relay_id",
                (user["org_id"],),
            ).fetchall()
        }
    relays = []
    for r in rows:
        d = row_to_dict(r)
        if d:
            d.pop("relay_secret_hash", None)
            d.pop("hmac_key_enc", None)
            d["jobs_total"] = job_counts.get(d["id"], 0)
            relays.append(d)
    return {"relays": relays}


@router.delete("/api/relays/{relay_id}")
async def delete_relay(
    relay_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute("DELETE FROM relay_sensors WHERE id = ? AND org_id = ?", (relay_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Relay sensor not found")
        write_audit(conn, user["org_id"], user["email"], "relay_revoked", relay_id, {}, client_ip(request))
    return {"ok": True}
