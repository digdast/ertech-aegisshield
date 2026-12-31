"""Commercial SaaS routes: Plans, Usage/Quotas, Scoped API Keys, and HMAC Webhooks."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from server import config
from server.auth import (
    client_ip,
    enforce_org_quota,
    generate_token,
    get_current_user,
    hash_token,
    require_role,
)
from server.database import db_conn, get_org_plan_limits, new_id, row_to_dict, utcnow, write_audit

router = APIRouter(prefix="/api", tags=["saas"])


class PlanUpdateRequest(BaseModel):
    plan: str = Field(pattern="^(free|pro|enterprise|self_hosted)$")


class APIKeyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    scopes: list[str] = Field(default_factory=lambda: ["read", "write"])


class WebhookCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    url: str = Field(min_length=8, max_length=300)
    events: list[str] = Field(default_factory=lambda: ["threat_detected", "ids_alert"])


def validate_webhook_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("https", "http"):
        raise ValueError("Webhook URL must use https:// (or http:// when private webhooks allowed)")
    if parsed.scheme == "http" and not config.WEBHOOK_ALLOW_PRIVATE:
        raise ValueError("Webhook URL must use HTTPS")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Webhook URL missing hostname")
    if host in ("localhost", "metadata.google.internal") and not config.WEBHOOK_ALLOW_PRIVATE:
        raise ValueError("Webhook URL cannot target localhost or cloud metadata hosts")

    # Block private, loopback, and link-local (169.254.169.254) IPs to prevent SSRF
    if not config.WEBHOOK_ALLOW_PRIVATE:
        try:
            addr = ipaddress.ip_address(host)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                raise ValueError("Webhook URL cannot target private, loopback, or link-local IP addresses")
        except ValueError as exc:
            if "cannot target" in str(exc):
                raise
            try:
                resolved = socket.getaddrinfo(host, None)[0][4][0]
                addr = ipaddress.ip_address(resolved)
                if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                    raise ValueError("Webhook hostname resolves to a blocked private/internal IP address")
            except OSError:
                pass
    return url.strip()


def sign_webhook_payload(secret: str, payload_bytes: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def dispatch_org_webhooks(org_id: str, event_type: str, payload: dict[str, Any]) -> int:
    """Send HMAC-SHA256 signed webhook notifications for matching org webhooks."""
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM webhooks WHERE org_id = ? AND enabled = 1",
            (org_id,),
        ).fetchall()
    sent = 0
    body = json.dumps({"event": event_type, "org_id": org_id, "data": payload, "timestamp": utcnow()}).encode("utf-8")
    for r in rows:
        try:
            events = json.loads(r["events_json"])
        except Exception:
            events = []
        if event_type not in events and "all" not in events:
            continue
        sig = sign_webhook_payload(r["secret"], body)
        status_label = "failed"
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post(
                    r["url"],
                    content=body,
                    headers={"Content-Type": "application/json", "X-Aegis-Signature": sig, "X-Aegis-Event": event_type},
                )
                status_label = f"HTTP {resp.status_code}"
                if resp.status_code < 400:
                    sent += 1
        except Exception as exc:
            status_label = f"ERR: {str(exc)[:60]}"
        with db_conn() as conn:
            conn.execute(
                "UPDATE webhooks SET last_status = ?, last_triggered = ? WHERE id = ?",
                (status_label, utcnow(), r["id"]),
            )
    return sent


@router.get("/plans")
async def list_plans() -> dict[str, Any]:
    return {
        "mode": config.AEGIS_MODE,
        "version": config.APP_VERSION,
        "plans": config.PLAN_TIERS,
    }


@router.get("/org/usage")
async def get_org_usage(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    org_id = user["org_id"]
    with db_conn() as conn:
        plan_key, limits = get_org_plan_limits(conn, org_id)
        endpoints_c = conn.execute("SELECT COUNT(*) AS c FROM endpoints WHERE org_id = ?", (org_id,)).fetchone()["c"]
        relays_c = conn.execute("SELECT COUNT(*) AS c FROM relay_sensors WHERE org_id = ?", (org_id,)).fetchone()["c"]
        vlans_c = conn.execute("SELECT COUNT(*) AS c FROM vlans WHERE org_id = ?", (org_id,)).fetchone()["c"]
        users_c = conn.execute("SELECT COUNT(*) AS c FROM users WHERE org_id = ?", (org_id,)).fetchone()["c"]
        keys_c = conn.execute("SELECT COUNT(*) AS c FROM api_keys WHERE org_id = ? AND revoked = 0", (org_id,)).fetchone()["c"]
        tokens_c = conn.execute("SELECT COUNT(*) AS c FROM enrollment_tokens WHERE org_id = ?", (org_id,)).fetchone()["c"]
        scans_c = conn.execute("SELECT COUNT(*) AS c FROM vlan_scans WHERE org_id = ?", (org_id,)).fetchone()["c"]
    return {
        "org_id": org_id,
        "plan": plan_key,
        "limits": limits,
        "usage": {
            "endpoints": endpoints_c,
            "relays": relays_c,
            "vlans": vlans_c,
            "users": users_c,
            "api_keys": keys_c,
        },
        "onboarding": {
            "has_token": tokens_c > 0,
            "has_endpoint_or_relay": (endpoints_c + relays_c) > 0,
            "has_scan": scans_c > 0,
        },
    }


@router.post("/org/plan")
async def change_org_plan(
    body: PlanUpdateRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    with db_conn() as conn:
        conn.execute("UPDATE organizations SET plan = ? WHERE id = ?", (body.plan, user["org_id"]))
        write_audit(conn, user["org_id"], user["email"], "plan_changed", user["org_id"], {"plan": body.plan}, client_ip(request))
    return {"ok": True, "plan": body.plan, "limits": config.PLAN_TIERS[body.plan]}


@router.get("/org/api-keys")
async def list_api_keys(user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, key_prefix, scopes_json, created_by, last_used_at, revoked, created_at FROM api_keys WHERE org_id = ? ORDER BY created_at DESC",
            (user["org_id"],),
        ).fetchall()
    return {"api_keys": [row_to_dict(r) for r in rows]}


@router.post("/org/api-keys", status_code=201)
async def create_api_key(
    body: APIKeyCreateRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    clean_scopes = [s for s in body.scopes if s in ("read", "write", "admin")] or ["read"]
    raw_key = f"aegisk_{generate_token(28)}"
    key_id = new_id("key")
    with db_conn() as conn:
        enforce_org_quota(conn, user["org_id"], "api_keys")
        conn.execute(
            """
            INSERT INTO api_keys (id, org_id, name, key_prefix, key_hash, scopes_json, created_by, revoked, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (key_id, user["org_id"], body.name.strip(), raw_key[:14], hash_token(raw_key), json.dumps(clean_scopes), user["email"], utcnow()),
        )
        write_audit(conn, user["org_id"], user["email"], "api_key_created", key_id, {"name": body.name, "scopes": clean_scopes}, client_ip(request))
    return {"id": key_id, "name": body.name.strip(), "api_key": raw_key, "scopes": clean_scopes}


@router.post("/org/api-keys/{key_id}/revoke")
async def revoke_api_key(
    key_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute("UPDATE api_keys SET revoked = 1 WHERE id = ? AND org_id = ?", (key_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="API key not found")
        write_audit(conn, user["org_id"], user["email"], "api_key_revoked", key_id, {}, client_ip(request))
    return {"ok": True}


@router.get("/org/webhooks")
async def list_webhooks(user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, url, events_json, enabled, last_status, last_triggered, created_at FROM webhooks WHERE org_id = ? ORDER BY created_at DESC",
            (user["org_id"],),
        ).fetchall()
    return {"webhooks": [row_to_dict(r) for r in rows]}


@router.post("/org/webhooks", status_code=201)
async def create_webhook(
    body: WebhookCreateRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    try:
        clean_url = validate_webhook_url(body.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    allowed_events = {"threat_detected", "ids_alert", "endpoint_enrolled", "vlan_scan_completed", "all"}
    events = [e for e in body.events if e in allowed_events] or ["threat_detected", "ids_alert"]
    wh_id = new_id("wh")
    secret = f"whsec_{generate_token(24)}"
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO webhooks (id, org_id, name, url, secret, events_json, enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (wh_id, user["org_id"], body.name.strip(), clean_url, secret, json.dumps(events), utcnow()),
        )
        write_audit(conn, user["org_id"], user["email"], "webhook_created", wh_id, {"url": clean_url}, client_ip(request))
    return {"id": wh_id, "name": body.name.strip(), "url": clean_url, "secret": secret, "events": events}


@router.delete("/org/webhooks/{wh_id}")
async def delete_webhook(
    wh_id: str,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute("DELETE FROM webhooks WHERE id = ? AND org_id = ?", (wh_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Webhook not found")
    return {"ok": True}
