"""AegisWebShield API routes: malicious site blocking, safe unblocking, feeds, and DNS sync."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from server.activity import activity_tracker
from server.auth import client_ip, get_current_user, require_role
from server.database import db_conn, new_id, utcnow, write_audit
from server.scanners.dns_connectors import (
    push_domain_action_to_org_dns,
    push_domain_to_connector,
    sync_blocklist_url_to_connector,
    test_connector,
)
from server.scanners.web_shield import (
    is_protected_domain,
    normalize_domain,
    render_org_blocklist,
    scrape_malicious_websites,
)

router = APIRouter(tags=["webshield"])


class DomainActionRequest(BaseModel):
    domain: str = Field(min_length=2, max_length=300)
    category: str = Field(default="malware", max_length=40)
    reason: str = Field(default="", max_length=240)
    sync_dns: bool = True


class DomainCheckRequest(BaseModel):
    domain: str = Field(min_length=2, max_length=300)


class FeedCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    url: str = Field(min_length=8, max_length=300)
    category: str = Field(default="malware", max_length=40)
    fmt: str = Field(default="domains", pattern="^(domains|hosts|adblock|urls)$")


class ScrapeRequest(BaseModel):
    feed_ids: list[str] = Field(default_factory=list)
    max_per_feed: int = Field(default=400, ge=25, le=2000)


class DNSConnectorCreate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    provider: str = Field(pattern="^(pihole_v6|technitium|adguard_home|nextdns|aegisdns)$")
    url: str = Field(min_length=7, max_length=260)
    auth_user: str = Field(default="", max_length=100)
    auth_secret: str = Field(default="", max_length=240)
    auto_sync: bool = True
    enabled: bool = True


class DNSConnectorUpdate(BaseModel):
    auth_secret: str | None = None
    auth_user: str | None = None
    enabled: bool | None = None
    auto_sync: bool | None = None


def _base_url(request: Request) -> str:
    from server import config

    return config.PUBLIC_URL or str(request.base_url).rstrip("/")


# ---------- Public Subscribable Blocklist Feeds (Pi-hole / Technitium / AdGuard / RPZ) ----------
@router.get("/feeds/{org_slug}/blocklist.txt", response_class=PlainTextResponse)
async def public_feed_domains(org_slug: str) -> PlainTextResponse:
    body, _ = render_org_blocklist(org_slug, "domains")
    if body is None:
        raise HTTPException(status_code=404, detail="Organization feed not found")
    return PlainTextResponse(body)


@router.get("/feeds/{org_slug}/hosts.txt", response_class=PlainTextResponse)
async def public_feed_hosts(org_slug: str) -> PlainTextResponse:
    body, _ = render_org_blocklist(org_slug, "hosts")
    if body is None:
        raise HTTPException(status_code=404, detail="Organization feed not found")
    return PlainTextResponse(body)


@router.get("/feeds/{org_slug}/adblock.txt", response_class=PlainTextResponse)
async def public_feed_adblock(org_slug: str) -> PlainTextResponse:
    body, _ = render_org_blocklist(org_slug, "adblock")
    if body is None:
        raise HTTPException(status_code=404, detail="Organization feed not found")
    return PlainTextResponse(body)


@router.get("/feeds/{org_slug}/rpz.zone", response_class=PlainTextResponse)
async def public_feed_rpz(org_slug: str) -> PlainTextResponse:
    body, _ = render_org_blocklist(org_slug, "rpz")
    if body is None:
        raise HTTPException(status_code=404, detail="Organization feed not found")
    return PlainTextResponse(body)


# ---------- Status & Domain Check / Block / Safe Unblock ----------
@router.get("/api/webshield/status")
async def webshield_status(request: Request, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    org_id = user["org_id"]
    slug = user["org_slug"]
    base = _base_url(request)
    with db_conn() as conn:
        blocked = conn.execute("SELECT COUNT(*) AS c FROM web_domains WHERE org_id = ? AND status = 'blocked'", (org_id,)).fetchone()["c"]
        allowed = conn.execute("SELECT COUNT(*) AS c FROM web_domains WHERE org_id = ? AND status = 'allowed'", (org_id,)).fetchone()["c"]
        feeds_c = conn.execute("SELECT COUNT(*) AS c FROM web_blocklist_feeds WHERE org_id = ? AND enabled = 1", (org_id,)).fetchone()["c"]
        dns_c = conn.execute("SELECT COUNT(*) AS c FROM dns_connectors WHERE org_id = ?", (org_id,)).fetchone()["c"]
        dns_en = conn.execute("SELECT COUNT(*) AS c FROM dns_connectors WHERE org_id = ? AND enabled = 1", (org_id,)).fetchone()["c"]
    return {
        "blocked_domains": blocked,
        "safe_allowed_domains": allowed,
        "active_feeds": feeds_c,
        "dns_connectors_total": dns_c,
        "dns_connectors_enabled": dns_en,
        "feed_urls": {
            "domains": f"{base}/feeds/{slug}/blocklist.txt",
            "hosts": f"{base}/feeds/{slug}/hosts.txt",
            "adblock": f"{base}/feeds/{slug}/adblock.txt",
            "rpz": f"{base}/feeds/{slug}/rpz.zone",
        },
    }


@router.get("/api/webshield/domains")
async def list_domains(
    q: str = "",
    status: str = "",
    category: str = "",
    limit: int = Query(default=100, ge=1, le=500),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    sql = "SELECT * FROM web_domains WHERE org_id = ?"
    params: list[Any] = [user["org_id"]]
    if status in ("blocked", "allowed"):
        sql += " AND status = ?"
        params.append(status)
    if category:
        sql += " AND category = ?"
        params.append(category)
    if q.strip():
        sql += " AND domain LIKE ?"
        params.append(f"%{q.strip().lower()}%")
    sql += " ORDER BY updated_at DESC LIMIT ?"
    params.append(limit)
    with db_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    return {"domains": [dict(r) for r in rows]}


@router.post("/api/webshield/check")
async def check_domain(body: DomainCheckRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    dom = normalize_domain(body.domain)
    if not dom:
        raise HTTPException(status_code=400, detail="Enter a valid domain or URL")
    if is_protected_domain(dom):
        return {"domain": dom, "status": "protected_safe", "reason": "Core protected safe domain (never auto-blocked)"}
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM web_domains WHERE org_id = ? AND domain = ?", (user["org_id"], dom)).fetchone()
    if not row:
        return {"domain": dom, "status": "not_listed", "reason": "Not on your org blocklist or safe override list"}
    return dict(row)


@router.post("/api/webshield/domains/block", status_code=201)
async def block_domain(
    body: DomainActionRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    dom = normalize_domain(body.domain)
    if not dom:
        raise HTTPException(status_code=400, detail="Enter a valid domain or URL")
    if is_protected_domain(dom):
        raise HTTPException(status_code=400, detail=f"Refusing to block protected safe domain '{dom}'")
    now = utcnow()
    aid = activity_tracker.start(user["org_id"], "patch", f"Web Shield: Block {dom}", step=f"Adding {dom} to blocklist...")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO web_domains (id, org_id, domain, status, category, source, reason, hits, created_at, updated_at)
            VALUES (?, ?, ?, 'blocked', ?, 'manual', ?, 0, ?, ?)
            ON CONFLICT(org_id, domain) DO UPDATE SET
                status='blocked', category=excluded.category, source='manual',
                reason=excluded.reason, unblocked_by=NULL, unblocked_reason=NULL, updated_at=excluded.updated_at
            """,
            (new_id("dom"), user["org_id"], dom, body.category, body.reason or "Manual SOC block", now, now),
        )
        write_audit(conn, user["org_id"], user["email"], "web_domain_blocked", dom, {"category": body.category}, client_ip(request))
    dns_results = []
    if body.sync_dns:
        dns_results = await asyncio.to_thread(push_domain_action_to_org_dns, user["org_id"], "block", dom)
    activity_tracker.finish(aid, status="completed", step=f"Blocked {dom} (synced to {len(dns_results)} DNS server(s))")
    return {"ok": True, "domain": dom, "status": "blocked", "dns_sync": dns_results}


@router.post("/api/webshield/domains/unblock")
async def unblock_domain(
    body: DomainActionRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    """Mark a website SAFE (status='allowed') — immune from future scrapes + pushed to Pi-hole/DNS allowlist."""
    dom = normalize_domain(body.domain)
    if not dom:
        raise HTTPException(status_code=400, detail="Enter a valid domain or URL")
    now = utcnow()
    reason = body.reason.strip() or "Verified safe by user"
    aid = activity_tracker.start(user["org_id"], "patch", f"Web Shield: Unblock {dom} (Mark Safe)", step=f"Adding safe override for {dom}...")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO web_domains (
                id, org_id, domain, status, category, source, reason,
                unblocked_by, unblocked_reason, created_at, updated_at
            ) VALUES (?, ?, ?, 'allowed', 'safe_override', 'user_allow', ?, ?, ?, ?, ?)
            ON CONFLICT(org_id, domain) DO UPDATE SET
                status='allowed', unblocked_by=excluded.unblocked_by,
                unblocked_reason=excluded.unblocked_reason, updated_at=excluded.updated_at
            """,
            (new_id("dom"), user["org_id"], dom, reason, user["email"], reason, now, now),
        )
        write_audit(conn, user["org_id"], user["email"], "web_domain_unblocked", dom, {"reason": reason}, client_ip(request))
    dns_results = []
    if body.sync_dns:
        dns_results = await asyncio.to_thread(push_domain_action_to_org_dns, user["org_id"], "unblock", dom)
    activity_tracker.finish(aid, status="completed", step=f"Unblocked {dom} (immune to future scrapes, pushed to {len(dns_results)} DNS server(s))")
    return {"ok": True, "domain": dom, "status": "allowed", "dns_sync": dns_results}


@router.delete("/api/webshield/domains/{domain_id}")
async def delete_domain(domain_id: str, user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute("DELETE FROM web_domains WHERE id = ? AND org_id = ?", (domain_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Domain not found")
    return {"ok": True}


# ---------- Feeds & Live Scraping ----------
@router.get("/api/webshield/feeds")
async def list_feeds(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute("SELECT * FROM web_blocklist_feeds WHERE org_id = ? ORDER BY name ASC", (user["org_id"],)).fetchall()
    return {"feeds": [dict(r) for r in rows]}


@router.post("/api/webshield/feeds", status_code=201)
async def create_feed(body: FeedCreateRequest, user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, Any]:
    if not body.url.startswith(("https://", "http://")):
        raise HTTPException(status_code=400, detail="Feed URL must start with https:// or http://")
    fid = new_id("wfd")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO web_blocklist_feeds (id, org_id, name, url, category, fmt, enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (fid, user["org_id"], body.name.strip(), body.url.strip(), body.category, body.fmt, utcnow()),
        )
    return {"id": fid, "name": body.name.strip(), "url": body.url.strip()}


@router.delete("/api/webshield/feeds/{feed_id}")
async def delete_feed(feed_id: str, user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute("DELETE FROM web_blocklist_feeds WHERE id = ? AND org_id = ?", (feed_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Feed not found")
    return {"ok": True}


@router.post("/api/webshield/scrape")
async def trigger_web_scrape(body: ScrapeRequest, user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst"))) -> dict[str, Any]:
    return await asyncio.to_thread(scrape_malicious_websites, user["org_id"], body.feed_ids or None, body.max_per_feed)


# ---------- DNS Connectors (Pi-hole v6, Technitium, AdGuard Home, NextDNS, AegisDNS) ----------
@router.get("/api/webshield/dns")
async def list_dns_connectors(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT id, name, provider, url, auth_user, enabled, auto_sync, last_sync_at, last_status, created_at, (CASE WHEN COALESCE(auth_secret, '') != '' THEN 1 ELSE 0 END) AS has_secret FROM dns_connectors WHERE org_id = ? ORDER BY created_at ASC",
            (user["org_id"],),
        ).fetchall()
    return {"connectors": [dict(r) for r in rows]}


@router.post("/api/webshield/dns", status_code=201)
async def create_dns_connector(body: DNSConnectorCreate, user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, Any]:
    cid = new_id("dns")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO dns_connectors (id, org_id, name, provider, url, auth_user, auth_secret, enabled, auto_sync, last_status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'configured', ?)
            """,
            (cid, user["org_id"], body.name.strip(), body.provider, body.url.rstrip("/"), body.auth_user, body.auth_secret, int(body.enabled), int(body.auto_sync), utcnow()),
        )
    return {"id": cid, "name": body.name.strip(), "provider": body.provider}


@router.patch("/api/webshield/dns/{conn_id}")
async def update_dns_connector(conn_id: str, body: DNSConnectorUpdate, user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, bool]:
    with db_conn() as conn:
        row = conn.execute("SELECT id FROM dns_connectors WHERE id = ? AND org_id = ?", (conn_id, user["org_id"])).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="DNS connector not found")
        if body.auth_secret is not None:
            conn.execute("UPDATE dns_connectors SET auth_secret = ?, enabled = 1, last_status = 'configured' WHERE id = ?", (body.auth_secret, conn_id))
        if body.auth_user is not None:
            conn.execute("UPDATE dns_connectors SET auth_user = ? WHERE id = ?", (body.auth_user, conn_id))
        if body.enabled is not None:
            conn.execute("UPDATE dns_connectors SET enabled = ? WHERE id = ?", (int(body.enabled), conn_id))
        if body.auto_sync is not None:
            conn.execute("UPDATE dns_connectors SET auto_sync = ? WHERE id = ?", (int(body.auto_sync), conn_id))
    return {"ok": True}


@router.delete("/api/webshield/dns/{conn_id}")
async def delete_dns_connector(conn_id: str, user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute("DELETE FROM dns_connectors WHERE id = ? AND org_id = ?", (conn_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="DNS connector not found")
    return {"ok": True}


@router.post("/api/webshield/dns/{conn_id}/test")
async def test_dns_connector_route(conn_id: str, user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst"))) -> dict[str, Any]:
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM dns_connectors WHERE id = ? AND org_id = ?", (conn_id, user["org_id"])).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="DNS connector not found")
    res = await asyncio.to_thread(test_connector, dict(row))
    with db_conn() as conn:
        conn.execute(
            "UPDATE dns_connectors SET last_sync_at = ?, last_status = ? WHERE id = ?",
            (utcnow(), f"{'OK' if res['ok'] else 'ERR'}: {res['detail'][:120]}", conn_id),
        )
    return res


@router.post("/api/webshield/dns/sync")
async def sync_all_dns(request: Request, user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, Any]:
    org_id = user["org_id"]
    feed_url = f"{_base_url(request)}/feeds/{user['org_slug']}/blocklist.txt"
    aid = activity_tracker.start(org_id, "patch", "DNS Sync: Pushing Blocklist & Safe Overrides", step="Syncing connected DNS servers...")
    with db_conn() as conn:
        conns = [dict(r) for r in conn.execute("SELECT * FROM dns_connectors WHERE org_id = ? AND enabled = 1", (org_id,)).fetchall()]
        safe_doms = [r["domain"] for r in conn.execute("SELECT domain FROM web_domains WHERE org_id = ? AND status = 'allowed'", (org_id,)).fetchall()]
    results = []
    for cr in conns:
        r_list = await asyncio.to_thread(sync_blocklist_url_to_connector, cr, feed_url, False)
        ok_allow = 0
        for sd in safe_doms[:50]:
            ra = await asyncio.to_thread(push_domain_to_connector, cr, "unblock", sd)
            if ra.get("ok"):
                ok_allow += 1
        entry = {"connector": cr["name"], "provider": cr["provider"], "list_sync": r_list, "safe_overrides_pushed": ok_allow}
        results.append(entry)
        activity_tracker.update(aid, log=f"{cr['name']}: {r_list['detail']} · {ok_allow} safe override(s) pushed", level="ok" if r_list["ok"] else "warn")
    activity_tracker.finish(aid, status="completed", step=f"Synced {len(conns)} DNS server(s) with {feed_url}")
    return {"ok": True, "feed_url": feed_url, "results": results}
