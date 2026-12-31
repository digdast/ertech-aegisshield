"""Real DNS server connectors: Pi-hole v6, Technitium DNS, AdGuard Home, NextDNS & AegisDNS."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from server.activity import activity_tracker
from server.database import db_conn, utcnow


def _pihole_v6_headers(client: httpx.Client, base_url: str, password: str) -> tuple[dict[str, str], bool]:
    """Authenticate to Pi-hole v6; supports both password-protected and passwordless sessions."""
    r = client.post(f"{base_url}/api/auth", json={"password": password or ""})
    r.raise_for_status()
    session = r.json().get("session") or {}
    if not session.get("valid"):
        raise RuntimeError(f"Pi-hole v6 auth rejected: {session.get('message', 'invalid password')}")
    sid = session.get("sid")
    if sid:
        return {"X-FTL-SID": str(sid)}, True
    return {}, False


def test_connector(conn_row: dict[str, Any]) -> dict[str, Any]:
    provider = conn_row["provider"]
    base = str(conn_row["url"]).rstrip("/")
    user = str(conn_row.get("auth_user") or "")
    secret = str(conn_row.get("auth_secret") or "")
    try:
        with httpx.Client(timeout=6.0, verify=False) as client:
            if provider == "pihole_v6":
                ver = client.get(f"{base}/api/info/version")
                ver.raise_for_status()
                v_str = ((ver.json().get("version") or {}).get("core") or {}).get("local", {}).get("version", "v6")
                hdr, has_sid = _pihole_v6_headers(client, base, secret)
                if has_sid:
                    client.delete(f"{base}/api/auth", headers=hdr)
                mode = "authenticated" if has_sid else "no-password API active"
                return {"ok": True, "auth_verified": True, "detail": f"Connected to Pi-hole {v_str} ({mode})"}
            if provider == "technitium":
                r = client.get(f"{base}/api/user/login", params={"user": user or "admin", "pass": secret})
                r.raise_for_status()
                d = r.json()
                ok = d.get("status") == "ok"
                return {"ok": ok, "auth_verified": ok, "detail": "Technitium DNS authenticated" if ok else str(d.get("errorMessage", "Auth failed"))}
            if provider == "adguard_home":
                r = client.get(f"{base}/control/status", auth=(user, secret))
                r.raise_for_status()
                return {"ok": True, "auth_verified": True, "detail": f"AdGuard Home {r.json().get('version', '')} online"}
            if provider == "nextdns":
                r = client.get(base, headers={"X-Api-Key": secret})
                r.raise_for_status()
                return {"ok": True, "auth_verified": True, "detail": "NextDNS profile authenticated"}
            if provider == "aegisdns":
                r = client.get(f"{base}/healthz")
                r.raise_for_status()
                return {"ok": True, "auth_verified": True, "detail": "AegisDNS online"}
        return {"ok": False, "detail": f"Unknown provider: {provider}"}
    except Exception as exc:
        return {"ok": False, "detail": str(exc)[:180]}


def push_domain_to_connector(conn_row: dict[str, Any], action: str, domain: str) -> dict[str, Any]:
    """Push exact 'block' or 'unblock' (safe allow override) to a DNS connector."""
    provider = conn_row["provider"]
    base = str(conn_row["url"]).rstrip("/")
    user = str(conn_row.get("auth_user") or "")
    secret = str(conn_row.get("auth_secret") or "")
    dom_q = quote(domain, safe="")

    try:
        with httpx.Client(timeout=6.0, verify=False) as client:
            if provider == "pihole_v6":
                hdr, has_sid = _pihole_v6_headers(client, base, secret)
                try:
                    if action == "block":
                        client.delete(f"{base}/api/domains/allow/exact/{dom_q}", headers=hdr)
                        r = client.post(f"{base}/api/domains/deny/exact", headers=hdr, json={"domain": domain, "comment": "ERTech AegisShield Block"})
                    else:
                        client.delete(f"{base}/api/domains/deny/exact/{dom_q}", headers=hdr)
                        r = client.post(f"{base}/api/domains/allow/exact", headers=hdr, json={"domain": domain, "comment": "ERTech AegisShield Safe Override"})
                    ok = r.status_code in (200, 201, 204)
                    return {"ok": ok, "detail": f"Pi-hole {action}: HTTP {r.status_code}"}
                finally:
                    if has_sid:
                        try:
                            client.delete(f"{base}/api/auth", headers=hdr)
                        except Exception:
                            pass

            if provider == "technitium":
                login = client.get(f"{base}/api/user/login", params={"user": user or "admin", "pass": secret}).json()
                tok = login.get("token", "")
                if not tok:
                    return {"ok": False, "detail": "Technitium login failed"}
                if action == "block":
                    client.get(f"{base}/api/allowed/delete", params={"token": tok, "domain": domain})
                    r = client.get(f"{base}/api/blocked/add", params={"token": tok, "domain": domain})
                else:
                    client.get(f"{base}/api/blocked/delete", params={"token": tok, "domain": domain})
                    r = client.get(f"{base}/api/allowed/add", params={"token": tok, "domain": domain})
                return {"ok": r.json().get("status") == "ok", "detail": f"Technitium {action} applied"}

            if provider == "adguard_home":
                st = client.get(f"{base}/control/filtering/status", auth=(user, secret)).json()
                rules = [r for r in (st.get("user_rules") or []) if domain not in r]
                rules.append(f"||{domain}^" if action == "block" else f"@@||{domain}^")
                r = client.post(f"{base}/control/filtering/set_rules", auth=(user, secret), json={"rules": rules})
                return {"ok": r.status_code == 200, "detail": f"AdGuard Home {action}: HTTP {r.status_code}"}

            if provider == "nextdns":
                hdr = {"X-Api-Key": secret}
                if action == "block":
                    client.delete(f"{base}/allowlist/{dom_q}", headers=hdr)
                    r = client.post(f"{base}/denylist", headers=hdr, json={"id": domain, "active": True})
                else:
                    client.delete(f"{base}/denylist/{dom_q}", headers=hdr)
                    r = client.post(f"{base}/allowlist", headers=hdr, json={"id": domain, "active": True})
                return {"ok": r.status_code in (200, 201, 204), "detail": f"NextDNS {action}: HTTP {r.status_code}"}

            if provider == "aegisdns":
                ep = "/api/block" if action == "block" else "/api/allow"
                r = client.post(f"{base}{ep}", json={"domain": domain})
                return {"ok": r.status_code < 400, "detail": f"AegisDNS {action}: HTTP {r.status_code}"}

        return {"ok": False, "detail": f"Unsupported provider {provider}"}
    except Exception as exc:
        return {"ok": False, "detail": str(exc)[:180]}


def sync_blocklist_url_to_connector(conn_row: dict[str, Any], feed_url: str, trigger_gravity: bool = False) -> dict[str, Any]:
    """Subscribe a connected DNS server to AegisShield's dynamic blocklist URL."""
    provider = conn_row["provider"]
    base = str(conn_row["url"]).rstrip("/")
    user = str(conn_row.get("auth_user") or "")
    secret = str(conn_row.get("auth_secret") or "")

    try:
        with httpx.Client(timeout=8.0, verify=False) as client:
            if provider == "pihole_v6":
                hdr, has_sid = _pihole_v6_headers(client, base, secret)
                try:
                    r = client.post(
                        f"{base}/api/lists",
                        params={"type": "block"},
                        headers=hdr,
                        json={"address": feed_url, "comment": "ERTech AegisShield Dynamic Threat List", "enabled": True},
                    )
                    if trigger_gravity:
                        client.post(f"{base}/api/action/gravity", headers=hdr)
                    return {"ok": r.status_code in (200, 201, 409), "detail": f"Pi-hole list synced (HTTP {r.status_code})"}
                finally:
                    if has_sid:
                        try:
                            client.delete(f"{base}/api/auth", headers=hdr)
                        except Exception:
                            pass

            if provider == "technitium":
                login = client.get(f"{base}/api/user/login", params={"user": user or "admin", "pass": secret}).json()
                tok = login.get("token", "")
                if not tok:
                    return {"ok": False, "detail": "Technitium login failed"}
                cfg = client.get(f"{base}/api/settings/get", params={"token": tok}).json().get("response", {})
                urls = list(cfg.get("blockListUrls") or [])
                if feed_url not in urls:
                    urls.append(feed_url)
                    client.get(f"{base}/api/settings/set", params={"token": tok, "blockListUrls": ",".join(urls)})
                return {"ok": True, "detail": "Technitium blockListUrls synced"}

            if provider == "adguard_home":
                r = client.post(
                    f"{base}/control/filtering/add_url",
                    auth=(user, secret),
                    json={"name": "ERTech AegisShield", "url": feed_url, "whitelist": False},
                )
                return {"ok": r.status_code in (200, 201), "detail": f"AdGuard list synced (HTTP {r.status_code})"}

        return {"ok": True, "detail": f"Subscribe {provider} manually to {feed_url}"}
    except Exception as exc:
        return {"ok": False, "detail": str(exc)[:180]}


def push_domain_action_to_org_dns(org_id: str, action: str, domain: str) -> list[dict[str, Any]]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM dns_connectors WHERE org_id = ? AND enabled = 1 AND auto_sync = 1",
            (org_id,),
        ).fetchall()
    results: list[dict[str, Any]] = []
    now = utcnow()
    for r in rows:
        cr = dict(r)
        res = push_domain_to_connector(cr, action, domain)
        res["connector"] = cr["name"]
        res["provider"] = cr["provider"]
        results.append(res)
        with db_conn() as conn:
            conn.execute(
                "UPDATE dns_connectors SET last_sync_at = ?, last_status = ? WHERE id = ?",
                (now, f"{'OK' if res['ok'] else 'ERR'}: {res['detail'][:120]}", cr["id"]),
            )
    return results
