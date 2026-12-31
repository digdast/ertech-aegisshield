"""Malicious Website Scraper, Safe-Override Guard, and Subscribable Blocklist Generator."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from agent.miner_allowlist import AUTHORIZED_MINING_DOMAINS
from server.activity import activity_tracker
from server.database import db_conn, new_id, utcnow
from server.ws_manager import ws_manager

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# Protected domains that automated scrapers MUST NEVER block (anti-self-DoS)
PROTECTED_SAFE_DOMAINS = frozenset(
    {
        "ertechlab.com",
        "ertech.home",
        "localhost",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "github.com",
        "githubusercontent.com",
        "microsoft.com",
        "windowsupdate.com",
        "apple.com",
        "icloud.com",
        "cloudflare.com",
        "pypi.org",
        "python.org",
        "cisa.gov",
        "mozilla.org",
        "ubuntu.com",
        "debian.org",
        "docker.com",
        "docker.io",
        "amazon.com",
        "amazonaws.com",
    }
) | AUTHORIZED_MINING_DOMAINS


def is_protected_domain(domain: str) -> bool:
    d = domain.lower().strip(".")
    if d in PROTECTED_SAFE_DOMAINS:
        return True
    return any(d.endswith(f".{safe}") for safe in PROTECTED_SAFE_DOMAINS)


def normalize_domain(raw: str) -> str:
    """Normalize a bare domain, URL, hosts entry, or adblock rule into a strict RFC1123 domain."""
    s = (raw or "").strip().lower()
    if not s or s.startswith(("#", "!", "[", ";")):
        return ""
    # Strip inline comments
    if "#" in s and "://" not in s:
        s = s.split("#", 1)[0].strip()
    # Adblock allow/block wrappers
    if s.startswith("@@||"):
        s = s[4:]
    elif s.startswith("||"):
        s = s[2:]
    if "^" in s:
        s = s.split("^", 1)[0]
    if "$" in s:
        s = s.split("$", 1)[0]
    # Hosts file format: "0.0.0.0 evil.com" or "127.0.0.1 evil.com"
    parts = s.split()
    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::1", "::"):
        s = parts[1]
    elif len(parts) > 1:
        s = parts[0]
    # Full URL format
    if "://" in s:
        parsed = urlparse(s)
        s = parsed.hostname or ""
    elif "/" in s:
        s = s.split("/", 1)[0]
    if ":" in s:
        s = s.split(":", 1)[0]
    s = s.strip(".* ")
    if not s or s in ("localhost", "localdomain", "broadcasthost"):
        return ""
    # Reject raw IP literals
    try:
        ipaddress.ip_address(s)
        return ""
    except ValueError:
        pass
    if not DOMAIN_RE.match(s):
        return ""
    return s


def parse_feed_domains(text: str, fmt: str = "domains", max_domains: int = 500) -> list[str]:
    """Parse domains from hosts/domains/adblock/urls lists, deduped & safe-filtered."""
    seen: set[str] = set()
    out: list[str] = []
    for line in (text or "").splitlines():
        line_s = line.strip()
        if not line_s or line_s.startswith(("#", "!", "[", ";", "@@")):
            continue
        dom = normalize_domain(line_s)
        if not dom or dom in seen or is_protected_domain(dom):
            continue
        seen.add(dom)
        out.append(dom)
        if len(out) >= max_domains:
            break
    return out


def upsert_scraped_domains(
    org_id: str,
    domains: list[str],
    category: str,
    source: str,
    reason: str = "",
) -> tuple[int, int]:
    """Upsert scraped domains while strictly preserving any user-unblocked ('allowed') overrides."""
    if not domains:
        return 0, 0
    now = utcnow()
    inserted_or_updated = 0
    skipped_safe_override = 0
    with db_conn() as conn:
        allowed_set = {
            r["domain"]
            for r in conn.execute(
                "SELECT domain FROM web_domains WHERE org_id = ? AND status = 'allowed'",
                (org_id,),
            ).fetchall()
        }
        for dom in domains:
            if dom in allowed_set or is_protected_domain(dom):
                skipped_safe_override += 1
                continue
            conn.execute(
                """
                INSERT INTO web_domains (
                    id, org_id, domain, status, category, source, reason, hits, created_at, updated_at
                ) VALUES (?, ?, ?, 'blocked', ?, ?, ?, 0, ?, ?)
                ON CONFLICT(org_id, domain) DO UPDATE SET
                    category=excluded.category,
                    source=excluded.source,
                    updated_at=excluded.updated_at
                WHERE web_domains.status != 'allowed'
                """,
                (new_id("dom"), org_id, dom, category, source, reason[:240], now, now),
            )
            inserted_or_updated += 1
    return inserted_or_updated, skipped_safe_override


def scrape_malicious_websites(
    org_id: str,
    feed_ids: list[str] | None = None,
    max_per_feed: int = 400,
) -> dict[str, Any]:
    """Scrape live internet malicious website feeds and update org blocklists safely."""
    with db_conn() as conn:
        if feed_ids:
            ph = ",".join("?" for _ in feed_ids)
            feeds = conn.execute(
                f"SELECT * FROM web_blocklist_feeds WHERE org_id = ? AND id IN ({ph})",
                [org_id, *feed_ids],
            ).fetchall()
        else:
            feeds = conn.execute(
                "SELECT * FROM web_blocklist_feeds WHERE org_id = ? AND enabled = 1",
                (org_id,),
            ).fetchall()
    feed_list = [dict(f) for f in feeds]
    total_feeds = max(1, len(feed_list))
    aid = activity_tracker.start(
        org_id,
        "ai_intel",
        f"Web Shield: Scraping {len(feed_list)} Malicious Site Feed(s)",
        step="Connecting to live internet threat blocklists...",
    )
    total_added = 0
    total_skipped_safe = 0
    feed_results: list[dict[str, Any]] = []

    with httpx.Client(timeout=12.0, follow_redirects=True, headers={"User-Agent": "ERTech-AegisShield/3.2"}) as client:
        for idx, feed in enumerate(feed_list):
            pct = int(((idx + 0.5) / total_feeds) * 95)
            activity_tracker.update(
                aid,
                percent=pct,
                step=f"[{idx + 1}/{len(feed_list)}] Fetching {feed['name']}...",
                log=f"Downloading {feed['name']} ({feed['url']})",
            )
            try:
                r = client.get(feed["url"])
                r.raise_for_status()
                doms = parse_feed_domains(r.text, fmt=feed["fmt"], max_domains=max_per_feed)
                added, skipped = upsert_scraped_domains(
                    org_id,
                    doms,
                    category=feed["category"],
                    source=feed["name"],
                    reason=f"Pulled from {feed['name']}",
                )
                total_added += added
                total_skipped_safe += skipped
                now = utcnow()
                with db_conn() as conn:
                    conn.execute(
                        "UPDATE web_blocklist_feeds SET domain_count = ?, last_synced = ?, last_error = '' WHERE id = ?",
                        (len(doms), now, feed["id"]),
                    )
                feed_results.append({"feed": feed["name"], "ok": True, "domains_parsed": len(doms), "added": added, "preserved_safe": skipped})
                activity_tracker.update(
                    aid,
                    log=f"  ↳ {feed['name']}: parsed {len(doms)} malicious domains ({skipped} safe override(s) preserved)",
                    level="ok",
                )
            except Exception as exc:
                err_msg = str(exc)[:180]
                with db_conn() as conn:
                    conn.execute("UPDATE web_blocklist_feeds SET last_error = ? WHERE id = ?", (err_msg, feed["id"]))
                feed_results.append({"feed": feed["name"], "ok": False, "error": err_msg})
                activity_tracker.update(aid, log=f"  ⚠ {feed['name']} failed: {err_msg}", level="warn")

    with db_conn() as conn:
        blocked_total = conn.execute(
            "SELECT COUNT(*) AS c FROM web_domains WHERE org_id = ? AND status = 'blocked'",
            (org_id,),
        ).fetchone()["c"]
        allowed_total = conn.execute(
            "SELECT COUNT(*) AS c FROM web_domains WHERE org_id = ? AND status = 'allowed'",
            (org_id,),
        ).fetchone()["c"]

    summary = {
        "feeds_processed": len(feed_list),
        "domains_processed": total_added,
        "preserved_safe_overrides": total_skipped_safe,
        "total_blocked_domains": blocked_total,
        "total_safe_allowed": allowed_total,
        "feeds": feed_results,
    }
    activity_tracker.finish(
        aid,
        status="completed",
        step=f"Done — {blocked_total} blocked malicious domain(s), {allowed_total} safe override(s) preserved",
        metrics=summary,
    )
    ws_manager.publish_sync(org_id, "webshield_scrape_completed", summary)
    return summary


def render_org_blocklist(org_slug: str, fmt: str = "domains") -> tuple[str | None, int]:
    """Render subscribable blocklist for Pi-hole, Technitium, AdGuard, or BIND/Unbound RPZ."""
    with db_conn() as conn:
        org = conn.execute("SELECT id, name FROM organizations WHERE slug = ?", (org_slug,)).fetchone()
        if not org:
            return None, 0
        rows = conn.execute(
            "SELECT domain FROM web_domains WHERE org_id = ? AND status = 'blocked' ORDER BY domain ASC",
            (org["id"],),
        ).fetchall()
    domains = [r["domain"] for r in rows]
    header = f"# ERTech AegisShield v3.2 Malicious Website Blocklist — Org: {org['name']} ({len(domains)} domains)\n"
    if fmt == "hosts":
        body = header + "\n".join(f"0.0.0.0 {d}" for d in domains) + "\n"
    elif fmt == "adblock":
        body = f"! ERTech AegisShield v3.2 Adblock List — Org: {org['name']} ({len(domains)} domains)\n" + "\n".join(f"||{d}^" for d in domains) + "\n"
    elif fmt == "rpz":
        lines = [
            f"; ERTech AegisShield v3.2 RPZ Zone — Org: {org['name']}",
            "$TTL 300",
            "@ IN SOA localhost. admin.ertechlab.com. 1 3600 600 86400 300",
            "@ IN NS localhost.",
        ] + [f"{d} IN CNAME ." for d in domains]
        body = "\n".join(lines) + "\n"
    else:
        body = header + "\n".join(domains) + "\n"
    return body, len(domains)
