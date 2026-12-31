"""AI Team 2: Autonomous Internet Vulnerability & Threat-Intel Scraper Team.

Agents:
  - CISA-KEV-Harvester: Live CISA Known Exploited Vulnerabilities JSON catalog
  - OSV-Dependency-Scout: Queries OSV.dev for known CVEs in requirements.txt packages
  - AbuseCH-IOC-Scraper: Live active botnet C2 IPs from Abuse.ch Feodo Tracker
  - VulnPatch-Correlator: Correlates CVEs against fleet endpoints/hosts & auto-patches IOC blocks
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import httpx

from server import config
from server.activity import activity_tracker
from server.ai_teams.hardening_qa_team import ask_local_ai
from server.database import db_conn, new_id, utcnow, write_audit
from server.ws_manager import ws_manager

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
FEODO_BLOCKLIST_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"

PROTECTED_PUBLIC_IPS = frozenset({"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112"})


def is_safe_blockable_ip(ip_str: str) -> bool:
    """Strictly refuse private, loopback, link-local, multicast, reserved, or DNS-root IPs."""
    if not ip_str or ip_str.strip() in PROTECTED_PUBLIC_IPS:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return False
    return True


def parse_requirements_packages(req_path: Path | None = None) -> list[str]:
    p = req_path or (config.BASE_DIR / "requirements.txt")
    if not p.exists():
        return []
    pkgs: list[str] = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name = re.split(r"[\[<>=!~;\s]", line, maxsplit=1)[0].strip()
        if name:
            pkgs.append(name)
    return pkgs[:20]


def fetch_cisa_kev(limit: int = 20) -> tuple[list[dict[str, Any]], str]:
    try:
        with httpx.Client(timeout=10.0, follow_redirects=True) as client:
            r = client.get(CISA_KEV_URL)
            r.raise_for_status()
            data = r.json()
        vulns = data.get("vulnerabilities") or []
        vulns_sorted = sorted(vulns, key=lambda v: str(v.get("dateAdded", "")), reverse=True)
        return vulns_sorted[:limit], ""
    except Exception as exc:
        return [], str(exc)[:200]


def fetch_osv_dep_vulns(packages: list[str]) -> tuple[list[dict[str, Any]], str]:
    if not packages:
        return [], ""
    queries = [{"package": {"name": pkg, "ecosystem": "PyPI"}} for pkg in packages]
    try:
        with httpx.Client(timeout=10.0) as client:
            r = client.post(OSV_BATCH_URL, json={"queries": queries})
            r.raise_for_status()
            results = r.json().get("results") or []
        hits: list[dict[str, Any]] = []
        for pkg, res in zip(packages, results):
            for v in (res.get("vulns") or [])[:2]:
                hits.append({"package": pkg, "id": v.get("id", ""), "modified": v.get("modified", "")})
        return hits, ""
    except Exception as exc:
        return [], str(exc)[:200]


def fetch_abusech_c2_ips(limit: int = 15) -> tuple[list[dict[str, Any]], str]:
    try:
        with httpx.Client(timeout=10.0, follow_redirects=True) as client:
            r = client.get(FEODO_BLOCKLIST_URL)
            r.raise_for_status()
            data = r.json()
        if not isinstance(data, list):
            return [], "Unexpected Abuse.ch schema"
        cleaned = []
        for item in data:
            ip_s = str(item.get("ip_address", "")).strip()
            if is_safe_blockable_ip(ip_s):
                cleaned.append({"ip_address": ip_s, "malware": str(item.get("malware", "C2 Botnet")), "port": item.get("port")})
                if len(cleaned) >= limit:
                    break
        return cleaned, ""
    except Exception as exc:
        return [], str(exc)[:200]


def correlate_and_store_intel(
    org_id: str,
    kev_items: list[dict[str, Any]],
    osv_items: list[dict[str, Any]],
    c2_ips: list[dict[str, Any]],
    auto_patch: bool = True,
    feed_errors: dict[str, str] | None = None,
) -> dict[str, Any]:
    """VulnPatch-Correlator: correlate feeds against fleet assets and auto-apply safe IOC blocks."""
    now = utcnow()
    vulns_stored = 0
    assets_matched_total = 0
    ips_blocked = 0
    proposals_created = 0

    with db_conn() as conn:
        endpoints = conn.execute(
            "SELECT id, hostname, os_type, os_version, ip_address FROM endpoints WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        hosts = conn.execute(
            "SELECT ip_address, hostname, os_guess, vendor, banners_json FROM network_hosts WHERE org_id = ?",
            (org_id,),
        ).fetchall()

        # 1. Process CISA KEV CVEs
        for k in kev_items:
            cve_id = str(k.get("cveID", "")).strip()
            if not cve_id:
                continue
            vendor = str(k.get("vendorProject", ""))
            product = str(k.get("product", ""))
            title = str(k.get("vulnerabilityName") or f"{vendor} {product} KEV")
            desc = str(k.get("shortDescription") or "")
            action = str(k.get("requiredAction") or "Apply vendor security update immediately.")
            rw_linked = 1 if str(k.get("knownRansomwareCampaignUse", "")).lower() == "known" else 0
            sev = "critical" if rw_linked else "high"
            keywords = [w.lower() for w in (vendor, product) if len(w) >= 3]

            matched: list[str] = []
            for ep in endpoints:
                hay = f"{ep['os_type']} {ep['os_version']}".lower()
                if any(kw in hay for kw in keywords):
                    matched.append(f"endpoint:{ep['hostname']}")
            for h in hosts:
                hay = f"{h['os_guess']} {h['vendor']} {h['banners_json']}".lower()
                if any(kw in hay for kw in keywords):
                    matched.append(f"host:{h['ip_address']}")
            matched = sorted(set(matched))
            assets_matched_total += len(matched)

            conn.execute(
                """
                INSERT INTO vulnerabilities (
                    id, org_id, cve_id, source, severity, title, description,
                    affected_component, is_kev, ransomware_linked, matched_assets_json,
                    patch_status, remediation, published_at, discovered_at
                ) VALUES (?, ?, ?, 'cisa_kev', ?, ?, ?, ?, 1, ?, ?, 'open', ?, ?, ?)
                ON CONFLICT(org_id, cve_id) DO UPDATE SET
                    matched_assets_json=excluded.matched_assets_json,
                    severity=excluded.severity,
                    ransomware_linked=excluded.ransomware_linked
                """,
                (
                    new_id("vuln"),
                    org_id,
                    cve_id,
                    sev,
                    title[:240],
                    desc[:1000],
                    f"{vendor} {product}".strip()[:120],
                    rw_linked,
                    json.dumps(matched),
                    action[:500],
                    str(k.get("dateAdded") or now),
                    now,
                ),
            )
            vulns_stored += 1

            if auto_patch and matched:
                exists = conn.execute(
                    "SELECT id FROM patch_proposals WHERE org_id = ? AND title LIKE ? AND status = 'pending'",
                    (org_id, f"%{cve_id}%"),
                ).fetchone()
                if not exists:
                    conn.execute(
                        """
                        INSERT INTO patch_proposals (
                            id, org_id, created_by_agent, category, severity, title,
                            target_file, rationale, patch_payload_json, status, qa_verified, created_at
                        ) VALUES (?, ?, 'VulnPatch-Correlator', 'hardening', ?, ?, 'fleet', ?, ?, 'pending', 0, ?)
                        """,
                        (
                            new_id("pat"),
                            org_id,
                            sev,
                            f"Mitigate {cve_id} affecting {len(matched)} asset(s)",
                            action[:500],
                            json.dumps({"cve_id": cve_id, "matched_assets": matched}),
                            now,
                        ),
                    )
                    proposals_created += 1

        # 2. Process OSV.dev Python dependency advisories
        for o in osv_items:
            oid = str(o.get("id", "")).strip()
            pkg = str(o.get("package", ""))
            if not oid:
                continue
            conn.execute(
                """
                INSERT INTO vulnerabilities (
                    id, org_id, cve_id, source, severity, title, description,
                    affected_component, is_kev, ransomware_linked, matched_assets_json,
                    patch_status, remediation, published_at, discovered_at
                ) VALUES (?, ?, ?, 'osv_dev', 'medium', ?, ?, ?, 0, 0, '["aegisshield-server"]', 'open', ?, ?, ?)
                ON CONFLICT(org_id, cve_id) DO NOTHING
                """,
                (
                    new_id("vuln"),
                    org_id,
                    oid,
                    f"PyPI Advisory {oid} in {pkg}",
                    f"OSV.dev flagged advisory {oid} matching package '{pkg}' in requirements.txt.",
                    f"pypi:{pkg}",
                    f"Verify installed version of '{pkg}' and upgrade via pip if affected.",
                    str(o.get("modified") or now),
                    now,
                ),
            )
            vulns_stored += 1

        # 3. Auto-block sanitized Abuse.ch botnet C2 IPs
        for item in c2_ips[:15]:
            ip_s = str(item.get("ip_address", "")).strip()
            if not is_safe_blockable_ip(ip_s):
                continue
            malware = str(item.get("malware", "Botnet C2"))
            if auto_patch:
                conn.execute(
                    """
                    INSERT INTO blocked_ips (id, org_id, ip_address, reason, source, created_at)
                    VALUES (?, ?, ?, ?, 'threat_intel_scraper', ?)
                    ON CONFLICT(org_id, ip_address) DO UPDATE SET reason=excluded.reason
                    """,
                    (new_id("blk"), org_id, ip_s, f"Abuse.ch Feodo C2 ({malware})", now),
                )
                ips_blocked += 1

        if ips_blocked:
            write_audit(conn, org_id, "AbuseCH-IOC-Scraper", "auto_block_c2_ips", str(ips_blocked), {"auto_patch": auto_patch})

    briefing = ""
    if vulns_stored or ips_blocked:
        briefing = ask_local_ai(
            f"Give a 2-sentence SOC briefing: scraped {len(kev_items)} CISA KEV CVEs ({assets_matched_total} asset matches), "
            f"{len(osv_items)} OSV dependency advisories, auto-blocked {ips_blocked} Feodo C2 IPs.",
            timeout=5.0,
        )
    summary = (
        f"Ingested {vulns_stored} vulns ({len(kev_items)} KEV, {len(osv_items)} OSV), "
        f"matched {assets_matched_total} asset(s), auto-blocked {ips_blocked} C2 IP(s), "
        f"{proposals_created} patch proposals."
    )
    run_id = new_id("run")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO ai_agent_runs (
                id, org_id, team, agent_name, status, summary,
                findings_count, actions_taken_count, details_json, started_at, completed_at
            ) VALUES (?, ?, 'threat_intel', 'VulnPatch-Correlator', 'completed', ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                org_id,
                summary[:400],
                vulns_stored,
                ips_blocked + proposals_created,
                json.dumps({"briefing": briefing, "feed_errors": feed_errors or {}}),
                now,
                utcnow(),
            ),
        )
    result = {
        "run_id": run_id,
        "kev_fetched": len(kev_items),
        "osv_fetched": len(osv_items),
        "c2_ips_blocked": ips_blocked,
        "vulns_stored": vulns_stored,
        "assets_matched": assets_matched_total,
        "proposals_created": proposals_created,
        "feed_errors": feed_errors or {},
        "briefing": briefing,
        "summary": summary,
    }
    ws_manager.publish_sync(org_id, "intel_scrape_completed", result)
    return result


def run_threat_intel_scrape(org_id: str, auto_patch: bool = True) -> dict[str, Any]:
    """Run all 3 live internet scraper agents + correlator safely."""
    aid = activity_tracker.start(org_id, "ai_intel", "Team 2: Live Internet CVE & IOC Scrape", step="[1/4] Fetching CISA Known Exploited Vulnerabilities (KEV)...")
    errors: dict[str, str] = {}
    kev_items, e1 = fetch_cisa_kev(limit=20)
    if e1:
        errors["cisa_kev"] = e1
        activity_tracker.update(aid, percent=25, log=f"[1/4] CISA KEV error: {e1}", level="warn")
    else:
        activity_tracker.update(aid, percent=25, step="[2/4] Querying OSV.dev for Python dependency advisories...", log=f"[1/4] CISA KEV fetched {len(kev_items)} active exploited CVEs", level="ok")
    osv_items, e2 = fetch_osv_dep_vulns(parse_requirements_packages())
    if e2:
        errors["osv_dev"] = e2
        activity_tracker.update(aid, percent=50, log=f"[2/4] OSV.dev error: {e2}", level="warn")
    else:
        activity_tracker.update(aid, percent=50, step="[3/4] Scraping Abuse.ch Feodo botnet C2 blocklist...", log=f"[2/4] OSV.dev returned {len(osv_items)} dependency advisories", level="ok")
    c2_ips, e3 = fetch_abusech_c2_ips(limit=15)
    if e3:
        errors["abuse_ch"] = e3
        activity_tracker.update(aid, percent=75, log=f"[3/4] Abuse.ch error: {e3}", level="warn")
    else:
        activity_tracker.update(aid, percent=75, step="[4/4] Correlating CVEs against fleet & auto-blocking verified C2 IPs...", log=f"[3/4] Abuse.ch Feodo fetched {len(c2_ips)} verified C2 IPs", level="ok")
    res = correlate_and_store_intel(org_id, kev_items, osv_items, c2_ips, auto_patch=auto_patch, feed_errors=errors)
    activity_tracker.finish(
        aid,
        status="completed",
        step=res["summary"],
        log=f"[4/4] {res['summary']}",
        metrics={"vulns_stored": res["vulns_stored"], "c2_ips_blocked": res["c2_ips_blocked"], "assets_matched": res["assets_matched"]},
    )
    return res
