"""SOC, MDM, IDS, Cross-VLAN Scanner, Policy, Token, and SIEM export API routes."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from server import config
from server.activity import activity_tracker
from server.auth import (
    client_ip,
    create_enrollment_token,
    enforce_org_quota,
    enforce_rate_limit,
    get_current_user,
    require_role,
)
from server.database import db_conn, new_id, row_to_dict, utcnow, write_audit
from server.scanners.ids_engine import ids_engine
from server.scanners.signature_engine import signature_engine
from server.scanners.vlan_scanner import scan_vlans_async, validate_scan_cidr
from server.ws_manager import ws_manager

router = APIRouter(prefix="/api", tags=["soc"])


# ---------- Models ----------
class MDMCommandRequest(BaseModel):
    action: str = Field(min_length=2, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)


class OnDemandScanRequest(BaseModel):
    path: str = Field(min_length=1, max_length=512)
    check_clamav: bool = True


class ThreatContentScanRequest(BaseModel):
    filename: str = Field(default="sample.txt", max_length=200)
    content: str = Field(min_length=1, max_length=200_000)


class ThreatStatusRequest(BaseModel):
    status: str = Field(pattern="^(detected|quarantined|remediated|false_positive)$")


class IDSRuleUpdate(BaseModel):
    enabled: bool | None = None
    auto_action: str | None = Field(default=None, pattern="^(alert|block_ip|isolate_endpoint)$")


class PlaybookCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    trigger_source: str = Field(default="any", max_length=40)
    min_severity: str = Field(default="high", pattern="^(critical|high|medium|low)$")
    actions: list[str] = Field(default_factory=lambda: ["notify_ws", "audit_log"])
    enabled: bool = True


class BlockIPRequest(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    reason: str = Field(default="Manual SOC block", max_length=256)


class VlanCreate(BaseModel):
    vlan_tag: int = Field(ge=0, le=4094)
    name: str = Field(min_length=1, max_length=80)
    cidr: str = Field(min_length=7, max_length=32)
    gateway: str = Field(default="", max_length=64)
    zone: str = Field(default="trusted", max_length=32)
    expected_isolation: list[str] = Field(default_factory=list)


class VlanScanRequest(BaseModel):
    vlan_ids: list[str] = Field(default_factory=list)
    custom_cidr: str = Field(default="", max_length=32)
    scan_profile: str = Field(default="fast", pattern="^(fast|standard|deep)$")
    relay_id: str = Field(default="", max_length=64)


class PolicyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    realtime_protection: bool = True
    ransomware_canary: bool = True
    windows_asr: bool = True
    firewall_enforced: bool = True
    ids_enabled: bool = True
    auto_quarantine: bool = True
    auto_isolate_on_critical: bool = False
    scan_schedule: str = Field(default="daily", max_length=32)
    blocked_domains: list[str] = Field(default_factory=list)
    excluded_paths: list[str] = Field(default_factory=list)


class EnrollmentTokenCreate(BaseModel):
    label: str = Field(min_length=2, max_length=100)
    max_uses: int = Field(default=10, ge=1, le=500)
    ttl_hours: int = Field(default=24, ge=1, le=720)
    policy_id: str | None = None


class AssignPolicyRequest(BaseModel):
    policy_id: str


class IDSEventIngestRequest(BaseModel):
    source: str = Field(default="builtin_ids", max_length=40)
    signature_id: str = Field(default="MANUAL-TEST", max_length=40)
    severity: str = Field(default="high", pattern="^(critical|high|medium|low)$")
    category: str = Field(default="test", max_length=64)
    src_ip: str = Field(default="", max_length=64)
    dst_ip: str = Field(default="", max_length=64)
    dst_port: int | None = None
    message: str = Field(min_length=1, max_length=400)


# ---------- Activities (Live Work Log) ----------
@router.get("/activities")
async def list_activities(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    items = activity_tracker.list_org(user["org_id"], limit=30)
    active_count = sum(1 for a in items if a["status"] == "running")
    return {"activities": items, "active_count": active_count}


@router.delete("/activities/completed")
async def clear_completed_activities(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, int]:
    removed = activity_tracker.clear_completed(user["org_id"])
    return {"removed": removed}


def _enrich_endpoint_liveness(d: dict[str, Any]) -> dict[str, Any]:
    """Compute real-time online/offline status from endpoint last_seen heartbeat."""
    db_status = str(d.get("status") or "offline")
    last_seen_raw = d.get("last_seen")
    ago_sec: int | None = None
    if last_seen_raw:
        try:
            dt = datetime.fromisoformat(str(last_seen_raw))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            ago_sec = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
        except ValueError:
            ago_sec = None
    is_online = (
        ago_sec is not None
        and ago_sec <= config.ENDPOINT_OFFLINE_SEC
        and db_status != "uninstalling"
    )
    d["db_status"] = db_status
    d["is_online"] = is_online
    d["last_seen_ago_sec"] = ago_sec
    if db_status in ("online", "at_risk") and not is_online:
        d["status"] = "offline"
    return d


# ---------- Overview ----------
@router.get("/overview")
async def get_overview(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    org_id = user["org_id"]
    with db_conn() as conn:
        ep_rows = conn.execute("SELECT status, posture_score, risk_score, last_seen FROM endpoints WHERE org_id = ?", (org_id,)).fetchall()
        enriched_eps = [_enrich_endpoint_liveness(dict(r)) for r in ep_rows]
        total_eps = len(enriched_eps)
        online_eps = sum(1 for r in enriched_eps if r["is_online"])
        isolated_eps = sum(1 for r in enriched_eps if r["status"] == "isolated")
        avg_posture = int(sum(r["posture_score"] for r in enriched_eps) / total_eps) if total_eps else 94

        active_threats = conn.execute(
            "SELECT COUNT(*) AS c FROM threats WHERE org_id = ? AND status = 'detected'",
            (org_id,),
        ).fetchone()["c"]
        critical_threats = conn.execute(
            "SELECT COUNT(*) AS c FROM threats WHERE org_id = ? AND status = 'detected' AND severity = 'critical'",
            (org_id,),
        ).fetchone()["c"]
        ids_alerts = conn.execute(
            "SELECT COUNT(*) AS c FROM ids_events WHERE org_id = ? AND acknowledged = 0",
            (org_id,),
        ).fetchone()["c"]
        quarantine_count = conn.execute(
            "SELECT COUNT(*) AS c FROM quarantine_items WHERE org_id = ? AND status = 'quarantined'",
            (org_id,),
        ).fetchone()["c"]
        blocked_ips_count = conn.execute(
            "SELECT COUNT(*) AS c FROM blocked_ips WHERE org_id = ?",
            (org_id,),
        ).fetchone()["c"]
        vlan_count = conn.execute("SELECT COUNT(*) AS c FROM vlans WHERE org_id = ?", (org_id,)).fetchone()["c"]
        hosts_count = conn.execute("SELECT COUNT(*) AS c FROM network_hosts WHERE org_id = ?", (org_id,)).fetchone()["c"]
        rogue_count = conn.execute(
            "SELECT COUNT(*) AS c FROM network_hosts WHERE org_id = ? AND is_rogue = 1",
            (org_id,),
        ).fetchone()["c"]
        recent_threats = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM threats WHERE org_id = ? ORDER BY detected_at DESC LIMIT 8",
                (org_id,),
            ).fetchall()
        ]
        recent_ids = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM ids_events WHERE org_id = ? ORDER BY created_at DESC LIMIT 8",
                (org_id,),
            ).fetchall()
        ]

    fabric_score = max(
        0,
        min(
            100,
            avg_posture - (critical_threats * 12) - ((active_threats - critical_threats) * 4) - min(15, ids_alerts * 2),
        ),
    )
    return {
        "fabric_score": fabric_score,
        "kpis": {
            "total_endpoints": total_eps,
            "online_endpoints": online_eps,
            "isolated_endpoints": isolated_eps,
            "active_threats": active_threats,
            "critical_threats": critical_threats,
            "ids_alerts": ids_alerts,
            "quarantine_count": quarantine_count,
            "blocked_ips": blocked_ips_count,
            "vlans": vlan_count,
            "discovered_hosts": hosts_count,
            "rogue_hosts": rogue_count,
        },
        "engines": {
            "signature_version": signature_engine.version,
            "signature_count": len(signature_engine.hash_db) + len(signature_engine.patterns),
            "clamav": signature_engine.clamav_status(),
            "suricata_eve_configured": bool(config.SURICATA_EVE_PATH),
        },
        "recent_threats": recent_threats,
        "recent_ids": recent_ids,
    }


def _parse_iso_dt(raw: Any) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _bucket_timestamps(rows: list[Any], col: str, now_utc: datetime, buckets: int = 12, hours_per_bucket: int = 2) -> list[int]:
    counts = [0] * buckets
    window_sec = buckets * hours_per_bucket * 3600
    bucket_sec = hours_per_bucket * 3600
    for r in rows:
        dt = _parse_iso_dt(r[col] if isinstance(r, dict) else r[0])
        if dt is None:
            continue
        age = (now_utc - dt).total_seconds()
        if 0 <= age <= window_sec:
            idx = buckets - 1 - int(age // bucket_sec)
            if 0 <= idx < buckets:
                counts[idx] += 1
    return counts


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if not raw:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(str(raw))
    except Exception:
        return default


def _build_sparkline(series: list[int], total_hint: int, points: int = 8) -> list[int]:
    """Build a crisp 8-point mini trend from real bucket counts (flat at total_hint if quiet)."""
    src = series[-points:] if len(series) >= points else ([0] * (points - len(series)) + series)
    if sum(src) > 0:
        return src
    base = max(0, int(total_hint))
    return [base] * points


@router.get("/analytics/charts")
async def get_analytics_charts(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Return real-data aggregated analytics powering the 6+ Executive SOC Dashboard charts."""
    org_id = user["org_id"]
    now_utc = datetime.now(timezone.utc)
    buckets = 12
    hours_per = 2
    labels = [
        datetime.fromtimestamp(
            now_utc.timestamp() - (buckets - 1 - i) * hours_per * 3600,
            tz=timezone.utc,
        ).strftime("%H:00")
        for i in range(buckets)
    ]

    with db_conn() as conn:
        # ---- Endpoints & Fleet Telemetry ----
        ep_rows = conn.execute(
            "SELECT id, os_type, status, posture_score, risk_score, telemetry_json, last_seen FROM endpoints WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        enriched_eps = [_enrich_endpoint_liveness(dict(r)) for r in ep_rows]
        total_eps = len(enriched_eps)
        online_eps = sum(1 for r in enriched_eps if r["is_online"])
        isolated_eps = sum(1 for r in enriched_eps if r["status"] == "isolated")
        at_risk_eps = sum(1 for r in enriched_eps if r["status"] == "at_risk")
        healthy_online_eps = sum(1 for r in enriched_eps if r["is_online"] and r["status"] == "online")
        offline_eps = max(0, total_eps - online_eps - isolated_eps)
        avg_posture = int(sum(int(r.get("posture_score") or 0) for r in enriched_eps) / total_eps) if total_eps else 100

        os_counts = {"windows": 0, "linux": 0, "macos": 0, "freebsd": 0, "other": 0}
        cpu_vals: list[float] = []
        mem_vals: list[float] = []
        disk_vals: list[float] = []
        compliance_scores: list[int] = []
        for r in enriched_eps:
            ost = str(r.get("os_type") or "").lower()
            if "win" in ost:
                os_counts["windows"] += 1
            elif "mac" in ost or "darwin" in ost:
                os_counts["macos"] += 1
            elif "bsd" in ost:
                os_counts["freebsd"] += 1
            elif "lin" in ost or "ubuntu" in ost or "debian" in ost or "centos" in ost or "alpine" in ost:
                os_counts["linux"] += 1
            else:
                os_counts["other"] += 1

            tel = _safe_json_loads(r.get("telemetry_json"), {})
            if isinstance(tel, dict):
                comp = tel.get("intune_compliance")
                if isinstance(comp, dict):
                    raw_cs = comp.get("compliance_score", comp.get("score"))
                    if raw_cs is not None:
                        try:
                            compliance_scores.append(int(raw_cs))
                        except (TypeError, ValueError):
                            pass
                if r["is_online"]:
                    for keys, arr in (
                        (("cpu_percent", "cpu_pct"), cpu_vals),
                        (("memory_percent", "mem_pct"), mem_vals),
                        (("disk_percent", "disk_pct"), disk_vals),
                    ):
                        for k in keys:
                            val = tel.get(k)
                            if isinstance(val, (int, float)):
                                arr.append(max(0.0, min(100.0, float(val))))
                                break
        intune_score = int(sum(compliance_scores) / len(compliance_scores)) if compliance_scores else (100 if total_eps == 0 else avg_posture)

        # ---- Threats, IDS, Quarantine, Blocked IPs ----
        threat_rows = conn.execute(
            "SELECT severity, status, category, detected_at FROM threats WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        ids_rows = conn.execute(
            "SELECT severity, acknowledged, created_at FROM ids_events WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        quarantine_rows = conn.execute(
            "SELECT status, quarantined_at FROM quarantine_items WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        blocked_ip_rows = conn.execute(
            "SELECT created_at FROM blocked_ips WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        mdm_cmd_rows = conn.execute(
            "SELECT status, created_at FROM mdm_commands WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        vuln_rows = conn.execute(
            "SELECT severity, patch_status FROM vulnerabilities WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        rec_rows = conn.execute(
            "SELECT status FROM recommendations WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        pol_row = conn.execute(
            "SELECT ransomware_canary, windows_asr, firewall_enforced, ids_enabled FROM policies WHERE org_id = ? LIMIT 1",
            (org_id,),
        ).fetchone()
        rw_active_threats = sum(
            1 for r in threat_rows if r["status"] == "detected" and "ransom" in str(r["category"] or "").lower()
        )
        sec_action_rows = conn.execute(
            "SELECT status, created_at FROM sec_agent_actions WHERE org_id = ?",
            (org_id,),
        ).fetchall()
        sys_log_rows = conn.execute(
            "SELECT level, created_at FROM system_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT 600",
            (org_id,),
        ).fetchall()
        email_log_rows = conn.execute(
            "SELECT status, created_at FROM email_alert_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT 200",
            (org_id,),
        ).fetchall()

        # ---- VLANs & Hosts ----
        vlan_rows = conn.execute(
            "SELECT id, vlan_tag, name, cidr, zone FROM vlans WHERE org_id = ? ORDER BY vlan_tag ASC",
            (org_id,),
        ).fetchall()
        host_rows = conn.execute(
            "SELECT vlan_id, open_ports_json, risk_findings_json, is_rogue, last_seen FROM network_hosts WHERE org_id = ?",
            (org_id,),
        ).fetchall()

    # Build 24h timeline buckets
    t_series = _bucket_timestamps([[r["detected_at"]] for r in threat_rows], 0, now_utc, buckets, hours_per)
    ids_series = _bucket_timestamps([[r["created_at"]] for r in ids_rows], 0, now_utc, buckets, hours_per)
    rem_timestamps = [[r["created_at"]] for r in sec_action_rows] + [[r["created_at"]] for r in mdm_cmd_rows]
    rem_series = _bucket_timestamps(rem_timestamps, 0, now_utc, buckets, hours_per)
    sys_timestamps = [[r["created_at"]] for r in sys_log_rows] + [[r["created_at"]] for r in email_log_rows]
    sys_series = _bucket_timestamps(sys_timestamps, 0, now_utc, buckets, hours_per)
    q_series = _bucket_timestamps([[r["quarantined_at"]] for r in quarantine_rows], 0, now_utc, buckets, hours_per)
    bip_series = _bucket_timestamps([[r["created_at"]] for r in blocked_ip_rows], 0, now_utc, buckets, hours_per)
    host_series = _bucket_timestamps([[r["last_seen"]] for r in host_rows], 0, now_utc, buckets, hours_per)

    # Counts & Severity Donut
    active_threats = [r for r in threat_rows if r["status"] == "detected"]
    mitigated_threats = sum(1 for r in threat_rows if r["status"] in ("quarantined", "remediated", "false_positive"))
    unack_ids = [r for r in ids_rows if not r["acknowledged"]]
    open_vulns = [r for r in vuln_rows if r["patch_status"] == "open"]
    patched_vulns = sum(1 for r in vuln_rows if r["patch_status"] in ("patched", "mitigated"))
    applied_sec_actions = sum(1 for r in sec_action_rows if r["status"] == "applied")
    fixed_recs = sum(1 for r in rec_rows if r["status"] == "fixed")
    total_recs = len(rec_rows)

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in active_threats:
        s = str(item["severity"] or "low").lower()
        sev_counts[s if s in sev_counts else "low"] += 1
    for item in unack_ids:
        s = str(item["severity"] or "low").lower()
        sev_counts[s if s in sev_counts else "low"] += 1
    for item in open_vulns:
        s = str(item["severity"] or "low").lower()
        sev_counts[s if s in sev_counts else "low"] += 1
    mitigated_total = mitigated_threats + patched_vulns + applied_sec_actions + fixed_recs
    severity_donut = {
        **sev_counts,
        "mitigated": mitigated_total,
        "active_total": sum(sev_counts.values()),
        "total": sum(sev_counts.values()) + mitigated_total,
    }

    # Radar 7 Pillars
    rogue_hosts = sum(1 for h in host_rows if h["is_rogue"])
    active_threat_count = len(active_threats)
    critical_threat_count = sum(1 for t in active_threats if t["severity"] == "critical")
    unack_ids_count = len(unack_ids)
    open_vuln_count = len(open_vulns)

    pol_fw = bool(pol_row["firewall_enforced"]) if pol_row else True
    pol_canary = bool(pol_row["ransomware_canary"]) if pol_row else True
    pol_asr = bool(pol_row["windows_asr"]) if pol_row else True
    pol_ids = bool(pol_row["ids_enabled"]) if pol_row else True

    rw_score = 100
    if not pol_canary:
        rw_score -= 25
    if not pol_asr:
        rw_score -= 15
    rw_score = max(0, rw_score - rw_active_threats * 35)

    edge_score = 92 + (8 if pol_fw else -20)
    if config.HIDE_DOCS or config.EMAIL_RELAY_URL:
        edge_score = min(100, edge_score)
    edge_score = max(0, min(100, edge_score))

    ids_score = max(0, (100 if pol_ids else 65) - min(45, unack_ids_count * 6))
    vlan_score = max(0, 100 - min(50, rogue_hosts * 10))
    vuln_score = max(0, 100 - min(60, open_vuln_count * 12))
    endpoint_score = max(0, min(100, avg_posture - critical_threat_count * 12))

    fabric_score = max(
        0,
        min(
            100,
            avg_posture - (critical_threat_count * 12) - ((active_threat_count - critical_threat_count) * 4) - min(15, unack_ids_count * 2),
        ),
    )

    radar_pillars = [
        {"key": "endpoint", "label": "Endpoint AV", "score": endpoint_score, "target": 100},
        {"key": "ransomware", "label": "Ransomware", "score": rw_score, "target": 100},
        {"key": "waf", "label": "Edge & WAF", "score": edge_score, "target": 100},
        {"key": "ids", "label": "Network IDS", "score": ids_score, "target": 100},
        {"key": "vlan", "label": "VLAN Guard", "score": vlan_score, "target": 100},
        {"key": "intune", "label": "Intune MDM", "score": intune_score, "target": 100},
        {"key": "vuln", "label": "Patching", "score": vuln_score, "target": 100},
    ]

    fleet_online_pct = int(round((online_eps / total_eps) * 100)) if total_eps else 100
    rem_rate = int(round((fixed_recs / total_recs) * 100)) if total_recs else 100

    def _tone(s: int) -> str:
        return "ok" if s >= 85 else ("info" if s >= 70 else ("warn" if s >= 50 else "danger"))

    module_scores = [
        {"label": "Protection Fabric", "score": fabric_score, "detail": "Unified posture index", "tone": _tone(fabric_score)},
        {"label": "7-Layer Ransomware Shield", "score": rw_score, "detail": "Canary · Entropy · ASR · Snapshots", "tone": _tone(rw_score)},
        {"label": "Edge & L7 App Hardening", "score": edge_score, "detail": "WAF · HSTS · BruteForceGuard", "tone": _tone(edge_score)},
        {"label": "Fleet Agent Availability", "score": fleet_online_pct, "detail": f"{online_eps}/{total_eps} online" if total_eps else "Ready for enrollment", "tone": _tone(fleet_online_pct)},
        {"label": "Remediation Closure", "score": rem_rate, "detail": f"{fixed_recs}/{total_recs} resolved" if total_recs else "Zero open issues", "tone": _tone(rem_rate)},
        {"label": "Intune MDM Compliance", "score": intune_score, "detail": f"{len(compliance_scores)} assessed host(s)" if compliance_scores else "Policy baseline enforced", "tone": _tone(intune_score)},
    ]

    # VLAN exposure aggregation
    vlan_agg: dict[str, dict[str, Any]] = {}
    for v in vlan_rows:
        vlan_agg[v["id"]] = {
            "vlan_tag": int(v["vlan_tag"]),
            "name": v["name"],
            "cidr": v["cidr"],
            "zone": v["zone"],
            "hosts": 0,
            "open_ports": 0,
            "risks": 0,
        }
    for h in host_rows:
        vid = h["vlan_id"]
        if vid not in vlan_agg:
            continue
        ports = _safe_json_loads(h["open_ports_json"], [])
        risks = _safe_json_loads(h["risk_findings_json"], [])
        vlan_agg[vid]["hosts"] += 1
        vlan_agg[vid]["open_ports"] += len(ports) if isinstance(ports, list) else 0
        vlan_agg[vid]["risks"] += len(risks) if isinstance(risks, list) else 0
    vlan_exposure = sorted(
        vlan_agg.values(),
        key=lambda x: (-x["risks"], -x["hosts"], x["vlan_tag"]),
    )[:10]
    vlan_exposure = sorted(vlan_exposure, key=lambda x: x["vlan_tag"])

    return {
        "timeline_24h": {
            "labels": labels,
            "threats": t_series,
            "ids_waf": ids_series,
            "remediations": rem_series,
            "system_events": sys_series,
            "kpi_sparklines": {
                "endpoints": _build_sparkline([online_eps] * 8, online_eps),
                "threats": _build_sparkline(t_series, active_threat_count),
                "ids": _build_sparkline(ids_series, unack_ids_count),
                "quarantine": _build_sparkline(q_series, sum(1 for q in quarantine_rows if q["status"] == "quarantined")),
                "blocked_ips": _build_sparkline(bip_series, len(blocked_ip_rows)),
                "hosts": _build_sparkline(host_series, len(host_rows)),
            },
        },
        "radar_pillars": radar_pillars,
        "severity_donut": severity_donut,
        "module_scores": module_scores,
        "fleet_breakdown": {
            "total": total_eps,
            "os_counts": os_counts,
            "status_counts": {
                "online": healthy_online_eps,
                "offline": offline_eps,
                "isolated": isolated_eps,
                "at_risk": at_risk_eps,
            },
            "resources": {
                "cpu_pct": round(sum(cpu_vals) / len(cpu_vals), 1) if cpu_vals else 0.0,
                "memory_pct": round(sum(mem_vals) / len(mem_vals), 1) if mem_vals else 0.0,
                "disk_pct": round(sum(disk_vals) / len(disk_vals), 1) if disk_vals else 0.0,
                "sampled_hosts": max(len(cpu_vals), len(mem_vals), len(disk_vals)),
            },
        },
        "vlan_exposure": vlan_exposure,
    }


# ---------- Endpoints & MDM ----------
@router.get("/endpoints")
async def list_endpoints(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM endpoints WHERE org_id = ? ORDER BY last_seen DESC",
            (user["org_id"],),
        ).fetchall()
    eps = []
    for r in rows:
        d = row_to_dict(r)
        if d:
            d.pop("device_secret_hash", None)
            eps.append(_enrich_endpoint_liveness(d))
    return {"endpoints": eps}


@router.get("/endpoints/{ep_id}")
async def get_endpoint(ep_id: str, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        ep = conn.execute(
            "SELECT * FROM endpoints WHERE id = ? AND org_id = ?",
            (ep_id, user["org_id"]),
        ).fetchone()
        if not ep:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        cmds = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM mdm_commands WHERE endpoint_id = ? AND org_id = ? ORDER BY created_at DESC LIMIT 25",
                (ep_id, user["org_id"]),
            ).fetchall()
        ]
        threats = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM threats WHERE endpoint_id = ? AND org_id = ? ORDER BY detected_at DESC LIMIT 20",
                (ep_id, user["org_id"]),
            ).fetchall()
        ]
    d = row_to_dict(ep)
    if d:
        d.pop("device_secret_hash", None)
        _enrich_endpoint_liveness(d)
    return {"endpoint": d, "commands": cmds, "threats": threats}


@router.post("/endpoints/{ep_id}/command", status_code=201)
async def issue_mdm_command(
    ep_id: str,
    body: MDMCommandRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    if body.action not in config.ALLOWED_MDM_ACTIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Action '{body.action}' is not in the allowlisted MDM command set",
        )
    cmd_id = new_id("cmd")
    now = utcnow()
    with db_conn() as conn:
        ep = conn.execute(
            "SELECT id, hostname, status, last_seen FROM endpoints WHERE id = ? AND org_id = ?",
            (ep_id, user["org_id"]),
        ).fetchone()
        if not ep:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        ep_info = _enrich_endpoint_liveness(row_to_dict(ep) or {})
        conn.execute(
            """
            INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at)
            VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (cmd_id, user["org_id"], ep_id, body.action, json.dumps(body.params), user["email"], now),
        )
        write_audit(conn, user["org_id"], user["email"], f"mdm:{body.action}", ep_id, body.params, client_ip(request))
    is_online = bool(ep_info.get("is_online"))
    ws_manager.publish_sync(
        user["org_id"],
        "mdm_command",
        {"id": cmd_id, "endpoint_id": ep_id, "action": body.action, "status": "pending", "endpoint_online": is_online},
    )
    step_msg = (
        f"Queued '{body.action}' — waiting for agent poll..."
        if is_online
        else f"Queued '{body.action}' — WARNING: {ep['hostname']} is offline (will execute when agent reconnects)"
    )
    activity_tracker.start(
        user["org_id"],
        "mdm",
        f"MDM '{body.action}' → {ep['hostname']}",
        step=step_msg,
        activity_id=cmd_id,
    )
    return {
        "id": cmd_id,
        "endpoint_id": ep_id,
        "action": body.action,
        "status": "pending",
        "endpoint_online": is_online,
        "created_at": now,
    }


@router.delete("/endpoints/{ep_id}/commands/pending")
async def clear_pending_commands(
    ep_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    org_id = user["org_id"]
    with db_conn() as conn:
        ep = conn.execute(
            "SELECT id, hostname FROM endpoints WHERE id = ? AND org_id = ?",
            (ep_id, org_id),
        ).fetchone()
        if not ep:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        rows = conn.execute(
            "SELECT id FROM mdm_commands WHERE endpoint_id = ? AND org_id = ? AND status IN ('pending', 'dispatched')",
            (ep_id, org_id),
        ).fetchall()
        cmd_ids = [r["id"] for r in rows]
        if cmd_ids:
            conn.execute(
                "DELETE FROM mdm_commands WHERE endpoint_id = ? AND org_id = ? AND status IN ('pending', 'dispatched')",
                (ep_id, org_id),
            )
            write_audit(
                conn,
                org_id,
                user["email"],
                "mdm:clear_pending",
                ep_id,
                {"cleared": len(cmd_ids), "command_ids": cmd_ids},
                client_ip(request),
            )
    for cid in cmd_ids:
        activity_tracker.finish(cid, status="completed", step="Cleared from pending queue")
    ws_manager.publish_sync(
        org_id,
        "command_result",
        {"endpoint_id": ep_id, "action": "clear_pending", "status": "completed", "cleared": len(cmd_ids)},
    )
    return {"ok": True, "cleared": len(cmd_ids)}


@router.post("/endpoints/{ep_id}/policy")
async def assign_policy(
    ep_id: str,
    body: AssignPolicyRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    with db_conn() as conn:
        ep = conn.execute("SELECT id FROM endpoints WHERE id = ? AND org_id = ?", (ep_id, user["org_id"])).fetchone()
        if not ep:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        pol = conn.execute("SELECT id FROM policies WHERE id = ? AND org_id = ?", (body.policy_id, user["org_id"])).fetchone()
        if not pol:
            raise HTTPException(status_code=404, detail="Policy not found")
        conn.execute("UPDATE endpoints SET policy_id = ? WHERE id = ?", (body.policy_id, ep_id))
        write_audit(conn, user["org_id"], user["email"], "policy_assigned", ep_id, {"policy_id": body.policy_id}, client_ip(request))
    return {"ok": True}


def detach_and_delete_endpoint(conn: Any, org_id: str, ep_id: str) -> None:
    """Detach historical records and remove an endpoint and its queued MDM commands."""
    for tbl in ("threats", "quarantine_items", "ids_events", "ransomware_events", "safe_snapshots"):
        conn.execute(f"UPDATE {tbl} SET endpoint_id = NULL WHERE endpoint_id = ? AND org_id = ?", (ep_id, org_id))
    conn.execute("UPDATE network_hosts SET managed_endpoint_id = NULL WHERE managed_endpoint_id = ? AND org_id = ?", (ep_id, org_id))
    conn.execute("DELETE FROM mdm_commands WHERE endpoint_id = ? AND org_id = ?", (ep_id, org_id))
    conn.execute("DELETE FROM endpoints WHERE id = ? AND org_id = ?", (ep_id, org_id))


@router.delete("/endpoints/{ep_id}")
async def remove_endpoint(
    ep_id: str,
    request: Request,
    mode: str = Query(default="remove", pattern="^(remove|uninstall)$"),
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    org_id = user["org_id"]
    now = utcnow()
    with db_conn() as conn:
        ep = conn.execute(
            "SELECT id, hostname FROM endpoints WHERE id = ? AND org_id = ?",
            (ep_id, org_id),
        ).fetchone()
        if not ep:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        hostname = ep["hostname"]

        if mode == "uninstall":
            cmd_id = new_id("cmd")
            conn.execute(
                """
                INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at)
                VALUES (?, ?, ?, 'self_uninstall', '{}', 'pending', ?, ?)
                """,
                (cmd_id, org_id, ep_id, user["email"], now),
            )
            conn.execute("UPDATE endpoints SET status = 'uninstalling' WHERE id = ? AND org_id = ?", (ep_id, org_id))
            write_audit(conn, org_id, user["email"], "mdm:self_uninstall", ep_id, {"hostname": hostname}, client_ip(request))
            ws_manager.publish_sync(org_id, "mdm_command", {"id": cmd_id, "endpoint_id": ep_id, "action": "self_uninstall", "status": "pending"})
            activity_tracker.start(
                org_id,
                "mdm",
                f"MDM 'self_uninstall' → {hostname}",
                step=f"Queued remote uninstall on {hostname} — waiting for agent poll...",
                activity_id=cmd_id,
            )
            return {
                "ok": True,
                "mode": "uninstall",
                "endpoint_id": ep_id,
                "hostname": hostname,
                "command_id": cmd_id,
                "status": "uninstalling",
            }

        detach_and_delete_endpoint(conn, org_id, ep_id)
        write_audit(conn, org_id, user["email"], "mdm:remove_endpoint", ep_id, {"hostname": hostname}, client_ip(request))

    ws_manager.publish_sync(org_id, "endpoint_removed", {"id": ep_id, "hostname": hostname})
    act_id = new_id("act")
    activity_tracker.start(org_id, "mdm", f"Removed endpoint {hostname}", step="Detaching history & removing from MDM fleet...", activity_id=act_id)
    activity_tracker.finish(act_id, status="completed", step=f"Removed {hostname} ({ep_id}) from MDM fleet")
    return {"ok": True, "mode": "remove", "endpoint_id": ep_id, "hostname": hostname}


# ---------- Threats, Scanner & Quarantine ----------
@router.get("/threats")
async def list_threats(
    status_filter: str = Query(default="", alias="status"),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    with db_conn() as conn:
        if status_filter:
            rows = conn.execute(
                """
                SELECT t.*, e.hostname FROM threats t
                LEFT JOIN endpoints e ON e.id = t.endpoint_id
                WHERE t.org_id = ? AND t.status = ?
                ORDER BY t.detected_at DESC LIMIT 200
                """,
                (user["org_id"], status_filter),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT t.*, e.hostname FROM threats t
                LEFT JOIN endpoints e ON e.id = t.endpoint_id
                WHERE t.org_id = ?
                ORDER BY t.detected_at DESC LIMIT 200
                """,
                (user["org_id"],),
            ).fetchall()
    return {"threats": [row_to_dict(r) for r in rows]}


@router.patch("/threats/{threat_id}")
async def update_threat_status(
    threat_id: str,
    body: ThreatStatusRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    with db_conn() as conn:
        row = conn.execute("SELECT id FROM threats WHERE id = ? AND org_id = ?", (threat_id, user["org_id"])).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Threat not found")
        conn.execute("UPDATE threats SET status = ? WHERE id = ?", (body.status, threat_id))
        write_audit(conn, user["org_id"], user["email"], "threat_status_updated", threat_id, {"status": body.status}, client_ip(request))
    return {"ok": True, "status": body.status}


@router.post("/scan/path")
async def scan_server_path(
    body: OnDemandScanRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    aid = activity_tracker.start(
        user["org_id"],
        "file_scan",
        f"File Scan: {body.path}",
        step="Walking directory & running Signature/YARA/Entropy/ClamAV engines...",
    )
    res = signature_engine.scan_directory(body.path, max_files=200, check_clamav=body.check_clamav)
    now = utcnow()
    activity_tracker.update(
        aid,
        percent=80,
        step=f"Scanned {res.get('scanned', 0)} file(s), {res.get('threats_count', 0)} threat(s) found. Persisting results...",
        log=f"Engine walk finished: {res.get('scanned', 0)} files checked, {res.get('threats_count', 0)} finding(s)",
    )
    with db_conn() as conn:
        for f in res.get("findings", [])[:50]:
            activity_tracker.update(aid, log=f"  ⚠ [{f['severity'].upper()}] {f['engine']}: {f['title']}", level="warn")
            conn.execute(
                """
                INSERT INTO threats (
                    id, org_id, engine, severity, category, title, file_path,
                    file_hash, status, details_json, detected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'detected', ?, ?)
                """,
                (
                    new_id("thr"),
                    user["org_id"],
                    f["engine"],
                    f["severity"],
                    f["category"],
                    f["title"],
                    f.get("file_path", ""),
                    f.get("file_hash", ""),
                    json.dumps(f),
                    now,
                ),
            )
        write_audit(conn, user["org_id"], user["email"], "path_scan", body.path, {"scanned": res.get("scanned", 0), "hits": res.get("threats_count", 0)}, client_ip(request))
    activity_tracker.finish(
        aid,
        status="failed" if res.get("status") == "error" else "completed",
        step=f"Scanned {res.get('scanned', 0)} file(s) — {res.get('threats_count', 0)} threat(s) detected",
        metrics={"scanned": res.get("scanned", 0), "threats_count": res.get("threats_count", 0)},
    )
    return res


@router.post("/scan/content")
async def scan_content_inline(
    body: ThreatContentScanRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    aid = activity_tracker.start(
        user["org_id"],
        "file_scan",
        f"Content Scan: {body.filename}",
        step="Running SHA-256, YARA regex & ClamAV engines on sample...",
    )
    findings = signature_engine.scan_bytes(body.content.encode("utf-8"), body.filename, check_clamav=True)
    for f in findings:
        activity_tracker.update(aid, percent=85, log=f"  ⚠ Match [{f['rule_id']}]: {f['title']}", level="warn")
    activity_tracker.finish(
        aid,
        status="completed",
        step=f"{'Clean' if not findings else f'Caught {len(findings)} threat rule match(es)'}",
        metrics={"findings": len(findings)},
    )
    return {"filename": body.filename, "clean": len(findings) == 0, "findings": findings}


@router.get("/quarantine")
async def list_quarantine(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            """
            SELECT q.*, e.hostname FROM quarantine_items q
            LEFT JOIN endpoints e ON e.id = q.endpoint_id
            WHERE q.org_id = ?
            ORDER BY q.quarantined_at DESC LIMIT 100
            """,
            (user["org_id"],),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/quarantine/{item_id}/restore")
async def restore_quarantine(
    item_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    with db_conn() as conn:
        item = conn.execute(
            "SELECT * FROM quarantine_items WHERE id = ? AND org_id = ?",
            (item_id, user["org_id"]),
        ).fetchone()
        if not item:
            raise HTTPException(status_code=404, detail="Quarantine item not found")
        if item["endpoint_id"]:
            conn.execute(
                """
                INSERT INTO mdm_commands (id, org_id, endpoint_id, action, params_json, status, issued_by, created_at)
                VALUES (?, ?, ?, 'restore_file', ?, 'pending', ?, ?)
                """,
                (new_id("cmd"), user["org_id"], item["endpoint_id"], json.dumps({"vault_id": item["vault_id"]}), user["email"], utcnow()),
            )
        conn.execute("UPDATE quarantine_items SET status = 'restored' WHERE id = ?", (item_id,))
        write_audit(conn, user["org_id"], user["email"], "quarantine_restore", item_id, {"vault_id": item["vault_id"]}, client_ip(request))
    return {"ok": True}


# ---------- IDS, Suricata, Blocked IPs & Playbooks ----------
@router.get("/ids/events")
async def list_ids_events(
    severity: str = "",
    source: str = "",
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    sql = "SELECT * FROM ids_events WHERE org_id = ?"
    params: list[Any] = [user["org_id"]]
    if severity:
        sql += " AND severity = ?"
        params.append(severity)
    if source:
        sql += " AND source = ?"
        params.append(source)
    sql += " ORDER BY created_at DESC LIMIT 200"
    with db_conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    return {"events": [row_to_dict(r) for r in rows]}


@router.post("/ids/events/{event_id}/ack")
async def ack_ids_event(event_id: str, user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst"))) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute(
            "UPDATE ids_events SET acknowledged = 1 WHERE id = ? AND org_id = ?",
            (event_id, user["org_id"]),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="IDS event not found")
    return {"ok": True}


@router.post("/ids/events/ingest", status_code=201)
async def ingest_ids_manual(
    body: IDSEventIngestRequest,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    ev = ids_engine.record_event(
        user["org_id"],
        body.source,
        body.signature_id,
        body.severity,
        body.category,
        body.message,
        src_ip=body.src_ip,
        dst_ip=body.dst_ip,
        dst_port=body.dst_port,
    )
    return ev


@router.post("/ids/suricata/eve", status_code=201)
async def ingest_suricata_eve(
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    payload = await request.json()
    records = payload if isinstance(payload, list) else payload.get("events", [payload])
    created = ids_engine.ingest_suricata_eve(user["org_id"], records[:200])
    return {"ingested": len(created), "events": created}


@router.get("/ids/rules")
async def list_ids_rules(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute("SELECT * FROM ids_rules WHERE org_id = ? ORDER BY sid ASC", (user["org_id"],)).fetchall()
    return {"rules": [row_to_dict(r) for r in rows]}


@router.patch("/ids/rules/{rule_id}")
async def update_ids_rule(
    rule_id: str,
    body: IDSRuleUpdate,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, bool]:
    with db_conn() as conn:
        row = conn.execute("SELECT id FROM ids_rules WHERE id = ? AND org_id = ?", (rule_id, user["org_id"])).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="IDS rule not found")
        if body.enabled is not None:
            conn.execute("UPDATE ids_rules SET enabled = ? WHERE id = ?", (1 if body.enabled else 0, rule_id))
        if body.auto_action is not None:
            conn.execute("UPDATE ids_rules SET auto_action = ? WHERE id = ?", (body.auto_action, rule_id))
    return {"ok": True}


@router.get("/blocked-ips")
async def list_blocked_ips(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM blocked_ips WHERE org_id = ? ORDER BY created_at DESC",
            (user["org_id"],),
        ).fetchall()
    return {"blocked_ips": [dict(r) for r in rows]}


@router.post("/blocked-ips", status_code=201)
async def add_blocked_ip(
    body: BlockIPRequest,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    import ipaddress

    try:
        ip_norm = str(ipaddress.ip_address(body.ip_address.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")
    bid = new_id("blk")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO blocked_ips (id, org_id, ip_address, reason, source, created_at)
            VALUES (?, ?, ?, ?, 'manual', ?)
            ON CONFLICT(org_id, ip_address) DO UPDATE SET reason=excluded.reason
            """,
            (bid, user["org_id"], ip_norm, body.reason[:256], utcnow()),
        )
        write_audit(conn, user["org_id"], user["email"], "block_ip", ip_norm, {"reason": body.reason}, client_ip(request))
    return {"id": bid, "ip_address": ip_norm}


@router.delete("/blocked-ips/{block_id}")
async def remove_blocked_ip(
    block_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute("DELETE FROM blocked_ips WHERE id = ? AND org_id = ?", (block_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Blocked IP not found")
        write_audit(conn, user["org_id"], user["email"], "unblock_ip", block_id, {}, client_ip(request))
    return {"ok": True}


@router.get("/playbooks")
async def list_playbooks(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute("SELECT * FROM playbooks WHERE org_id = ? ORDER BY name ASC", (user["org_id"],)).fetchall()
    return {"playbooks": [row_to_dict(r) for r in rows]}


@router.post("/playbooks", status_code=201)
async def create_playbook(
    body: PlaybookCreate,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    allowed_acts = {"block_ip", "isolate_endpoint", "notify_ws", "audit_log"}
    clean_actions = [a for a in body.actions if a in allowed_acts] or ["notify_ws", "audit_log"]
    pid = new_id("pb")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO playbooks (id, org_id, name, trigger_source, min_severity, actions_json, enabled)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (pid, user["org_id"], body.name, body.trigger_source, body.min_severity, json.dumps(clean_actions), 1 if body.enabled else 0),
        )
    return {"id": pid, "name": body.name, "actions": clean_actions}


@router.patch("/playbooks/{pb_id}")
async def toggle_playbook(
    pb_id: str,
    enabled: bool,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute(
            "UPDATE playbooks SET enabled = ? WHERE id = ? AND org_id = ?",
            (1 if enabled else 0, pb_id, user["org_id"]),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Playbook not found")
    return {"ok": True}


# ---------- Cross-VLAN Scanner & Topology ----------
@router.get("/vlans")
async def list_vlans(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute("SELECT * FROM vlans WHERE org_id = ? ORDER BY vlan_tag ASC", (user["org_id"],)).fetchall()
        counts = {
            r["vlan_id"]: r["c"]
            for r in conn.execute(
                "SELECT vlan_id, COUNT(*) AS c FROM network_hosts WHERE org_id = ? GROUP BY vlan_id",
                (user["org_id"],),
            ).fetchall()
        }
    vlans = []
    for r in rows:
        d = row_to_dict(r)
        if d:
            d["host_count"] = counts.get(d["id"], 0)
            vlans.append(d)
    return {"vlans": vlans}


@router.post("/vlans", status_code=201)
async def create_vlan(
    body: VlanCreate,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    try:
        net = validate_scan_cidr(body.cidr)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    vid = new_id("vlan")
    with db_conn() as conn:
        enforce_org_quota(conn, user["org_id"], "vlans")
        conn.execute(
            """
            INSERT INTO vlans (id, org_id, vlan_tag, name, cidr, gateway, zone, expected_isolation_json, enabled)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (vid, user["org_id"], body.vlan_tag, body.name, str(net), body.gateway, body.zone, json.dumps(body.expected_isolation)),
        )
        write_audit(conn, user["org_id"], user["email"], "vlan_created", vid, {"vlan_tag": body.vlan_tag, "cidr": str(net)}, client_ip(request))
    return {"id": vid, "vlan_tag": body.vlan_tag, "cidr": str(net)}


@router.delete("/vlans/{vlan_id}")
async def delete_vlan(vlan_id: str, user: dict[str, Any] = Depends(require_role("superadmin", "admin"))) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute("DELETE FROM vlans WHERE id = ? AND org_id = ?", (vlan_id, user["org_id"]))
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="VLAN not found")
    return {"ok": True}


@router.post("/vlans/scan", status_code=202, dependencies=[Depends(enforce_rate_limit("vlan_scan", 12, 60))])
async def start_vlan_scan(
    body: VlanScanRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst")),
) -> dict[str, Any]:
    org_id = user["org_id"]
    target_vlans: list[dict[str, Any]] = []
    if body.custom_cidr.strip():
        try:
            net = validate_scan_cidr(body.custom_cidr.strip())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        # Ensure custom VLAN entry exists so hosts persist cleanly
        target_vlans.append(
            {
                "id": f"custom_{net.network_address}",
                "vlan_tag": 0,
                "name": f"Custom {net}",
                "cidr": str(net),
                "gateway": "",
                "zone": "trusted",
            }
        )
    else:
        with db_conn() as conn:
            if body.vlan_ids:
                placeholders = ",".join("?" for _ in body.vlan_ids)
                rows = conn.execute(
                    f"SELECT * FROM vlans WHERE org_id = ? AND id IN ({placeholders})",
                    [org_id, *body.vlan_ids],
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM vlans WHERE org_id = ? AND enabled = 1 ORDER BY vlan_tag ASC", (org_id,)).fetchall()
            target_vlans = [row_to_dict(r) for r in rows if r]

    if not target_vlans:
        raise HTTPException(status_code=400, detail="No VLANs selected or configured to scan")

    scan_id = new_id("scan")
    # Route scan to a customer's NAT-traversing Private Network Relay Sensor when selected
    if body.relay_id.strip():
        relay_id = body.relay_id.strip()
        job_id = new_id("rjob")
        with db_conn() as conn:
            rly = conn.execute(
                "SELECT id, site_name FROM relay_sensors WHERE id = ? AND org_id = ?",
                (relay_id, org_id),
            ).fetchone()
            if not rly:
                raise HTTPException(status_code=404, detail="Relay sensor not found for this organization")
            conn.execute(
                """
                INSERT INTO vlan_scans (id, org_id, initiated_by, target_vlans_json, scan_profile, status, started_at)
                VALUES (?, ?, ?, ?, ?, 'queued', ?)
                """,
                (scan_id, org_id, f"{user['email']} via {rly['site_name']}", json.dumps([v["cidr"] for v in target_vlans]), body.scan_profile, utcnow()),
            )
            conn.execute(
                """
                INSERT INTO relay_jobs (id, org_id, relay_id, scan_id, job_type, params_json, status, created_at)
                VALUES (?, ?, ?, ?, 'vlan_scan', ?, 'pending', ?)
                """,
                (
                    job_id,
                    org_id,
                    relay_id,
                    scan_id,
                    json.dumps({"targets": target_vlans, "scan_profile": body.scan_profile}),
                    utcnow(),
                ),
            )
            write_audit(conn, org_id, user["email"], "relay_vlan_scan_queued", relay_id, {"scan_id": scan_id, "targets": [v["cidr"] for v in target_vlans]}, client_ip(request))
        activity_tracker.start(
            org_id,
            "relay_scan",
            f"Relay Scan via {rly['site_name']} ({len(target_vlans)} VLANs)",
            step=f"Queued job {job_id} — waiting for Relay Sensor poll...",
            activity_id=job_id,
        )
        return {"scan_id": scan_id, "job_id": job_id, "relay_id": relay_id, "status": "queued_for_relay", "targets": len(target_vlans)}

    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO vlan_scans (id, org_id, initiated_by, target_vlans_json, scan_profile, status, started_at)
            VALUES (?, ?, ?, ?, ?, 'queued', ?)
            """,
            (scan_id, org_id, user["email"], json.dumps([v["cidr"] for v in target_vlans]), body.scan_profile, utcnow()),
        )
        write_audit(conn, org_id, user["email"], "vlan_scan_started", scan_id, {"targets": [v["cidr"] for v in target_vlans]}, client_ip(request))

    # For tiny /32 custom scans run synchronously so callers get immediate results
    if len(target_vlans) == 1 and target_vlans[0]["cidr"].endswith("/32"):
        summary = await scan_vlans_async(org_id, scan_id, target_vlans, body.scan_profile)
        return summary

    background_tasks.add_task(scan_vlans_async, org_id, scan_id, target_vlans, body.scan_profile)
    return {"scan_id": scan_id, "status": "queued", "targets": len(target_vlans)}


@router.get("/vlans/scans")
async def list_vlan_scans(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM vlan_scans WHERE org_id = ? ORDER BY started_at DESC LIMIT 30",
            (user["org_id"],),
        ).fetchall()
    return {"scans": [row_to_dict(r) for r in rows]}


@router.get("/network/hosts")
async def list_network_hosts(vlan_id: str = "", user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        if vlan_id:
            rows = conn.execute(
                "SELECT * FROM network_hosts WHERE org_id = ? AND vlan_id = ? ORDER BY risk_score DESC, ip_address ASC",
                (user["org_id"], vlan_id),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM network_hosts WHERE org_id = ? ORDER BY risk_score DESC, ip_address ASC",
                (user["org_id"],),
            ).fetchall()
    return {"hosts": [row_to_dict(r) for r in rows]}


# ---------- Policies ----------
@router.get("/policies")
async def list_policies(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute("SELECT * FROM policies WHERE org_id = ? ORDER BY created_at ASC", (user["org_id"],)).fetchall()
    return {"policies": [row_to_dict(r) for r in rows]}


@router.post("/policies", status_code=201)
async def create_policy(
    body: PolicyCreate,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    pid = new_id("pol")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO policies (
                id, org_id, name, realtime_protection, ransomware_canary, windows_asr,
                firewall_enforced, ids_enabled, auto_quarantine, auto_isolate_on_critical,
                scan_schedule, blocked_domains_json, excluded_paths_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                pid,
                user["org_id"],
                body.name,
                int(body.realtime_protection),
                int(body.ransomware_canary),
                int(body.windows_asr),
                int(body.firewall_enforced),
                int(body.ids_enabled),
                int(body.auto_quarantine),
                int(body.auto_isolate_on_critical),
                body.scan_schedule,
                json.dumps(body.blocked_domains),
                json.dumps(body.excluded_paths),
                utcnow(),
            ),
        )
        write_audit(conn, user["org_id"], user["email"], "policy_created", pid, {"name": body.name}, client_ip(request))
    return {"id": pid, "name": body.name}


# ---------- Enrollment Tokens ----------
@router.get("/enrollment-tokens")
async def list_enrollment_tokens(user: dict[str, Any] = Depends(require_role("superadmin", "admin", "analyst"))) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, label, max_uses, uses, expires_at, policy_id, created_by, revoked, created_at
            FROM enrollment_tokens WHERE org_id = ? ORDER BY created_at DESC
            """,
            (user["org_id"],),
        ).fetchall()
    return {"tokens": [dict(r) for r in rows]}


@router.post("/enrollment-tokens", status_code=201)
async def create_token(
    body: EnrollmentTokenCreate,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, Any]:
    created = create_enrollment_token(
        org_id=user["org_id"],
        label=body.label,
        created_by=user["email"],
        max_uses=body.max_uses,
        ttl_hours=body.ttl_hours,
        policy_id=body.policy_id,
    )
    with db_conn() as conn:
        write_audit(conn, user["org_id"], user["email"], "enrollment_token_created", created["id"], {"label": body.label}, client_ip(request))
    return created


@router.post("/enrollment-tokens/{tok_id}/revoke")
async def revoke_token(
    tok_id: str,
    request: Request,
    user: dict[str, Any] = Depends(require_role("superadmin", "admin")),
) -> dict[str, bool]:
    with db_conn() as conn:
        res = conn.execute(
            "UPDATE enrollment_tokens SET revoked = 1 WHERE id = ? AND org_id = ?",
            (tok_id, user["org_id"]),
        )
        if res.rowcount == 0:
            raise HTTPException(status_code=404, detail="Enrollment token not found")
        write_audit(conn, user["org_id"], user["email"], "enrollment_token_revoked", tok_id, {}, client_ip(request))
    return {"ok": True}


# ---------- Audit Log & SIEM Export ----------
@router.get("/audit-logs")
async def list_audit_logs(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT 200",
            (user["org_id"],),
        ).fetchall()
    return {"logs": [row_to_dict(r) for r in rows]}


@router.get("/siem/export")
async def export_siem(
    fmt: str = Query(default="json", pattern="^(json|cef)$"),
    user: dict[str, Any] = Depends(get_current_user),
) -> Response:
    org_id = user["org_id"]
    with db_conn() as conn:
        threats = [dict(r) for r in conn.execute("SELECT * FROM threats WHERE org_id = ? ORDER BY detected_at DESC LIMIT 100", (org_id,)).fetchall()]
        ids_evs = [dict(r) for r in conn.execute("SELECT * FROM ids_events WHERE org_id = ? ORDER BY created_at DESC LIMIT 100", (org_id,)).fetchall()]
        audits = [dict(r) for r in conn.execute("SELECT * FROM audit_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT 100", (org_id,)).fetchall()]

    if fmt == "json":
        body = json.dumps({"org_id": org_id, "exported_at": utcnow(), "threats": threats, "ids_events": ids_evs, "audit_logs": audits}, indent=2)
        return Response(
            content=body,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="aegisshield-siem.json"'},
        )

    # CEF format for Syslog/SIEM collectors
    sev_num = {"low": 3, "medium": 5, "high": 8, "critical": 10}
    lines: list[str] = []
    for t in threats:
        msg = str(t["title"]).replace("|", "\\|")
        lines.append(f"CEF:0|ERTechLab|AegisShield|{config.APP_VERSION}|THREAT|{msg}|{sev_num.get(t['severity'], 5)}|cat={t['category']} suser={t.get('process_name') or ''}")
    for e in ids_evs:
        msg = str(e["message"]).replace("|", "\\|")
        lines.append(f"CEF:0|ERTechLab|AegisShield|{config.APP_VERSION}|{e['signature_id']}|{msg}|{sev_num.get(e['severity'], 5)}|src={e.get('src_ip') or ''} dst={e.get('dst_ip') or ''} dpt={e.get('dst_port') or 0}")
    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain",
        headers={"Content-Disposition": 'attachment; filename="aegisshield-siem.cef"'},
    )
