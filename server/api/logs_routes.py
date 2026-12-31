"""Unified Live System & Event Logs API with filtering and JSON/TXT export."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Query, Response

from server.activity import activity_tracker
from server.auth import get_current_user
from server.database import db_conn, row_to_dict

router = APIRouter(prefix="/api/logs", tags=["logs"])


def _collect_unified_logs(
    org_id: str,
    *,
    category: str = "",
    level: str = "",
    hostname: str = "",
    q: str = "",
    limit: int = 200,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    entries: list[dict[str, Any]] = []
    with db_conn() as conn:
        for r in conn.execute(
            "SELECT * FROM system_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT 200",
            (org_id,),
        ).fetchall():
            d = row_to_dict(r) or {}
            entries.append(
                {
                    "id": d.get("id", ""),
                    "ts": d.get("created_at", ""),
                    "category": d.get("category", "system"),
                    "level": d.get("level", "info"),
                    "source": d.get("source", "system"),
                    "hostname": d.get("hostname", ""),
                    "message": d.get("message", ""),
                    "details": d.get("details") or {},
                }
            )
        for r in conn.execute(
            """
            SELECT c.id, c.action, c.status, c.issued_by, c.created_at, c.completed_at, c.result_json, e.hostname
            FROM mdm_commands c
            LEFT JOIN endpoints e ON e.id = c.endpoint_id
            WHERE c.org_id = ? ORDER BY c.created_at DESC LIMIT 80
            """,
            (org_id,),
        ).fetchall():
            res = {}
            try:
                res = json.loads(r["result_json"] or "{}")
            except Exception:
                pass
            lvl = "error" if r["status"] == "failed" else ("warn" if r["status"] == "pending" else "info")
            msg = f"MDM '{r['action']}' [{r['status']}] by {r['issued_by']}"
            if res.get("summary"):
                msg += f" — {res['summary']}"
            entries.append(
                {
                    "id": r["id"],
                    "ts": r["completed_at"] or r["created_at"],
                    "category": "mdm",
                    "level": lvl,
                    "source": "mdm",
                    "hostname": r["hostname"] or "",
                    "message": msg,
                    "details": res,
                }
            )
        for r in conn.execute(
            """
            SELECT t.id, t.engine, t.severity, t.title, t.status, t.detected_at, e.hostname
            FROM threats t LEFT JOIN endpoints e ON e.id = t.endpoint_id
            WHERE t.org_id = ? ORDER BY t.detected_at DESC LIMIT 60
            """,
            (org_id,),
        ).fetchall():
            lvl = "critical" if r["severity"] == "critical" else ("error" if r["severity"] == "high" else "warn")
            entries.append(
                {
                    "id": r["id"],
                    "ts": r["detected_at"],
                    "category": "threat",
                    "level": lvl,
                    "source": r["engine"],
                    "hostname": r["hostname"] or "server",
                    "message": f"[{r['status']}] {r['title']}",
                    "details": {},
                }
            )
        for r in conn.execute(
            "SELECT id, source, severity, category, src_ip, dst_ip, message, created_at FROM ids_events WHERE org_id = ? ORDER BY created_at DESC LIMIT 60",
            (org_id,),
        ).fetchall():
            lvl = "critical" if r["severity"] == "critical" else ("error" if r["severity"] == "high" else "warn")
            entries.append(
                {
                    "id": r["id"],
                    "ts": r["created_at"],
                    "category": "ids",
                    "level": lvl,
                    "source": r["source"],
                    "hostname": r["src_ip"] or r["dst_ip"] or "",
                    "message": r["message"],
                    "details": {},
                }
            )
        for r in conn.execute(
            "SELECT id, actor, action, target, details_json, ip, created_at FROM audit_logs WHERE org_id = ? ORDER BY created_at DESC LIMIT 60",
            (org_id,),
        ).fetchall():
            entries.append(
                {
                    "id": r["id"],
                    "ts": r["created_at"],
                    "category": "audit",
                    "level": "info",
                    "source": r["actor"],
                    "hostname": r["ip"] or "",
                    "message": f"{r['action']} → {r['target']}",
                    "details": {},
                }
            )

    for a in activity_tracker.list_org(org_id, limit=20):
        entries.append(
            {
                "id": f"actlog_{a['id']}",
                "ts": a.get("updated_at") or a.get("started_at") or "",
                "category": "activity",
                "level": "error" if a["status"] == "failed" else "info",
                "source": a.get("kind", "activity"),
                "hostname": "",
                "message": f"[{a['status']} {a['percent']}%] {a['title']} — {a['current_step']}",
                "details": {},
            }
        )

    cat_counts: dict[str, int] = {}
    for e in entries:
        c = e["category"]
        cat_counts[c] = cat_counts.get(c, 0) + 1

    q_low = q.strip().lower()
    host_low = hostname.strip().lower()
    filtered = [
        e for e in entries
        if (not category or e["category"] == category)
        and (not level or e["level"] == level)
        and (not host_low or host_low in (e.get("hostname") or "").lower())
        and (not q_low or q_low in f"{e['message']} {e['source']} {e['hostname']} {e['category']}".lower())
    ]
    filtered.sort(key=lambda x: str(x.get("ts") or ""), reverse=True)
    return filtered[:max(1, min(limit, 500))], cat_counts


@router.get("")
async def get_unified_logs(
    category: str = Query(default=""),
    level: str = Query(default=""),
    hostname: str = Query(default=""),
    q: str = Query(default=""),
    limit: int = Query(default=200, ge=1, le=500),
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    logs, cat_counts = _collect_unified_logs(
        user["org_id"], category=category, level=level, hostname=hostname, q=q, limit=limit
    )
    return {"logs": logs, "total": len(logs), "categories": cat_counts}


@router.get("/export")
async def export_unified_logs(
    fmt: str = Query(default="json", pattern="^(json|txt)$"),
    category: str = Query(default=""),
    level: str = Query(default=""),
    q: str = Query(default=""),
    user: dict[str, Any] = Depends(get_current_user),
) -> Response:
    logs, _ = _collect_unified_logs(user["org_id"], category=category, level=level, q=q, limit=500)
    if fmt == "txt":
        lines = [
            f"[{l['ts']}] [{l['level'].upper():8s}] [{l['category']:11s}] [{l['hostname'] or l['source']}] {l['message']}"
            for l in logs
        ]
        return Response(
            content="\n".join(lines) + "\n",
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="aegisshield-system-logs.txt"'},
        )
    return Response(
        content=json.dumps({"logs": logs, "exported_count": len(logs)}, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="aegisshield-system-logs.json"'},
    )
