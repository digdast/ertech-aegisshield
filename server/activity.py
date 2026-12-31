"""Thread-safe real-time Activity & Live Work Log tracker for ERTech AegisShield."""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

from server.ws_manager import ws_manager

MAX_ACTIVITIES_PER_ORG = 40
MAX_LOGS_PER_ACTIVITY = 120


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hhmmss() -> str:
    return datetime.now().strftime("%H:%M:%S")


class ActivityTracker:
    """Tracks every scan, AI run, patch, MDM command, and relay job with live step logs."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._by_id: dict[str, dict[str, Any]] = {}
        self._org_order: dict[str, deque[str]] = {}

    def _snapshot(self, entry: dict[str, Any]) -> dict[str, Any]:
        started_mono = entry.get("_started_mono", time.monotonic())
        end_mono = entry.get("_ended_mono") or time.monotonic()
        return {
            "id": entry["id"],
            "org_id": entry["org_id"],
            "kind": entry["kind"],
            "title": entry["title"],
            "status": entry["status"],
            "percent": int(entry["percent"]),
            "current_step": entry["current_step"],
            "logs": list(entry["logs"]),
            "metrics": dict(entry["metrics"]),
            "started_at": entry["started_at"],
            "updated_at": entry["updated_at"],
            "completed_at": entry["completed_at"],
            "elapsed_sec": round(max(0.0, end_mono - started_mono), 1),
        }

    def start(
        self,
        org_id: str,
        kind: str,
        title: str,
        step: str = "Starting...",
        activity_id: str | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> str:
        aid = activity_id or f"act_{uuid.uuid4().hex[:12]}"
        now = _iso_now()
        with self._lock:
            entry: dict[str, Any] = {
                "id": aid,
                "org_id": org_id,
                "kind": kind,
                "title": title[:160],
                "status": "running",
                "percent": 2,
                "current_step": step[:240],
                "logs": [{"ts": _hhmmss(), "level": "info", "msg": step[:320]}],
                "metrics": dict(metrics or {}),
                "started_at": now,
                "updated_at": now,
                "completed_at": None,
                "_started_mono": time.monotonic(),
                "_ended_mono": None,
            }
            self._by_id[aid] = entry
            dq = self._org_order.setdefault(org_id, deque())
            if aid in dq:
                dq.remove(aid)
            dq.appendleft(aid)
            while len(dq) > MAX_ACTIVITIES_PER_ORG:
                old_id = dq.pop()
                self._by_id.pop(old_id, None)
            snap = self._snapshot(entry)
        ws_manager.publish_sync(org_id, "activity_update", snap)
        return aid

    def update(
        self,
        activity_id: str,
        *,
        percent: int | None = None,
        step: str | None = None,
        log: str | None = None,
        level: str = "info",
        metrics: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            entry = self._by_id.get(activity_id)
            if not entry:
                return None
            if percent is not None:
                entry["percent"] = max(0, min(100, int(percent)))
            if step is not None:
                entry["current_step"] = step[:240]
            if log is not None:
                entry["logs"].append({"ts": _hhmmss(), "level": level, "msg": log[:320]})
                if len(entry["logs"]) > MAX_LOGS_PER_ACTIVITY:
                    entry["logs"] = entry["logs"][-MAX_LOGS_PER_ACTIVITY:]
            if metrics:
                entry["metrics"].update(metrics)
            entry["updated_at"] = _iso_now()
            snap = self._snapshot(entry)
            org_id = entry["org_id"]
        ws_manager.publish_sync(org_id, "activity_update", snap)
        return snap

    def finish(
        self,
        activity_id: str,
        *,
        status: str = "completed",
        step: str = "Completed",
        log: str | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            entry = self._by_id.get(activity_id)
            if not entry:
                return None
            now = _iso_now()
            entry["status"] = status if status in ("completed", "failed") else "completed"
            entry["percent"] = 100
            entry["current_step"] = step[:240]
            entry["updated_at"] = now
            entry["completed_at"] = now
            entry["_ended_mono"] = time.monotonic()
            lvl = "ok" if entry["status"] == "completed" else "err"
            if log:
                entry["logs"].append({"ts": _hhmmss(), "level": lvl, "msg": log[:320]})
            else:
                entry["logs"].append({"ts": _hhmmss(), "level": lvl, "msg": step[:320]})
            if len(entry["logs"]) > MAX_LOGS_PER_ACTIVITY:
                entry["logs"] = entry["logs"][-MAX_LOGS_PER_ACTIVITY:]
            if metrics:
                entry["metrics"].update(metrics)
            snap = self._snapshot(entry)
            org_id = entry["org_id"]
        ws_manager.publish_sync(org_id, "activity_update", snap)
        return snap

    def list_org(self, org_id: str, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            dq = self._org_order.get(org_id)
            if not dq:
                return []
            out: list[dict[str, Any]] = []
            for aid in list(dq)[:limit]:
                entry = self._by_id.get(aid)
                if entry:
                    out.append(self._snapshot(entry))
            return out

    def clear_completed(self, org_id: str) -> int:
        removed = 0
        with self._lock:
            dq = self._org_order.get(org_id)
            if not dq:
                return 0
            keep: deque[str] = deque()
            for aid in dq:
                entry = self._by_id.get(aid)
                if entry and entry["status"] == "running":
                    keep.append(aid)
                else:
                    self._by_id.pop(aid, None)
                    removed += 1
            self._org_order[org_id] = keep
        return removed


activity_tracker = ActivityTracker()
