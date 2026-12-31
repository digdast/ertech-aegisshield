"""Organization-scoped real-time WebSocket hub for ERTech AegisShield SOC dashboard."""

from __future__ import annotations

import asyncio
import json
import threading
from collections import defaultdict
from typing import Any

from fastapi import WebSocket


class WSManager:
    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, org_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        with self._lock:
            self._connections[org_id].add(websocket)

    def disconnect(self, org_id: str, websocket: WebSocket) -> None:
        with self._lock:
            if org_id in self._connections:
                self._connections[org_id].discard(websocket)
                if not self._connections[org_id]:
                    del self._connections[org_id]

    async def broadcast_org(self, org_id: str, event_type: str, payload: dict[str, Any]) -> None:
        message = json.dumps({"type": event_type, "data": payload})
        with self._lock:
            targets = list(self._connections.get(org_id, ()))
        dead: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        if dead:
            with self._lock:
                for ws in dead:
                    self._connections.get(org_id, set()).discard(ws)

    def publish_sync(self, org_id: str, event_type: str, payload: dict[str, Any]) -> None:
        """Fire-and-forget broadcast callable from sync threads or background scanners."""
        loop = self._loop
        if loop and loop.is_running():
            asyncio.run_coroutine_threadsafe(self.broadcast_org(org_id, event_type, payload), loop)


ws_manager = WSManager()
