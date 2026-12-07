"""WebSocket connection manager with heartbeat and optional category/severity filtering."""

import asyncio
from datetime import datetime, timezone
import json
from typing import Any, Dict, Optional

from fastapi import WebSocket


class MonitoringWebSocketManager:
    def __init__(self) -> None:
        self._connections: Dict[WebSocket, Dict[str, Optional[str]]] = {}
        self._lock = asyncio.Lock()

    async def connect(
        self,
        websocket: WebSocket,
        *,
        category: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections[websocket] = {
                "category": category.lower() if category else None,
                "severity": severity.lower() if severity else None,
            }

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.pop(websocket, None)

    async def broadcast(
        self,
        event_type: str,
        payload: Any,
        *,
        category: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> None:
        message = json.dumps(
            {
                "type": event_type,
                "payload": payload,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
            default=str,
        )
        async with self._lock:
            targets = list(self._connections.items())

        stale: list[WebSocket] = []
        for ws, filt in targets:
            if filt.get("category") and category and filt["category"] != category.lower():
                continue
            if filt.get("severity") and severity and filt["severity"] != severity.lower():
                continue
            try:
                await ws.send_text(message)
            except Exception:
                stale.append(ws)

        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections.pop(ws, None)

    @property
    def active_count(self) -> int:
        return len(self._connections)


ws_manager = MonitoringWebSocketManager()
