"""Shared WebSocket broadcast bridge between /ws/security-events and /ws/monitoring."""

from typing import Any

from ..websocket.manager import ws_manager


async def broadcast_security_event_both(event_type: str, payload: Any, sec_ws_manager: Any) -> None:
    await sec_ws_manager.broadcast(event_type, payload)
    await ws_manager.broadcast(event_type, payload)
