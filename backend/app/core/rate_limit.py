"""Sliding-window rate limiting helper for FastAPI endpoints."""

from collections import defaultdict
import time
from typing import Dict, List

from fastapi import HTTPException, Request, status


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._hits: Dict[str, List[float]] = defaultdict(list)

    def check(self, key: str, max_per_minute: int) -> None:
        now = time.monotonic()
        cutoff = now - 60.0
        entries = [t for t in self._hits[key] if t > cutoff]
        if len(entries) >= max_per_minute:
            self._hits[key] = entries
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait before retrying.",
            )
        entries.append(now)
        self._hits[key] = entries


rate_limiter = SlidingWindowRateLimiter()


def rate_limit(max_per_minute: int = 60):
    def _dep(request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        route_key = f"{client_ip}:{request.url.path}"
        rate_limiter.check(route_key, max_per_minute)

    return _dep
