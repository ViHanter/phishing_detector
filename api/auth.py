"""API key authentication and a minimal in-memory rate limiter.

Authentication is opt-in: when ``API_KEY`` is not set the service stays in
local/offline mode so tests and single-user deployments keep working.  When it
is set, protected routers require the ``X-API-Key`` header.
"""
from __future__ import annotations

import time
from collections import defaultdict, deque

from fastapi import Header, HTTPException

from core.config import API_KEY, RATE_LIMIT_PER_MINUTE


def require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    if not API_KEY:
        return None
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Неверный или отсутствующий X-API-Key")
    return x_api_key


class RateLimitMiddleware:
    """Fixed-window-ish limiter; disabled when ``RATE_LIMIT_PER_MINUTE == 0``."""

    def __init__(self, app, *, limit: int = RATE_LIMIT_PER_MINUTE, window_seconds: int = 60):
        self.app = app
        self.limit = limit
        self.window = window_seconds
        self.hits: dict[str, deque[float]] = defaultdict(deque)

    async def __call__(self, scope, receive, send):
        if self.limit <= 0 or scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        key = client[0] if client else "unknown"
        now = time.monotonic()
        bucket = self.hits[key]
        while bucket and now - bucket[0] > self.window:
            bucket.popleft()
        if len(bucket) >= self.limit:
            from starlette.responses import JSONResponse

            response = JSONResponse({"detail": "Превышен лимит запросов"}, status_code=429)
            await response(scope, receive, send)
            return
        bucket.append(now)
        await self.app(scope, receive, send)
