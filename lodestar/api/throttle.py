"""Brute-force protection for API-key sign-in.

Counts failed /login posts and rejected X-API-Key headers per client address in a sliding window. Once a client
reaches the limit, every key attempt from it gets 429 with Retry-After until the window slides past, even with a
valid key, so guessing cannot continue at network speed.

The counter is per process. Deployments with several replicas keep this as the second layer and rate-limit at the
edge as well (AWS WAF rate rule, Azure Front Door / Application Gateway WAF, Cloud Armor, ingress-nginx
limit-rps) - the shipped templates do.

env:
  LODESTAR_AUTH_MAX_FAILURES     failed attempts allowed per window (default 10; 0 disables)
  LODESTAR_AUTH_WINDOW_SECONDS   window length (default 300)
"""
from __future__ import annotations

import os
import threading
import time
from collections import deque

from fastapi import HTTPException, Request

_MAX_TRACKED = 10_000                 # bound memory under a spray from many addresses


class AuthThrottle:
    def __init__(self) -> None:
        self._fails: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def limits() -> tuple[int, float]:
        return (int(os.environ.get("LODESTAR_AUTH_MAX_FAILURES", 10)),
                float(os.environ.get("LODESTAR_AUTH_WINDOW_SECONDS", 300)))

    @staticmethod
    def client(request: Request) -> str:
        # request.client is the peer address, or X-Forwarded-For when uvicorn trusts the proxy (--forwarded-allow-ips)
        return request.client.host if request.client else "unknown"

    def _recent(self, who: str, now: float, window: float) -> deque[float]:
        q = self._fails.get(who)
        if q is None:
            return deque()
        while q and q[0] <= now - window:
            q.popleft()
        if not q:
            self._fails.pop(who, None)
        return q

    def check(self, request: Request) -> None:
        """Raise 429 when this client has used up its failed attempts."""
        limit, window = self.limits()
        if limit <= 0:
            return
        now = time.monotonic()
        with self._lock:
            q = self._recent(self.client(request), now, window)
            if len(q) >= limit:
                retry = max(1, int(q[0] + window - now) + 1)
                raise HTTPException(429, "Too many failed sign-in attempts - try again later",
                                    headers={"Retry-After": str(retry)})

    def fail(self, request: Request) -> None:
        limit, window = self.limits()
        if limit <= 0:
            return
        now = time.monotonic()
        with self._lock:
            who = self.client(request)
            q = self._recent(who, now, window)
            if who not in self._fails:
                if len(self._fails) >= _MAX_TRACKED:            # drop the oldest entry
                    self._fails.pop(next(iter(self._fails)))
                self._fails[who] = q
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._fails.clear()


throttle = AuthThrottle()
