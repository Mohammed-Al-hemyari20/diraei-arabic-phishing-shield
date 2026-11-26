from __future__ import annotations
import time
from collections import defaultdict, deque
from typing import Deque, Dict


class SlidingWindowRateLimiter:
    """Configurable per-client rate limiter (default: 30 requests / 60 seconds)."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def allow(self, client_key: str, now: float | None = None) -> bool:
        ts = now if now is not None else time.monotonic()
        bucket = self._hits[client_key]
        cutoff = ts - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return False
        bucket.append(ts)
        return True

    def reset(self) -> None:
        self._hits.clear()
