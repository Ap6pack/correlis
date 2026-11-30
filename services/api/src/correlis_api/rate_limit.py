"""Per-principal request rate limiting.

A token bucket per authenticated principal: an operator, or a tenant-scoped
collector. Keys are principals, not credentials, so issuing extra tokens does not
raise a principal's budget. Buckets live in process memory: each API process
enforces its own budget, and a restart resets them.
"""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Hashable
from dataclasses import dataclass

from fastapi import HTTPException

RATE_LIMITED = {
    "code": "rate_limited",
    "message": "Too many requests for this principal; retry after the indicated delay.",
}


@dataclass(frozen=True, slots=True)
class RateDecision:
    allowed: bool
    retry_after_seconds: int = 0


class TokenBucketLimiter:
    """Thread-safe token buckets that refill at ``per_minute / 60`` tokens per second."""

    def __init__(
        self,
        *,
        per_minute: int,
        burst: int,
        max_keys: int = 100_000,
        clock: Callable[[], float] = time.monotonic,
    ):
        if per_minute < 1 or burst < 1 or max_keys < 1:
            raise ValueError("per_minute, burst, and max_keys must be positive")
        self.rate = per_minute / 60.0
        self.burst = float(burst)
        self.max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: OrderedDict[Hashable, tuple[float, float]] = OrderedDict()

    def check(self, key: Hashable) -> RateDecision:
        now = self._clock()
        with self._lock:
            tokens, updated = self._buckets.pop(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - updated) * self.rate)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                allowed, retry = True, 0
            else:
                self._buckets[key] = (tokens, now)
                allowed, retry = False, max(1, math.ceil((1.0 - tokens) / self.rate))
            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
        return RateDecision(allowed, retry)


def enforce(limiter: TokenBucketLimiter | None, key: Hashable) -> None:
    """Raise ``429`` with ``Retry-After`` when ``key`` has exhausted its budget."""

    if limiter is None:
        return
    decision = limiter.check(key)
    if not decision.allowed:
        raise HTTPException(
            status_code=429,
            detail=RATE_LIMITED,
            headers={"Retry-After": str(decision.retry_after_seconds)},
        )


def install_rate_limiters(state, settings) -> None:
    """Attach operator and collector limiters to ``app.state`` (``None`` when disabled)."""

    if not settings.rate_limit_enabled:
        state.operator_rate_limiter = None
        state.collector_rate_limiter = None
        return
    state.operator_rate_limiter = TokenBucketLimiter(
        per_minute=settings.operator_rate_limit_per_minute,
        burst=settings.operator_rate_limit_burst,
    )
    state.collector_rate_limiter = TokenBucketLimiter(
        per_minute=settings.collector_rate_limit_per_minute,
        burst=settings.collector_rate_limit_burst,
    )
