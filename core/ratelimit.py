"""Shared rate limiter for concurrent LLM calls.

Replaces the fixed `time.sleep(5)` the pipeline used to run between every
chunk. Requests are spaced by a minimum interval derived from a requests-per-
minute budget, which lets several workers run in parallel while still staying
under a provider's limit. When a provider does push back with a 429, the
limiter widens the interval instead of the caller sleeping blindly.
"""
import random
import threading
import time


class RateLimiter:
    def __init__(self, rpm: int, max_interval: float = 12.0):
        self._base = 60.0 / rpm if rpm and rpm > 0 else 0.0
        self._interval = self._base
        self._max_interval = max_interval
        self._next_slot = 0.0
        self._lock = threading.Lock()

    def acquire(self) -> None:
        """Block until this caller is allowed to start a request."""
        if self._interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next_slot)
            self._next_slot = slot + self._interval
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)

    def penalize(self, cooldown: float = 5.0) -> None:
        """Called after a rate-limit rejection: widen the interval and push the
        next slot out so every worker backs off, not just this one."""
        with self._lock:
            if self._interval <= 0:
                self._interval = 1.0
            self._interval = min(self._interval * 1.5, self._max_interval)
            self._next_slot = max(self._next_slot, time.monotonic()) + cooldown

    def relax(self) -> None:
        """Called after a clean success: drift back toward the base interval so
        one transient 429 does not slow the rest of the scan permanently."""
        with self._lock:
            if self._interval > self._base:
                self._interval = max(self._base, self._interval * 0.95)

    @property
    def interval(self) -> float:
        return self._interval


def backoff_delay(attempt: int, base: float = 2.0, cap: float = 30.0) -> float:
    """Exponential backoff with jitter, so retrying workers do not resynchronise."""
    raw = min(cap, base * (2 ** attempt))
    return raw * (0.5 + random.random() * 0.5)
