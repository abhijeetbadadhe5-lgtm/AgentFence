"""Failed-login throttling.

Counts failed sign-in attempts per key (client address plus the account being targeted).
After `max_failures` within `window_seconds`, further attempts for that key are refused with
429 until the window passes. A successful login clears the key.

This state lives in process memory. With several worker processes, each one keeps its own
counters, so the effective limit is multiplied by the worker count. Use a shared store
(for example Redis) for multi-process deployments.
"""
import threading
import time
from collections import deque
from typing import Callable, Deque, Dict, Optional


class LoginThrottle:
    def __init__(self, max_failures: int, window_seconds: int, clock: Callable[[], float] = time.monotonic):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._clock = clock
        self._failures: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> Deque[float]:
        """Drop expired attempts for one key and return its (possibly empty) deque.
        Never removes the key itself, so the caller's deque stays attached to the dict."""
        attempts = self._failures.setdefault(key, deque())
        while attempts and now - attempts[0] >= self.window_seconds:
            attempts.popleft()
        return attempts

    def _sweep(self, now: float) -> None:
        """Remove keys with no recent failures. Called periodically to bound memory."""
        for key in list(self._failures):
            if not self._prune(key, now):
                del self._failures[key]

    def retry_after(self, key: str) -> Optional[int]:
        """Seconds until the key may try again, or None if it is not blocked."""
        with self._lock:
            now = self._clock()
            attempts = self._prune(key, now)
            if not attempts:
                self._failures.pop(key, None)
            if len(attempts) < self.max_failures:
                return None
            return max(1, int(self.window_seconds - (now - attempts[0])) + 1)

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self._clock()
            self._prune(key, now).append(now)
            if len(self._failures) > 1000:
                self._sweep(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
