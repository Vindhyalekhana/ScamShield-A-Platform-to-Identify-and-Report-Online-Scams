from collections import defaultdict, deque
import os
import threading
import time
from fastapi import HTTPException, Request


def _get_int_env(name: str, default: int) -> int:
    raw = os.getenv(name, str(default)).strip()
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


class SlidingWindowRateLimiter:
    """
    Thread-safe in-memory sliding-window rate limiter keyed by bucket and client IP.

    Limitation: State is stored per Python worker process and resets on restart;
    multi-worker deployments require an external shared store (e.g., Redis).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def _prune(self, key: tuple[str, str], cutoff: float) -> deque[float]:
        timestamps = self._hits[key]
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        return timestamps

    def check(self, bucket: str, client_ip: str, max_requests: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_ip)

        with self._lock:
            timestamps = self._prune(key, cutoff)

            if len(timestamps) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - timestamps[0])) + 1)
                raise HTTPException(
                    status_code=429,
                    detail="Rate limit exceeded. Please try again later.",
                    headers={"Retry-After": str(retry_after)},
                )

            timestamps.append(now)

    def ensure_under_limit(
        self, bucket: str, client_ip: str, max_attempts: int, window_seconds: int
    ) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_ip)

        with self._lock:
            timestamps = self._prune(key, cutoff)
            if len(timestamps) >= max_attempts:
                retry_after = max(1, int(window_seconds - (now - timestamps[0])) + 1)
                raise HTTPException(
                    status_code=429,
                    detail="Too many failed authentication attempts. Please try again later.",
                    headers={"Retry-After": str(retry_after)},
                )

    def record_event(self, bucket: str, client_ip: str, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_ip)

        with self._lock:
            timestamps = self._prune(key, cutoff)
            timestamps.append(now)


rate_limiter = SlidingWindowRateLimiter()


def limit_analyze(request: Request) -> None:
    max_requests = _get_int_env("ANALYZE_RATE_LIMIT", 30)
    window = _get_int_env("RATE_LIMIT_WINDOW_SECONDS", 60)
    client_ip = request.client.host if request.client else "unknown"
    rate_limiter.check("analyze", client_ip, max_requests, window)


def limit_report(request: Request) -> None:
    max_requests = _get_int_env("REPORT_RATE_LIMIT", 10)
    window = _get_int_env("RATE_LIMIT_WINDOW_SECONDS", 60)
    client_ip = request.client.host if request.client else "unknown"
    rate_limiter.check("report", client_ip, max_requests, window)


def check_admin_auth_limit(request: Request) -> None:
    max_failures = _get_int_env("ADMIN_AUTH_MAX_FAILURES", 5)
    window = _get_int_env("ADMIN_AUTH_WINDOW_SECONDS", 60)
    client_ip = request.client.host if request.client else "unknown"
    rate_limiter.ensure_under_limit("admin_auth_fail", client_ip, max_failures, window)


def record_admin_auth_failure(request: Request) -> None:
    window = _get_int_env("ADMIN_AUTH_WINDOW_SECONDS", 60)
    client_ip = request.client.host if request.client else "unknown"
    rate_limiter.record_event("admin_auth_fail", client_ip, window)
