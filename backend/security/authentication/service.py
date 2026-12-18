from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from datetime import datetime, timezone


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token(prefix: str = "pm") -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


class SlidingWindowRateLimiter:
    """Simple in-memory per-device/client sliding window rate limiter."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        bucket = self._buckets[key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return False
        bucket.append(now)
        return True


def verify_device_token(conn: sqlite3.Connection, device_id: str, token: str) -> bool:
    row = conn.execute(
        "SELECT token_hash, revoked FROM paired_devices WHERE id = ?",
        (device_id,),
    ).fetchone()
    if row is None or int(row["revoked"]) == 1:
        return False
    expected = row["token_hash"]
    presented = hash_token(token)
    if not hmac.compare_digest(expected, presented):
        return False
    conn.execute(
        "UPDATE paired_devices SET last_seen_at = ? WHERE id = ?",
        (datetime.now(timezone.utc).isoformat(), device_id),
    )
    return True
