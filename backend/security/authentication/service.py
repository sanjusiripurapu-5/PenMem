from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from collections import OrderedDict, deque
from datetime import datetime, timezone


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token(prefix: str = "pm") -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


class SlidingWindowRateLimiter:
    """Memory-bounded per-key sliding window rate limiter with LRU eviction."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60, max_keys: int = 4096) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds

        if key in self._buckets:
            bucket = self._buckets[key]
            self._buckets.move_to_end(key)
        else:
            # Evict expired/oldest buckets before allocating
            while len(self._buckets) >= self.max_keys:
                self._buckets.popitem(last=False)
            bucket = deque()
            self._buckets[key] = bucket

        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return False
        bucket.append(now)
        return True


def verify_device_token(
    conn: sqlite3.Connection, device_id: str, token: str
) -> tuple[bool, list[str]]:
    """Verify paired device credential and return (is_valid, allowed_engagement_ids)."""
    row = conn.execute(
        "SELECT token_hash, revoked, allowed_engagement_ids_json FROM paired_devices WHERE id = ?",
        (device_id,),
    ).fetchone()
    if row is None or int(row["revoked"]) == 1:
        return False, []
    expected = row["token_hash"]
    presented = hash_token(token)
    if not hmac.compare_digest(expected, presented):
        return False, []
    conn.execute(
        "UPDATE paired_devices SET last_seen_at = ? WHERE id = ?",
        (datetime.now(timezone.utc).isoformat(), device_id),
    )
    allowed = json.loads(row["allowed_engagement_ids_json"] or "[]")
    return True, [str(x) for x in allowed]
