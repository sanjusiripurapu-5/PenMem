from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from apps.collector.agent.config import CollectorConfig
from shared.event_contracts import EventEnvelope


class OfflineEventQueue:
    """Persistent local SQLite buffer for collector events when desktop receiver is unreachable."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_events (
                    event_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    def enqueue(self, envelope: EventEnvelope, error: str | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO pending_events (event_id, payload_json, attempts, last_error, created_at)
                VALUES (?, ?, 1, ?, ?)
                """,
                (
                    envelope.event_id,
                    envelope.model_dump_json(),
                    error,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def list_pending(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM pending_events ORDER BY created_at ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_delivered(self, event_id: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM pending_events WHERE event_id = ?", (event_id,))

    def record_failure(self, event_id: str, error: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE pending_events SET attempts = attempts + 1, last_error = ? WHERE event_id = ?",
                (error, event_id),
            )


def send_event(
    cfg: CollectorConfig,
    envelope: EventEnvelope,
    *,
    verify_tls: bool = True,
) -> dict[str, Any]:
    url = f"{cfg.server_url.rstrip('/')}/api/v1/collector/events"
    headers = {
        "X-Device-Id": cfg.device_id,
        "Authorization": f"Bearer {cfg.device_token}",
        "Content-Type": "application/json",
    }
    with httpx.Client(timeout=10.0, verify=verify_tls) as client:
        resp = client.post(url, content=envelope.model_dump_json(), headers=headers)
        resp.raise_for_status()
        return resp.json()


def deliver_or_buffer(
    cfg: CollectorConfig,
    queue: OfflineEventQueue,
    envelope: EventEnvelope,
    *,
    verify_tls: bool = True,
) -> tuple[bool, str]:
    try:
        ack = send_event(cfg, envelope, verify_tls=verify_tls)
        return True, f"Delivered (activity={ack.get('activity_id')}, scope={ack.get('scope_decision')})"
    except Exception as exc:
        queue.enqueue(envelope, str(exc))
        return False, f"Buffered locally for retry ({exc})"


def flush_queue(
    cfg: CollectorConfig,
    queue: OfflineEventQueue,
    *,
    verify_tls: bool = True,
) -> dict[str, int]:
    pending = queue.list_pending()
    delivered = 0
    failed = 0
    for row in pending:
        try:
            env = EventEnvelope.model_validate_json(row["payload_json"])
            send_event(cfg, env, verify_tls=verify_tls)
            queue.mark_delivered(row["event_id"])
            delivered += 1
        except Exception as exc:
            queue.record_failure(row["event_id"], str(exc))
            failed += 1
    return {"delivered": delivered, "failed": failed}
