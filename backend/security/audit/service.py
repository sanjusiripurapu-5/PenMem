from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from shared.schemas import AuditEvent


def record_audit_event(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    object_type: str,
    object_id: str | None = None,
    engagement_id: str | None = None,
    outcome: Literal["success", "denied", "error"] = "success",
    metadata: dict[str, Any] | None = None,
) -> AuditEvent:
    event_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    safe_meta = metadata or {}
    conn.execute(
        """
        INSERT INTO audit_events (id, engagement_id, actor, action, object_type, object_id, outcome, metadata_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_id,
            engagement_id,
            actor,
            action,
            object_type,
            object_id,
            outcome,
            json.dumps(safe_meta),
            now.isoformat(),
        ),
    )
    return AuditEvent(
        id=event_id,
        engagement_id=engagement_id,
        actor=actor,
        action=action,
        object_type=object_type,
        object_id=object_id,
        outcome=outcome,
        metadata=safe_meta,
        created_at=now,
    )


def list_audit_events(
    conn: sqlite3.Connection,
    *,
    engagement_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[AuditEvent]:
    if engagement_id:
        rows = conn.execute(
            """
            SELECT * FROM audit_events
            WHERE engagement_id = ?
            ORDER BY created_at DESC
            LIMIT ? OFFSET ?
            """,
            (engagement_id, limit, offset),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT * FROM audit_events
            ORDER BY created_at DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()

    return [
        AuditEvent(
            id=row["id"],
            engagement_id=row["engagement_id"],
            actor=row["actor"],
            action=row["action"],
            object_type=row["object_type"],
            object_id=row["object_id"],
            outcome=row["outcome"],
            metadata=json.loads(row["metadata_json"] or "{}"),
            created_at=datetime.fromisoformat(row["created_at"]),
        )
        for row in rows
    ]
