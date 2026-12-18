from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.security.audit.service import record_audit_event
from shared.schemas import (
    Engagement,
    EngagementCreate,
    EngagementStatus,
    EngagementType,
    EngagementUpdate,
)


def _row_to_engagement(row: sqlite3.Row) -> Engagement:
    return Engagement(
        id=row["id"],
        name=row["name"],
        engagement_type=EngagementType(row["engagement_type"]),
        description=row["description"],
        status=EngagementStatus(row["status"]),
        authorization_notes=row["authorization_notes"],
        client_reference=row["client_reference"],
        approved_window=row["approved_window"],
        rules_of_engagement=row["rules_of_engagement"],
        contact_notes=row["contact_notes"],
        ai_cloud_opt_in=bool(row["ai_cloud_opt_in"]),
        is_deleted=bool(row["is_deleted"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def create_engagement(
    conn: sqlite3.Connection, payload: EngagementCreate, *, actor: str = "user"
) -> Engagement:
    eng_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    conn.execute(
        """
        INSERT INTO engagements (
            id, name, engagement_type, description, status, authorization_notes,
            client_reference, approved_window, rules_of_engagement, contact_notes,
            ai_cloud_opt_in, is_deleted, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """,
        (
            eng_id,
            payload.name,
            payload.engagement_type.value,
            payload.description,
            payload.status.value,
            payload.authorization_notes,
            payload.client_reference,
            payload.approved_window,
            payload.rules_of_engagement,
            payload.contact_notes,
            1 if payload.ai_cloud_opt_in else 0,
            now.isoformat(),
            now.isoformat(),
        ),
    )
    record_audit_event(
        conn,
        actor=actor,
        action="engagement.create",
        object_type="engagement",
        object_id=eng_id,
        engagement_id=eng_id,
        metadata={"name": payload.name, "type": payload.engagement_type.value},
    )
    return get_engagement(conn, eng_id)  # type: ignore[return-value]


def list_engagements(
    conn: sqlite3.Connection, *, include_archived: bool = True
) -> list[Engagement]:
    if include_archived:
        rows = conn.execute(
            "SELECT * FROM engagements WHERE is_deleted = 0 ORDER BY updated_at DESC"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM engagements WHERE is_deleted = 0 AND status != 'archived' ORDER BY updated_at DESC"
        ).fetchall()
    return [_row_to_engagement(row) for row in rows]


def get_engagement(conn: sqlite3.Connection, engagement_id: str) -> Engagement | None:
    row = conn.execute(
        "SELECT * FROM engagements WHERE id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchone()
    return _row_to_engagement(row) if row else None


def update_engagement(
    conn: sqlite3.Connection,
    engagement_id: str,
    payload: EngagementUpdate,
    *,
    actor: str = "user",
) -> Engagement | None:
    existing = get_engagement(conn, engagement_id)
    if not existing:
        return None

    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        return existing

    fields: list[str] = []
    values: list[Any] = []
    for key, val in updates.items():
        if key in ("engagement_type", "status") and val is not None:
            fields.append(f"{key} = ?")
            values.append(val.value)
        elif key == "ai_cloud_opt_in" and val is not None:
            fields.append("ai_cloud_opt_in = ?")
            values.append(1 if val else 0)
        else:
            fields.append(f"{key} = ?")
            values.append(val)

    now = datetime.now(timezone.utc).isoformat()
    fields.append("updated_at = ?")
    values.append(now)
    values.append(engagement_id)

    conn.execute(
        f"UPDATE engagements SET {', '.join(fields)} WHERE id = ? AND is_deleted = 0",
        values,
    )
    record_audit_event(
        conn,
        actor=actor,
        action="engagement.update",
        object_type="engagement",
        object_id=engagement_id,
        engagement_id=engagement_id,
        metadata={"updated_fields": sorted(updates.keys())},
    )
    return get_engagement(conn, engagement_id)


def archive_engagement(
    conn: sqlite3.Connection, engagement_id: str, *, actor: str = "user"
) -> Engagement | None:
    return update_engagement(
        conn,
        engagement_id,
        EngagementUpdate(status=EngagementStatus.ARCHIVED),
        actor=actor,
    )


def reopen_engagement(
    conn: sqlite3.Connection, engagement_id: str, *, actor: str = "user"
) -> Engagement | None:
    return update_engagement(
        conn,
        engagement_id,
        EngagementUpdate(status=EngagementStatus.ACTIVE),
        actor=actor,
    )


def soft_delete_engagement(
    conn: sqlite3.Connection, engagement_id: str, *, actor: str = "user"
) -> bool:
    existing = get_engagement(conn, engagement_id)
    if not existing:
        return False
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "UPDATE engagements SET is_deleted = 1, updated_at = ? WHERE id = ?",
        (now, engagement_id),
    )
    record_audit_event(
        conn,
        actor=actor,
        action="engagement.soft_delete",
        object_type="engagement",
        object_id=engagement_id,
        engagement_id=engagement_id,
        metadata={"name": existing.name},
    )
    return True


def get_engagement_overview(
    conn: sqlite3.Connection, engagement_id: str
) -> dict[str, Any] | None:
    eng = get_engagement(conn, engagement_id)
    if not eng:
        return None

    scope_allow = conn.execute(
        "SELECT COUNT(*) AS c FROM scope_entries WHERE engagement_id = ? AND exclusion_flag = 0",
        (engagement_id,),
    ).fetchone()["c"]
    scope_exclude = conn.execute(
        "SELECT COUNT(*) AS c FROM scope_entries WHERE engagement_id = ? AND exclusion_flag = 1",
        (engagement_id,),
    ).fetchone()["c"]
    assets_count = conn.execute(
        "SELECT COUNT(*) AS c FROM assets WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchone()["c"]
    activities_count = conn.execute(
        "SELECT COUNT(*) AS c FROM activities WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchone()["c"]
    findings_open = conn.execute(
        "SELECT COUNT(*) AS c FROM findings WHERE engagement_id = ? AND is_deleted = 0 AND status != 'closed'",
        (engagement_id,),
    ).fetchone()["c"]
    findings_unverified = conn.execute(
        "SELECT COUNT(*) AS c FROM findings WHERE engagement_id = ? AND is_deleted = 0 AND validation_status IN ('unverified', 'needs_validation')",
        (engagement_id,),
    ).fetchone()["c"]
    pending_tasks = conn.execute(
        "SELECT COUNT(*) AS c FROM notes_tasks WHERE engagement_id = ? AND is_deleted = 0 AND item_type = 'task' AND status IN ('open', 'in_progress')",
        (engagement_id,),
    ).fetchone()["c"]
    evidence_count = conn.execute(
        "SELECT COUNT(*) AS c FROM evidence WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchone()["c"]

    recent_activities = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, activity_type, title, source_tool, target, scope_decision, created_at
            FROM activities
            WHERE engagement_id = ? AND is_deleted = 0
            ORDER BY created_at DESC
            LIMIT 5
            """,
            (engagement_id,),
        ).fetchall()
    ]
    recent_assets = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, asset_type, original_value, canonical_value, last_seen_at
            FROM assets
            WHERE engagement_id = ? AND is_deleted = 0
            ORDER BY last_seen_at DESC
            LIMIT 5
            """,
            (engagement_id,),
        ).fetchall()
    ]
    open_findings = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, title, severity, validation_status, status, updated_at
            FROM findings
            WHERE engagement_id = ? AND is_deleted = 0 AND status != 'closed'
            ORDER BY updated_at DESC
            LIMIT 5
            """,
            (engagement_id,),
        ).fetchall()
    ]
    open_tasks = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, title, status, due_date, updated_at
            FROM notes_tasks
            WHERE engagement_id = ? AND is_deleted = 0 AND item_type = 'task' AND status IN ('open', 'in_progress')
            ORDER BY updated_at DESC
            LIMIT 5
            """,
            (engagement_id,),
        ).fetchall()
    ]

    last_known_summary = (
        f"Engagement '{eng.name}' ({eng.status.value}): {scope_allow} allowed scope entries, "
        f"{scope_exclude} exclusions, {assets_count} assets, {activities_count} activities, "
        f"{findings_open} open findings ({findings_unverified} awaiting validation), "
        f"{pending_tasks} pending tasks, {evidence_count} evidence items."
    )

    return {
        "engagement": eng.model_dump(mode="json"),
        "counts": {
            "scope_allow": scope_allow,
            "scope_exclude": scope_exclude,
            "assets": assets_count,
            "activities": activities_count,
            "findings_open": findings_open,
            "findings_unverified": findings_unverified,
            "pending_tasks": pending_tasks,
            "evidence": evidence_count,
        },
        "last_known_summary": last_known_summary,
        "recent_activities": recent_activities,
        "recent_assets": recent_assets,
        "open_findings": open_findings,
        "open_tasks": open_tasks,
    }
