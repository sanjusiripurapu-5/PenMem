from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.core.scope.service import validate_target_against_scope
from backend.database.repositories.fts import delete_fts_record, upsert_fts_record
from backend.security.audit.service import record_audit_event
from backend.security.redaction.service import redact_text
from shared.schemas import (
    Activity,
    ActivityCreate,
    ActivityType,
    ActivityUpdate,
    NoteTask,
    NoteTaskCreate,
    NoteTaskStatus,
    NoteTaskUpdate,
    RetentionMode,
    ScopeDecision,
)


def _row_to_activity(row: sqlite3.Row) -> Activity:
    return Activity(
        id=row["id"],
        engagement_id=row["engagement_id"],
        activity_type=ActivityType(row["activity_type"]),
        title=row["title"],
        source_tool=row["source_tool"],
        target=row["target"],
        command_redacted=row["command_redacted"],
        output_redacted=row["output_redacted"],
        output_ref=row["output_ref"],
        retention_mode=RetentionMode(row["retention_mode"]),
        exit_code=row["exit_code"],
        started_at=datetime.fromisoformat(row["started_at"]) if row["started_at"] else None,
        ended_at=datetime.fromisoformat(row["ended_at"]) if row["ended_at"] else None,
        exclude_from_ai=bool(row["exclude_from_ai"]),
        notes=row["notes"],
        scope_decision=ScopeDecision(row["scope_decision"]),
        provenance_json=json.loads(row["provenance_json"] or "{}"),
        created_at=datetime.fromisoformat(row["created_at"]),
    )


def _sync_activity_fts(conn: sqlite3.Connection, act: Activity) -> None:
    body_parts = [
        act.source_tool or "",
        act.target or "",
        act.command_redacted or "",
        act.output_redacted or "",
        act.notes or "",
    ]
    upsert_fts_record(
        conn,
        entity_id=act.id,
        engagement_id=act.engagement_id,
        entity_type="activity",
        title=act.title,
        body=" ".join(p for p in body_parts if p),
        subtitle=f"{act.activity_type.value} · {act.source_tool or 'manual'}",
        created_at=act.created_at.isoformat(),
    )


def create_activity(
    conn: sqlite3.Connection,
    engagement_id: str,
    payload: ActivityCreate,
    *,
    provenance: dict[str, Any] | None = None,
    output_ref: str | None = None,
    actor: str = "user",
) -> Activity:
    act_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)

    cmd_res = redact_text(payload.command_raw)
    cmd_stored = cmd_res.text if payload.command_raw else None

    if payload.retention_mode == RetentionMode.METADATA_ONLY:
        out_stored = None
        out_redacted_hits = 0
    elif payload.retention_mode == RetentionMode.FULL:
        # Even in full mode, apply secret redaction before FTS indexing; keep redacted copy
        out_res = redact_text(payload.output_raw)
        out_stored = payload.output_raw
        out_redacted_hits = out_res.redacted_count
    else:
        out_res = redact_text(payload.output_raw)
        out_stored = out_res.text if payload.output_raw else None
        out_redacted_hits = out_res.redacted_count

    notes_res = redact_text(payload.notes)
    notes_stored = notes_res.text if payload.notes else None

    scope_decision = ScopeDecision.UNKNOWN
    if payload.target:
        scope_decision = validate_target_against_scope(conn, engagement_id, payload.target).decision

    prov = dict(provenance or {})
    prov.setdefault("capture_method", "manual")
    prov["redacted_secrets_count"] = cmd_res.redacted_count + out_redacted_hits + notes_res.redacted_count

    conn.execute(
        """
        INSERT INTO activities (
            id, engagement_id, activity_type, title, source_tool, target,
            command_redacted, output_redacted, output_ref, retention_mode,
            exit_code, started_at, ended_at, exclude_from_ai, notes,
            scope_decision, provenance_json, is_deleted, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (
            act_id,
            engagement_id,
            payload.activity_type.value,
            payload.title,
            payload.source_tool,
            payload.target,
            cmd_stored,
            out_stored,
            output_ref,
            payload.retention_mode.value,
            payload.exit_code,
            payload.started_at.isoformat() if payload.started_at else None,
            payload.ended_at.isoformat() if payload.ended_at else None,
            1 if payload.exclude_from_ai else 0,
            notes_stored,
            scope_decision.value,
            json.dumps(prov),
            now.isoformat(),
        ),
    )

    act = get_activity(conn, engagement_id, act_id)
    assert act is not None
    # Index redacted text in FTS5 even if retention_mode == full so secrets aren't indexed raw
    fts_body = " ".join(
        p
        for p in [
            act.source_tool or "",
            act.target or "",
            act.command_redacted or "",
            redact_text(act.output_redacted).text if act.output_redacted else "",
            act.notes or "",
        ]
        if p
    )
    upsert_fts_record(
        conn,
        entity_id=act.id,
        engagement_id=act.engagement_id,
        entity_type="activity",
        title=act.title,
        body=fts_body,
        subtitle=f"{act.activity_type.value} · {act.source_tool or 'manual'}",
        created_at=act.created_at.isoformat(),
    )
    record_audit_event(
        conn,
        actor=actor,
        action="activity.create",
        object_type="activity",
        object_id=act_id,
        engagement_id=engagement_id,
        metadata={"activity_type": payload.activity_type.value, "source_tool": payload.source_tool},
    )
    return act


def get_activity(conn: sqlite3.Connection, engagement_id: str, activity_id: str) -> Activity | None:
    row = conn.execute(
        "SELECT * FROM activities WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (activity_id, engagement_id),
    ).fetchone()
    return _row_to_activity(row) if row else None


def list_activities(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    activity_type: str | None = None,
    source_tool: str | None = None,
    target_contains: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Activity], int]:
    where = ["engagement_id = ?", "is_deleted = 0"]
    params: list[Any] = [engagement_id]
    if activity_type:
        where.append("activity_type = ?")
        params.append(activity_type)
    if source_tool:
        where.append("source_tool = ?")
        params.append(source_tool)
    if target_contains:
        where.append("(target LIKE ? OR title LIKE ?)")
        like = f"%{target_contains}%"
        params.extend([like, like])

    sql_where = " AND ".join(where)
    total = int(
        conn.execute(f"SELECT COUNT(*) AS c FROM activities WHERE {sql_where}", params).fetchone()["c"]
    )
    rows = conn.execute(
        f"""
        SELECT * FROM activities
        WHERE {sql_where}
        ORDER BY created_at DESC
        LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ).fetchall()
    return [_row_to_activity(r) for r in rows], total


def update_activity(
    conn: sqlite3.Connection,
    engagement_id: str,
    activity_id: str,
    payload: ActivityUpdate,
    *,
    actor: str = "user",
) -> Activity | None:
    existing = get_activity(conn, engagement_id, activity_id)
    if not existing:
        return None
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        return existing

    fields: list[str] = []
    values: list[Any] = []
    if "title" in updates and updates["title"] is not None:
        fields.append("title = ?")
        values.append(updates["title"])
    if "retention_mode" in updates and updates["retention_mode"] is not None:
        mode = RetentionMode(updates["retention_mode"])
        fields.append("retention_mode = ?")
        values.append(mode.value)
        if mode == RetentionMode.METADATA_ONLY:
            fields.append("output_redacted = NULL")
        elif mode == RetentionMode.REDACTED and existing.output_redacted:
            fields.append("output_redacted = ?")
            values.append(redact_text(existing.output_redacted).text)
    if "exclude_from_ai" in updates and updates["exclude_from_ai"] is not None:
        fields.append("exclude_from_ai = ?")
        values.append(1 if updates["exclude_from_ai"] else 0)
    if "notes" in updates:
        fields.append("notes = ?")
        values.append(redact_text(updates["notes"]).text if updates["notes"] else None)

    if fields:
        values.extend([activity_id, engagement_id])
        conn.execute(
            f"UPDATE activities SET {', '.join(fields)} WHERE id = ? AND engagement_id = ?",
            values,
        )
    updated = get_activity(conn, engagement_id, activity_id)
    if updated:
        _sync_activity_fts(conn, updated)
        record_audit_event(
            conn,
            actor=actor,
            action="activity.update",
            object_type="activity",
            object_id=activity_id,
            engagement_id=engagement_id,
            metadata={"fields": sorted(updates.keys())},
        )
    return updated


def delete_activity(
    conn: sqlite3.Connection, engagement_id: str, activity_id: str, *, actor: str = "user"
) -> bool:
    existing = get_activity(conn, engagement_id, activity_id)
    if not existing:
        return False
    conn.execute(
        "UPDATE activities SET is_deleted = 1 WHERE id = ? AND engagement_id = ?",
        (activity_id, engagement_id),
    )
    delete_fts_record(conn, entity_id=activity_id, entity_type="activity")
    record_audit_event(
        conn,
        actor=actor,
        action="activity.delete",
        object_type="activity",
        object_id=activity_id,
        engagement_id=engagement_id,
    )
    return True


def _row_to_note_task(row: sqlite3.Row) -> NoteTask:
    return NoteTask(
        id=row["id"],
        engagement_id=row["engagement_id"],
        item_type=row["item_type"],
        title=row["title"],
        body=row["body"],
        status=NoteTaskStatus(row["status"]),
        asset_id=row["asset_id"],
        finding_id=row["finding_id"],
        due_date=datetime.fromisoformat(row["due_date"]) if row["due_date"] else None,
        exclude_from_ai=bool(row["exclude_from_ai"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def create_note_task(
    conn: sqlite3.Connection, engagement_id: str, payload: NoteTaskCreate, *, actor: str = "user"
) -> NoteTask:
    nt_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    body_clean = redact_text(payload.body).text
    conn.execute(
        """
        INSERT INTO notes_tasks (
            id, engagement_id, item_type, title, body, status,
            asset_id, finding_id, due_date, exclude_from_ai, is_deleted, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """,
        (
            nt_id,
            engagement_id,
            payload.item_type,
            payload.title,
            body_clean,
            payload.status.value,
            payload.asset_id,
            payload.finding_id,
            payload.due_date.isoformat() if payload.due_date else None,
            1 if payload.exclude_from_ai else 0,
            now.isoformat(),
            now.isoformat(),
        ),
    )
    nt = get_note_task(conn, engagement_id, nt_id)
    assert nt is not None
    upsert_fts_record(
        conn,
        entity_id=nt.id,
        engagement_id=nt.engagement_id,
        entity_type="note_task",
        title=nt.title,
        body=nt.body,
        subtitle=f"{nt.item_type} · {nt.status.value}",
        created_at=nt.created_at.isoformat(),
    )
    record_audit_event(
        conn,
        actor=actor,
        action=f"{payload.item_type}.create",
        object_type="note_task",
        object_id=nt_id,
        engagement_id=engagement_id,
    )
    return nt


def get_note_task(conn: sqlite3.Connection, engagement_id: str, nt_id: str) -> NoteTask | None:
    row = conn.execute(
        "SELECT * FROM notes_tasks WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (nt_id, engagement_id),
    ).fetchone()
    return _row_to_note_task(row) if row else None


def list_notes_tasks(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    item_type: str | None = None,
    status: str | None = None,
) -> list[NoteTask]:
    where = ["engagement_id = ?", "is_deleted = 0"]
    params: list[Any] = [engagement_id]
    if item_type:
        where.append("item_type = ?")
        params.append(item_type)
    if status:
        where.append("status = ?")
        params.append(status)
    rows = conn.execute(
        f"SELECT * FROM notes_tasks WHERE {' AND '.join(where)} ORDER BY updated_at DESC",
        params,
    ).fetchall()
    return [_row_to_note_task(r) for r in rows]


def update_note_task(
    conn: sqlite3.Connection,
    engagement_id: str,
    nt_id: str,
    payload: NoteTaskUpdate,
) -> NoteTask | None:
    existing = get_note_task(conn, engagement_id, nt_id)
    if not existing:
        return None
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        return existing

    fields: list[str] = []
    values: list[Any] = []
    if "title" in updates and updates["title"] is not None:
        fields.append("title = ?")
        values.append(updates["title"])
    if "body" in updates and updates["body"] is not None:
        fields.append("body = ?")
        values.append(redact_text(updates["body"]).text)
    if "status" in updates and updates["status"] is not None:
        fields.append("status = ?")
        values.append(NoteTaskStatus(updates["status"]).value)
    if "due_date" in updates:
        fields.append("due_date = ?")
        values.append(updates["due_date"].isoformat() if updates["due_date"] else None)
    if "exclude_from_ai" in updates and updates["exclude_from_ai"] is not None:
        fields.append("exclude_from_ai = ?")
        values.append(1 if updates["exclude_from_ai"] else 0)

    fields.append("updated_at = ?")
    values.append(datetime.now(timezone.utc).isoformat())
    values.extend([nt_id, engagement_id])
    conn.execute(
        f"UPDATE notes_tasks SET {', '.join(fields)} WHERE id = ? AND engagement_id = ?",
        values,
    )
    updated = get_note_task(conn, engagement_id, nt_id)
    if updated:
        upsert_fts_record(
            conn,
            entity_id=updated.id,
            engagement_id=updated.engagement_id,
            entity_type="note_task",
            title=updated.title,
            body=updated.body,
            subtitle=f"{updated.item_type} · {updated.status.value}",
            created_at=updated.created_at.isoformat(),
        )
    return updated
