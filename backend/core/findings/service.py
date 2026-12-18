from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.database.repositories.fts import delete_fts_record, upsert_fts_record
from backend.security.audit.service import record_audit_event
from backend.security.redaction.service import redact_text
from shared.schemas import (
    Finding,
    FindingCreate,
    FindingLifecycleStatus,
    FindingSeverity,
    FindingUpdate,
    ValidationStatus,
)


def _row_to_finding(row: sqlite3.Row) -> Finding:
    return Finding(
        id=row["id"],
        engagement_id=row["engagement_id"],
        asset_id=row["asset_id"],
        source_activity_id=row["source_activity_id"],
        title=row["title"],
        summary=row["summary"],
        severity=FindingSeverity(row["severity"]),
        validation_status=ValidationStatus(row["validation_status"]),
        status=FindingLifecycleStatus(row["status"]),
        description=row["description"],
        impact=row["impact"],
        remediation=row["remediation"],
        references=json.loads(row["references_json"] or "[]"),
        exclude_from_ai=bool(row["exclude_from_ai"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def _sync_finding_fts(conn: sqlite3.Connection, f: Finding) -> None:
    body = " ".join(
        p
        for p in [
            f.summary or "",
            redact_text(f.description).text if f.description else "",
            redact_text(f.impact).text if f.impact else "",
            redact_text(f.remediation).text if f.remediation else "",
            " ".join(f.references),
        ]
        if p
    )
    upsert_fts_record(
        conn,
        entity_id=f.id,
        engagement_id=f.engagement_id,
        entity_type="finding",
        title=f.title,
        body=body,
        subtitle=f"{f.severity.value} · {f.validation_status.value} · {f.status.value}",
        created_at=f.created_at.isoformat(),
    )


def create_finding(
    conn: sqlite3.Connection,
    engagement_id: str,
    payload: FindingCreate,
    *,
    actor: str = "user",
) -> Finding:
    finding_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    conn.execute(
        """
        INSERT INTO findings (
            id, engagement_id, asset_id, source_activity_id, title, summary,
            severity, validation_status, status, description, impact, remediation,
            references_json, exclude_from_ai, is_deleted, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        """,
        (
            finding_id,
            engagement_id,
            payload.asset_id,
            payload.source_activity_id,
            payload.title,
            payload.summary,
            payload.severity.value,
            payload.validation_status.value,
            payload.status.value,
            redact_text(payload.description).text if payload.description else None,
            redact_text(payload.impact).text if payload.impact else None,
            redact_text(payload.remediation).text if payload.remediation else None,
            json.dumps(payload.references),
            1 if payload.exclude_from_ai else 0,
            now.isoformat(),
            now.isoformat(),
        ),
    )
    finding = get_finding(conn, engagement_id, finding_id)
    assert finding is not None
    _sync_finding_fts(conn, finding)
    record_audit_event(
        conn,
        actor=actor,
        action="finding.create",
        object_type="finding",
        object_id=finding_id,
        engagement_id=engagement_id,
        metadata={
            "severity": payload.severity.value,
            "validation_status": payload.validation_status.value,
        },
    )
    return finding


def get_finding(conn: sqlite3.Connection, engagement_id: str, finding_id: str) -> Finding | None:
    row = conn.execute(
        "SELECT * FROM findings WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (finding_id, engagement_id),
    ).fetchone()
    return _row_to_finding(row) if row else None


def list_findings(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    severity: str | None = None,
    validation_status: str | None = None,
    status: str | None = None,
) -> list[Finding]:
    where = ["engagement_id = ?", "is_deleted = 0"]
    params: list[Any] = [engagement_id]
    if severity:
        where.append("severity = ?")
        params.append(severity)
    if validation_status:
        where.append("validation_status = ?")
        params.append(validation_status)
    if status:
        where.append("status = ?")
        params.append(status)

    rows = conn.execute(
        f"SELECT * FROM findings WHERE {' AND '.join(where)} ORDER BY updated_at DESC",
        params,
    ).fetchall()
    return [_row_to_finding(r) for r in rows]


def update_finding(
    conn: sqlite3.Connection,
    engagement_id: str,
    finding_id: str,
    payload: FindingUpdate,
    *,
    actor: str = "user",
) -> Finding | None:
    existing = get_finding(conn, engagement_id, finding_id)
    if not existing:
        return None
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        return existing

    fields: list[str] = []
    values: list[Any] = []
    for key, val in updates.items():
        if key in ("severity", "validation_status", "status") and val is not None:
            fields.append(f"{key} = ?")
            values.append(val.value)
        elif key == "references" and val is not None:
            fields.append("references_json = ?")
            values.append(json.dumps(val))
        elif key == "exclude_from_ai" and val is not None:
            fields.append("exclude_from_ai = ?")
            values.append(1 if val else 0)
        elif key in ("description", "impact", "remediation"):
            fields.append(f"{key} = ?")
            values.append(redact_text(val).text if val else None)
        else:
            fields.append(f"{key} = ?")
            values.append(val)

    fields.append("updated_at = ?")
    values.append(datetime.now(timezone.utc).isoformat())
    values.extend([finding_id, engagement_id])
    conn.execute(
        f"UPDATE findings SET {', '.join(fields)} WHERE id = ? AND engagement_id = ?",
        values,
    )
    updated = get_finding(conn, engagement_id, finding_id)
    if updated:
        _sync_finding_fts(conn, updated)
        record_audit_event(
            conn,
            actor=actor,
            action="finding.update",
            object_type="finding",
            object_id=finding_id,
            engagement_id=engagement_id,
            metadata={"updated_fields": sorted(updates.keys())},
        )
    return updated


def delete_finding(
    conn: sqlite3.Connection, engagement_id: str, finding_id: str, *, actor: str = "user"
) -> bool:
    existing = get_finding(conn, engagement_id, finding_id)
    if not existing:
        return False
    conn.execute(
        "UPDATE findings SET is_deleted = 1, updated_at = ? WHERE id = ? AND engagement_id = ?",
        (datetime.now(timezone.utc).isoformat(), finding_id, engagement_id),
    )
    delete_fts_record(conn, entity_id=finding_id, entity_type="finding")
    record_audit_event(
        conn,
        actor=actor,
        action="finding.delete",
        object_type="finding",
        object_id=finding_id,
        engagement_id=engagement_id,
    )
    return True
