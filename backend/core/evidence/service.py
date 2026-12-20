from __future__ import annotations

import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.security.audit.service import record_audit_event
from backend.security.encryption.vault import EncryptedVault
from backend.security.redaction.service import REDACTION_POLICY_VERSION, redact_text
from shared.schemas import (
    Evidence,
    EvidenceType,
    EvidenceVerification,
    RedactionStatus,
)

MAX_EVIDENCE_BYTES = 25 * 1024 * 1024  # 25 MiB
TEXT_LIKE_EXTENSIONS = {
    ".txt",
    ".log",
    ".md",
    ".json",
    ".xml",
    ".http",
    ".csv",
    ".yaml",
    ".yml",
    ".conf",
    ".html",
}


def sanitize_filename(raw_name: str) -> str:
    base = os.path.basename(raw_name.replace("\\", "/")).strip()
    base = re.sub(r"[^A-Za-z0-9._\- ]+", "_", base)
    if not base or base in (".", ".."):
        return "evidence.bin"
    return base[:180]


def _row_to_evidence(row: sqlite3.Row) -> Evidence:
    return Evidence(
        id=row["id"],
        engagement_id=row["engagement_id"],
        finding_id=row["finding_id"],
        activity_id=row["activity_id"],
        filename=row["filename"],
        content_type=row["content_type"],
        size_bytes=int(row["size_bytes"]),
        sha256=row["sha256"],
        evidence_type=EvidenceType(row["evidence_type"]),
        redaction_status=RedactionStatus(row["redaction_status"]),
        redaction_policy=row["redaction_policy"],
        redacted_by=row["redacted_by"],
        redacted_at=datetime.fromisoformat(row["redacted_at"]) if row["redacted_at"] else None,
        has_redacted_derivative=bool(row["redacted_vault_ref"]),
        encrypted=bool(row["encrypted"]),
        exclude_from_ai=bool(row["exclude_from_ai"]),
        created_at=datetime.fromisoformat(row["created_at"]),
    )


def _is_text_payload(filename: str, content_type: str, data: bytes) -> bool:
    ext = Path(filename).suffix.lower()
    if ext in TEXT_LIKE_EXTENSIONS or content_type.startswith("text/") or "json" in content_type or "xml" in content_type:
        return b"\x00" not in data[:4096]
    return False


def store_evidence(
    conn: sqlite3.Connection,
    vault: EncryptedVault,
    *,
    engagement_id: str,
    filename: str,
    content_type: str,
    data: bytes,
    evidence_type: EvidenceType,
    finding_id: str | None = None,
    activity_id: str | None = None,
    exclude_from_ai: bool = False,
    auto_redact_derivative: bool = True,
    actor: str = "user",
) -> Evidence:
    if len(data) == 0:
        raise ValueError("Evidence file cannot be empty.")
    if len(data) > MAX_EVIDENCE_BYTES:
        raise ValueError(f"Evidence file exceeds {MAX_EVIDENCE_BYTES} byte limit.")

    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower() or ".bin"
    evidence_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)

    vault_ref, sha256_hex = vault.store_encrypted(engagement_id, evidence_id, data, suffix=ext)

    redacted_ref: str | None = None
    redaction_status = RedactionStatus.NONE_NEEDED
    redaction_policy: str | None = None
    redacted_by: str | None = None
    redacted_at: str | None = None

    if _is_text_payload(safe_name, content_type, data):
        decoded = data.decode("utf-8", errors="replace")
        if auto_redact_derivative:
            red_res = redact_text(decoded)
            if red_res.redacted_count > 0:
                redacted_ref, _ = vault.store_encrypted(
                    engagement_id,
                    f"{evidence_id}_redacted",
                    red_res.text.encode("utf-8"),
                    suffix=".txt",
                )
                redaction_status = RedactionStatus.REDACTED_DERIVATIVE
                redaction_policy = REDACTION_POLICY_VERSION
                redacted_by = "auto_redactor"
                redacted_at = now.isoformat()
            else:
                redaction_status = RedactionStatus.NONE_NEEDED
        else:
            redaction_status = RedactionStatus.UNREDACTED
    else:
        redaction_status = RedactionStatus.UNREDACTED

    conn.execute(
        """
        INSERT INTO evidence (
            id, engagement_id, finding_id, activity_id, filename, content_type,
            size_bytes, vault_ref, redacted_vault_ref, sha256, evidence_type,
            redaction_status, redaction_policy, redacted_by, redacted_at,
            encrypted, exclude_from_ai, is_deleted, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 0, ?)
        """,
        (
            evidence_id,
            engagement_id,
            finding_id,
            activity_id,
            safe_name,
            content_type or "application/octet-stream",
            len(data),
            vault_ref,
            redacted_ref,
            sha256_hex,
            evidence_type.value,
            redaction_status.value,
            redaction_policy,
            redacted_by,
            redacted_at,
            1 if exclude_from_ai else 0,
            now.isoformat(),
        ),
    )
    record_audit_event(
        conn,
        actor=actor,
        action="evidence.upload",
        object_type="evidence",
        object_id=evidence_id,
        engagement_id=engagement_id,
        metadata={
            "filename": safe_name,
            "sha256": sha256_hex,
            "size_bytes": len(data),
            "redaction_status": redaction_status.value,
        },
    )
    ev = get_evidence(conn, engagement_id, evidence_id)
    assert ev is not None
    return ev


def get_evidence(conn: sqlite3.Connection, engagement_id: str, evidence_id: str) -> Evidence | None:
    row = conn.execute(
        "SELECT * FROM evidence WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (evidence_id, engagement_id),
    ).fetchone()
    return _row_to_evidence(row) if row else None


def list_evidence(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    finding_id: str | None = None,
    activity_id: str | None = None,
) -> list[Evidence]:
    where = ["engagement_id = ?", "is_deleted = 0"]
    params: list[object] = [engagement_id]
    if finding_id:
        where.append("finding_id = ?")
        params.append(finding_id)
    if activity_id:
        where.append("activity_id = ?")
        params.append(activity_id)
    rows = conn.execute(
        f"SELECT * FROM evidence WHERE {' AND '.join(where)} ORDER BY created_at DESC",
        params,
    ).fetchall()
    return [_row_to_evidence(r) for r in rows]


def verify_evidence_integrity(
    conn: sqlite3.Connection,
    vault: EncryptedVault,
    engagement_id: str,
    evidence_id: str,
    *,
    actor: str = "user",
) -> EvidenceVerification | None:
    row = conn.execute(
        "SELECT * FROM evidence WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (evidence_id, engagement_id),
    ).fetchone()
    if not row:
        return None
    stored_hash = row["sha256"]
    try:
        plaintext = vault.read_decrypted(engagement_id, evidence_id, row["vault_ref"])
        computed = vault.sha256_bytes(plaintext)
        verified = computed == stored_hash
    except Exception:
        computed = "CORRUPTED_OR_UNREADABLE"
        verified = False

    record_audit_event(
        conn,
        actor=actor,
        action="evidence.verify",
        object_type="evidence",
        object_id=evidence_id,
        engagement_id=engagement_id,
        outcome="success" if verified else "error",
        metadata={"verified": verified, "stored_sha256": stored_hash, "computed_sha256": computed},
    )
    return EvidenceVerification(
        evidence_id=evidence_id,
        stored_sha256=stored_hash,
        computed_sha256=computed,
        verified=verified,
        checked_at=datetime.now(timezone.utc),
    )


def get_evidence_content(
    conn: sqlite3.Connection,
    vault: EncryptedVault,
    engagement_id: str,
    evidence_id: str,
    *,
    prefer_redacted: bool = True,
) -> tuple[Evidence, bytes, bool] | None:
    """Returns (evidence, bytes, is_redacted_copy). Verifies original integrity when reading original."""
    row = conn.execute(
        "SELECT * FROM evidence WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (evidence_id, engagement_id),
    ).fetchone()
    if not row:
        return None
    ev = _row_to_evidence(row)

    if prefer_redacted and row["redacted_vault_ref"]:
        data = vault.read_decrypted(engagement_id, f"{evidence_id}_redacted", row["redacted_vault_ref"])
        return ev, data, True

    data = vault.read_decrypted(engagement_id, evidence_id, row["vault_ref"])
    if vault.sha256_bytes(data) != row["sha256"]:
        raise ValueError("Evidence integrity verification failed: SHA-256 mismatch.")
    return ev, data, False


def create_manual_redacted_derivative(
    conn: sqlite3.Connection,
    vault: EncryptedVault,
    engagement_id: str,
    evidence_id: str,
    redacted_text: str,
    *,
    policy: str = "manual-user-redaction",
    actor: str = "user",
) -> Evidence | None:
    row = conn.execute(
        "SELECT * FROM evidence WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (evidence_id, engagement_id),
    ).fetchone()
    if not row:
        return None
    now = datetime.now(timezone.utc)
    red_ref, _ = vault.store_encrypted(
        engagement_id,
        f"{evidence_id}_redacted",
        redacted_text.encode("utf-8"),
        suffix=".txt",
    )
    conn.execute(
        """
        UPDATE evidence
        SET redacted_vault_ref = ?, redaction_status = ?, redaction_policy = ?,
            redacted_by = ?, redacted_at = ?
        WHERE id = ? AND engagement_id = ?
        """,
        (
            red_ref,
            RedactionStatus.REDACTED_DERIVATIVE.value,
            policy,
            actor,
            now.isoformat(),
            evidence_id,
            engagement_id,
        ),
    )
    record_audit_event(
        conn,
        actor=actor,
        action="evidence.redact",
        object_type="evidence",
        object_id=evidence_id,
        engagement_id=engagement_id,
        metadata={"policy": policy},
    )
    return get_evidence(conn, engagement_id, evidence_id)


def analyze_evidence_correlations(conn: sqlite3.Connection, engagement_id: str) -> dict[str, Any]:
    """
    Correlate stored evidence artifacts to detect exact SHA-256 duplicates and
    same-filename modified versions while preserving all originals and provenance.
    """
    rows = conn.execute(
        """
        SELECT id, filename, sha256, size_bytes, evidence_type, finding_id, activity_id, created_at
        FROM evidence
        WHERE engagement_id = ? AND is_deleted = 0
        ORDER BY created_at ASC
        """,
        (engagement_id,),
    ).fetchall()

    by_hash: dict[str, list[dict[str, Any]]] = {}
    by_name: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        item = dict(r)
        by_hash.setdefault(r["sha256"], []).append(item)
        by_name.setdefault(r["filename"].lower(), []).append(item)

    exact_duplicates = [
        {"sha256": sha, "count": len(items), "items": items}
        for sha, items in by_hash.items()
        if len(items) > 1
    ]
    modified_versions = []
    for items in by_name.values():
        distinct_hashes = {i["sha256"] for i in items}
        if len(items) > 1 and len(distinct_hashes) > 1:
            modified_versions.append(
                {
                    "filename": items[0]["filename"],
                    "distinct_hashes": len(distinct_hashes),
                    "items": items,
                }
            )

    return {
        "total_evidence": len(rows),
        "exact_duplicates": exact_duplicates,
        "modified_versions": modified_versions,
    }
