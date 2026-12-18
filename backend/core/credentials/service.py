from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.core.graph.service import emit_graph_event
from backend.security.audit.service import record_audit_event
from backend.security.encryption.vault import EncryptedVault


def create_credential(
    conn: sqlite3.Connection,
    vault: EncryptedVault,
    engagement_id: str,
    *,
    label: str,
    username: str = "",
    credential_type: str,  # password | ntlm | ssh_key | jwt | api_key | cookie | kerberos
    secret_value: str,
    asset_id: str | None = None,
    source_activity_id: str | None = None,
    notes: str | None = None,
    exclude_from_ai: bool = True,
    actor: str = "user",
) -> dict[str, Any]:
    if not secret_value:
        raise ValueError("Secret value cannot be empty.")
    cred_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    vault_ref, _ = vault.store_encrypted(
        engagement_id,
        f"cred_{cred_id}",
        secret_value.encode("utf-8"),
        suffix=".cred",
    )
    conn.execute(
        """
        INSERT INTO credentials (
            id, engagement_id, asset_id, source_activity_id, label, username,
            credential_type, vault_ref, notes, exclude_from_ai, is_deleted, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (
            cred_id,
            engagement_id,
            asset_id,
            source_activity_id,
            label.strip(),
            username.strip(),
            credential_type.strip(),
            vault_ref,
            notes,
            1 if exclude_from_ai else 0,
            now,
        ),
    )
    emit_graph_event(
        conn,
        engagement_id=engagement_id,
        event_type="credential_stored",
        entity_type="identity_ref",
        entity_id=cred_id,
        payload={"label": label, "credential_type": credential_type},
    )
    record_audit_event(
        conn,
        actor=actor,
        action="credential.create",
        object_type="credential",
        object_id=cred_id,
        engagement_id=engagement_id,
        metadata={"credential_type": credential_type, "exclude_from_ai": exclude_from_ai},
    )
    return get_credential_metadata(conn, engagement_id, cred_id)  # type: ignore[return-value]


def get_credential_metadata(
    conn: sqlite3.Connection, engagement_id: str, cred_id: str
) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT id, engagement_id, asset_id, source_activity_id, label, username,
               credential_type, notes, exclude_from_ai, created_at
        FROM credentials
        WHERE id = ? AND engagement_id = ? AND is_deleted = 0
        """,
        (cred_id, engagement_id),
    ).fetchone()
    if not row:
        return None
    d = dict(row)
    d["exclude_from_ai"] = bool(d["exclude_from_ai"])
    d["masked_preview"] = "••••••••••••"
    return d


def list_credentials(conn: sqlite3.Connection, engagement_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, engagement_id, asset_id, source_activity_id, label, username,
               credential_type, notes, exclude_from_ai, created_at
        FROM credentials
        WHERE engagement_id = ? AND is_deleted = 0
        ORDER BY created_at DESC
        """,
        (engagement_id,),
    ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["exclude_from_ai"] = bool(d["exclude_from_ai"])
        d["masked_preview"] = "••••••••••••"
        result.append(d)
    return result


def reveal_credential_secret(
    conn: sqlite3.Connection,
    vault: EncryptedVault,
    engagement_id: str,
    cred_id: str,
    *,
    actor: str = "user",
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM credentials WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (cred_id, engagement_id),
    ).fetchone()
    if not row:
        return None
    plaintext = vault.read_decrypted(engagement_id, f"cred_{cred_id}", row["vault_ref"]).decode("utf-8")
    record_audit_event(
        conn,
        actor=actor,
        action="credential.reveal",
        object_type="credential",
        object_id=cred_id,
        engagement_id=engagement_id,
    )
    return {
        "id": row["id"],
        "label": row["label"],
        "username": row["username"],
        "credential_type": row["credential_type"],
        "secret": plaintext,
    }


def delete_credential(
    conn: sqlite3.Connection,
    vault: EncryptedVault,
    engagement_id: str,
    cred_id: str,
    *,
    actor: str = "user",
) -> bool:
    row = conn.execute(
        "SELECT vault_ref FROM credentials WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (cred_id, engagement_id),
    ).fetchone()
    if not row:
        return False
    conn.execute("UPDATE credentials SET is_deleted = 1 WHERE id = ?", (cred_id,))
    vault.delete_blob(row["vault_ref"])
    record_audit_event(
        conn,
        actor=actor,
        action="credential.delete",
        object_type="credential",
        object_id=cred_id,
        engagement_id=engagement_id,
    )
    return True
