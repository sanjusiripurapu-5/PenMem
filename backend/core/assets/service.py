from __future__ import annotations

import ipaddress
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from backend.database.repositories.fts import upsert_fts_record
from backend.security.audit.service import record_audit_event
from shared.schemas import (
    Asset,
    AssetCreate,
    AssetRelationship,
    AssetRelationshipCreate,
    AssetType,
)


def canonicalize_asset_value(asset_type: AssetType, original_value: str) -> str:
    """Canonicalize asset identifiers conservatively without erasing original values."""
    val = original_value.strip()
    if asset_type == AssetType.IP:
        try:
            return str(ipaddress.ip_address(val.strip("[]")))
        except ValueError:
            return val.lower()
    if asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.HOST):
        return val.lower().rstrip(".")
    if asset_type == AssetType.WEB_APPLICATION:
        parsed = urlparse(val)
        if parsed.scheme and parsed.netloc:
            scheme = parsed.scheme.lower()
            host = (parsed.hostname or "").lower().rstrip(".")
            port = parsed.port
            default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
            netloc = host if (port is None or default_port) else f"{host}:{port}"
            path = parsed.path.rstrip("/") or ""
            return f"{scheme}://{netloc}{path}"
        return val.lower()
    if asset_type == AssetType.SERVICE:
        return val.lower()
    if asset_type == AssetType.ENDPOINT:
        return val
    return val.lower()


def _row_to_asset(row: sqlite3.Row) -> Asset:
    return Asset(
        id=row["id"],
        engagement_id=row["engagement_id"],
        asset_type=AssetType(row["asset_type"]),
        original_value=row["original_value"],
        canonical_value=row["canonical_value"],
        source_activity_id=row["source_activity_id"],
        import_id=row["import_id"],
        confidence=float(row["confidence"]),
        metadata=json.loads(row["metadata_json"] or "{}"),
        first_seen_at=datetime.fromisoformat(row["first_seen_at"]),
        last_seen_at=datetime.fromisoformat(row["last_seen_at"]),
    )


def upsert_asset(
    conn: sqlite3.Connection,
    engagement_id: str,
    payload: AssetCreate,
    *,
    import_id: str | None = None,
    source_tool: str | None = None,
    actor: str = "user",
) -> tuple[Asset, bool]:
    """Create or update canonical asset while preserving observation provenance. Returns (asset, created)."""
    canonical = payload.canonical_value or canonicalize_asset_value(payload.asset_type, payload.original_value)
    now = datetime.now(timezone.utc)

    existing = conn.execute(
        """
        SELECT * FROM assets
        WHERE engagement_id = ? AND asset_type = ? AND canonical_value = ? AND is_deleted = 0
        """,
        (engagement_id, payload.asset_type.value, canonical),
    ).fetchone()

    created = False
    if existing:
        asset_id = existing["id"]
        merged_meta = json.loads(existing["metadata_json"] or "{}")
        merged_meta.update(payload.metadata or {})
        conn.execute(
            """
            UPDATE assets
            SET last_seen_at = ?, confidence = MAX(confidence, ?), metadata_json = ?
            WHERE id = ?
            """,
            (now.isoformat(), payload.confidence, json.dumps(merged_meta), asset_id),
        )
    else:
        created = True
        asset_id = str(uuid.uuid4())
        conn.execute(
            """
            INSERT INTO assets (
                id, engagement_id, asset_type, original_value, canonical_value,
                source_activity_id, import_id, confidence, metadata_json,
                first_seen_at, last_seen_at, is_deleted
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            """,
            (
                asset_id,
                engagement_id,
                payload.asset_type.value,
                payload.original_value,
                canonical,
                payload.source_activity_id,
                import_id,
                payload.confidence,
                json.dumps(payload.metadata or {}),
                now.isoformat(),
                now.isoformat(),
            ),
        )

    obs_id = str(uuid.uuid4())
    conn.execute(
        """
        INSERT INTO asset_observations (
            id, engagement_id, asset_id, source_activity_id, import_id,
            observed_value, observed_metadata_json, source_tool, confidence, observed_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            obs_id,
            engagement_id,
            asset_id,
            payload.source_activity_id,
            import_id,
            payload.original_value,
            json.dumps(payload.metadata or {}),
            source_tool,
            payload.confidence,
            now.isoformat(),
        ),
    )

    asset = get_asset(conn, engagement_id, asset_id)
    assert asset is not None
    meta_str = " ".join(f"{k}:{v}" for k, v in asset.metadata.items())
    upsert_fts_record(
        conn,
        entity_id=asset.id,
        engagement_id=asset.engagement_id,
        entity_type="asset",
        title=asset.canonical_value,
        body=f"{asset.original_value} {asset.canonical_value} {meta_str}",
        subtitle=f"{asset.asset_type.value}",
        created_at=asset.first_seen_at.isoformat(),
    )
    if created:
        record_audit_event(
            conn,
            actor=actor,
            action="asset.create",
            object_type="asset",
            object_id=asset_id,
            engagement_id=engagement_id,
            metadata={"asset_type": payload.asset_type.value, "canonical_value": canonical},
        )
    return asset, created


def get_asset(conn: sqlite3.Connection, engagement_id: str, asset_id: str) -> Asset | None:
    row = conn.execute(
        "SELECT * FROM assets WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (asset_id, engagement_id),
    ).fetchone()
    return _row_to_asset(row) if row else None


def list_assets(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    asset_type: str | None = None,
    query: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[Asset], int]:
    where = ["engagement_id = ?", "is_deleted = 0"]
    params: list[Any] = [engagement_id]
    if asset_type:
        where.append("asset_type = ?")
        params.append(asset_type)
    if query:
        where.append("(canonical_value LIKE ? OR original_value LIKE ? OR metadata_json LIKE ?)")
        like = f"%{query}%"
        params.extend([like, like, like])
    sql_where = " AND ".join(where)
    total = int(
        conn.execute(f"SELECT COUNT(*) AS c FROM assets WHERE {sql_where}", params).fetchone()["c"]
    )
    rows = conn.execute(
        f"""
        SELECT * FROM assets
        WHERE {sql_where}
        ORDER BY last_seen_at DESC
        LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ).fetchall()
    return [_row_to_asset(r) for r in rows], total


def create_relationship(
    conn: sqlite3.Connection, engagement_id: str, payload: AssetRelationshipCreate
) -> AssetRelationship:
    existing = conn.execute(
        """
        SELECT * FROM asset_relationships
        WHERE engagement_id = ? AND source_asset_id = ? AND target_asset_id = ? AND relationship_type = ?
        """,
        (engagement_id, payload.source_asset_id, payload.target_asset_id, payload.relationship_type),
    ).fetchone()
    if existing:
        return AssetRelationship(
            id=existing["id"],
            engagement_id=existing["engagement_id"],
            source_asset_id=existing["source_asset_id"],
            target_asset_id=existing["target_asset_id"],
            relationship_type=existing["relationship_type"],
            source_activity_id=existing["source_activity_id"],
            confidence=float(existing["confidence"]),
            created_at=datetime.fromisoformat(existing["created_at"]),
        )
    rel_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    conn.execute(
        """
        INSERT INTO asset_relationships (
            id, engagement_id, source_asset_id, target_asset_id,
            relationship_type, source_activity_id, confidence, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rel_id,
            engagement_id,
            payload.source_asset_id,
            payload.target_asset_id,
            payload.relationship_type,
            payload.source_activity_id,
            payload.confidence,
            now.isoformat(),
        ),
    )
    return AssetRelationship(
        id=rel_id,
        engagement_id=engagement_id,
        source_asset_id=payload.source_asset_id,
        target_asset_id=payload.target_asset_id,
        relationship_type=payload.relationship_type,
        source_activity_id=payload.source_activity_id,
        confidence=payload.confidence,
        created_at=now,
    )


def get_asset_detail(conn: sqlite3.Connection, engagement_id: str, asset_id: str) -> dict[str, Any] | None:
    asset = get_asset(conn, engagement_id, asset_id)
    if not asset:
        return None
    observations = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM asset_observations WHERE asset_id = ? ORDER BY observed_at DESC",
            (asset_id,),
        ).fetchall()
    ]
    relationships = [
        dict(r)
        for r in conn.execute(
            """
            SELECT r.*, sa.canonical_value AS source_canonical, ta.canonical_value AS target_canonical,
                   sa.asset_type AS source_type, ta.asset_type AS target_type
            FROM asset_relationships r
            JOIN assets sa ON sa.id = r.source_asset_id
            JOIN assets ta ON ta.id = r.target_asset_id
            WHERE r.engagement_id = ? AND (r.source_asset_id = ? OR r.target_asset_id = ?)
            """,
            (engagement_id, asset_id, asset_id),
        ).fetchall()
    ]
    findings = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, title, severity, validation_status, status, updated_at
            FROM findings
            WHERE engagement_id = ? AND asset_id = ? AND is_deleted = 0
            ORDER BY updated_at DESC
            """,
            (engagement_id, asset_id),
        ).fetchall()
    ]
    activities = [
        dict(r)
        for r in conn.execute(
            """
            SELECT DISTINCT a.id, a.activity_type, a.title, a.source_tool, a.created_at
            FROM activities a
            LEFT JOIN asset_observations ao ON ao.source_activity_id = a.id
            WHERE a.engagement_id = ? AND a.is_deleted = 0
              AND (a.id = ? OR ao.asset_id = ?)
            ORDER BY a.created_at DESC
            """,
            (engagement_id, asset.source_activity_id, asset_id),
        ).fetchall()
    ]
    return {
        "asset": asset.model_dump(mode="json"),
        "observations": observations,
        "relationships": relationships,
        "findings": findings,
        "activities": activities,
    }


def list_engagement_relationships(
    conn: sqlite3.Connection, engagement_id: str
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT r.*, sa.canonical_value AS source_canonical, sa.asset_type AS source_type,
               ta.canonical_value AS target_canonical, ta.asset_type AS target_type
        FROM asset_relationships r
        JOIN assets sa ON sa.id = r.source_asset_id
        JOIN assets ta ON ta.id = r.target_asset_id
        WHERE r.engagement_id = ? AND sa.is_deleted = 0 AND ta.is_deleted = 0
        ORDER BY r.created_at DESC
        """,
        (engagement_id,),
    ).fetchall()
    return [dict(r) for r in rows]
