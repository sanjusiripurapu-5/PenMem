from __future__ import annotations

import re
import sqlite3
from datetime import datetime
from typing import Literal

from shared.schemas import SearchResponse, SearchResultItem

EntityType = Literal["activity", "asset", "finding", "note_task"]


def upsert_fts_record(
    conn: sqlite3.Connection,
    *,
    entity_id: str,
    engagement_id: str,
    entity_type: EntityType,
    title: str,
    body: str,
    subtitle: str,
    created_at: str,
) -> None:
    """Keep the FTS5 index synchronized with domain entities inside the caller's transaction."""
    conn.execute(
        "DELETE FROM fts_records WHERE entity_id = ? AND entity_type = ?",
        (entity_id, entity_type),
    )
    conn.execute(
        """
        INSERT INTO fts_records (entity_id, engagement_id, entity_type, title, body, subtitle, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (entity_id, engagement_id, entity_type, title or "", body or "", subtitle or "", created_at),
    )


def delete_fts_record(
    conn: sqlite3.Connection,
    *,
    entity_id: str,
    entity_type: EntityType,
) -> None:
    conn.execute(
        "DELETE FROM fts_records WHERE entity_id = ? AND entity_type = ?",
        (entity_id, entity_type),
    )


def sanitize_fts_query(raw_query: str) -> str:
    """Convert user search input into safe FTS5 prefix/term tokens without syntax errors."""
    tokens = re.findall(r"[A-Za-z0-9_.:/\-]+", raw_query.strip())
    if not tokens:
        return ""
    quoted = [f'"{tok.replace(chr(34), "")}"*' for tok in tokens[:12]]
    return " AND ".join(quoted)


def search_fts(
    conn: sqlite3.Connection,
    *,
    query: str,
    engagement_id: str | None = None,
    entity_type: EntityType | None = None,
    limit: int = 50,
    offset: int = 0,
) -> SearchResponse:
    fts_expr = sanitize_fts_query(query)
    if not fts_expr:
        return SearchResponse(query=query, total=0, items=[])

    where_clauses = ["fts_records MATCH ?"]
    params: list[object] = [fts_expr]

    if engagement_id:
        where_clauses.append("engagement_id = ?")
        params.append(engagement_id)
    if entity_type:
        where_clauses.append("entity_type = ?")
        params.append(entity_type)

    where_sql = " AND ".join(where_clauses)
    total_row = conn.execute(
        f"SELECT COUNT(*) AS cnt FROM fts_records WHERE {where_sql}",
        params,
    ).fetchone()
    total = int(total_row["cnt"]) if total_row else 0

    rows = conn.execute(
        f"""
        SELECT
            entity_id,
            engagement_id,
            entity_type,
            title,
            snippet(fts_records, 4, '[', ']', '...', 18) AS snippet,
            subtitle,
            bm25(fts_records) AS rank,
            created_at
        FROM fts_records
        WHERE {where_sql}
        ORDER BY rank ASC, created_at DESC
        LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ).fetchall()

    items = [
        SearchResultItem(
            entity_type=row["entity_type"],
            entity_id=row["entity_id"],
            engagement_id=row["engagement_id"],
            title=row["title"],
            snippet=row["snippet"] or row["title"],
            subtitle=row["subtitle"],
            rank=float(row["rank"]) if row["rank"] is not None else 0.0,
            created_at=datetime.fromisoformat(row["created_at"]),
        )
        for row in rows
    ]
    return SearchResponse(query=query, total=total, items=items)
