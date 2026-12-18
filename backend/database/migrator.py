from __future__ import annotations

import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from backend.database.connection import DatabaseManager

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def _ensure_migrations_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        );
        """
    )


def get_applied_migrations(conn: sqlite3.Connection) -> list[str]:
    _ensure_migrations_table(conn)
    rows = conn.execute(
        "SELECT version FROM schema_migrations ORDER BY version ASC"
    ).fetchall()
    return [row["version"] for row in rows]


def apply_migrations(db: DatabaseManager, backup_dir: Path | None = None) -> list[str]:
    """Apply pending SQL migrations atomically, creating a pre-migration backup if DB exists."""
    migration_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    if not migration_files:
        return []

    with db.session() as conn:
        applied = set(get_applied_migrations(conn))

    pending = [f for f in migration_files if f.stem not in applied]
    if not pending:
        return []

    if db.db_path.exists() and db.db_path.stat().st_size > 0 and applied:
        target_dir = backup_dir or (db.db_path.parent / "backups")
        target_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        shutil.copy2(db.db_path, target_dir / f"pre_migration_{stamp}.db")

    newly_applied: list[str] = []
    for mig in pending:
        sql = mig.read_text(encoding="utf-8")
        with db.transaction() as conn:
            _ensure_migrations_table(conn)
            # Execute statements inside the active transaction
            for stmt in _split_sql_statements(sql):
                if stmt.strip():
                    conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (mig.stem, datetime.now(timezone.utc).isoformat()),
            )
        newly_applied.append(mig.stem)
    return newly_applied


def _split_sql_statements(sql: str) -> list[str]:
    """Split SQL script cleanly using sqlite3.complete_statement."""
    statements: list[str] = []
    buffer = ""
    for line in sql.splitlines(keepends=True):
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith("--")):
            continue
        buffer += line
        if sqlite3.complete_statement(buffer):
            statements.append(buffer)
            buffer = ""
    if buffer.strip():
        statements.append(buffer)
    return statements
