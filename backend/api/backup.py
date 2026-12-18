from __future__ import annotations

import hashlib
import io
import json
import shutil
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from backend.database.connection import DatabaseManager
from backend.database.migrator import apply_migrations
from backend.security.audit.service import record_audit_event


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_backup_archive(
    db: DatabaseManager,
    vault_dir: Path,
    *,
    actor: str = "user",
) -> bytes:
    """Create a verifiable zip backup containing an atomic SQLite snapshot and encrypted vault files."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        snapshot_db = tmp_path / "pentest_memory.db"

        with db.session() as src_conn:
            dst_conn = sqlite3.connect(str(snapshot_db))
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()

        manifest_files: dict[str, str] = {}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            db_bytes = snapshot_db.read_bytes()
            zf.writestr("pentest_memory.db", db_bytes)
            manifest_files["pentest_memory.db"] = _sha256_bytes(db_bytes)

            if vault_dir.exists():
                for file_path in sorted(vault_dir.rglob("*")):
                    if file_path.is_file():
                        rel = f"vault/{file_path.relative_to(vault_dir).as_posix()}"
                        raw = file_path.read_bytes()
                        zf.writestr(rel, raw)
                        manifest_files[rel] = _sha256_bytes(raw)

            manifest = {
                "schema": "pentest-memory-backup-v1",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "files": manifest_files,
            }
            zf.writestr("manifest.json", json.dumps(manifest, indent=2))

        with db.transaction() as conn:
            record_audit_event(
                conn,
                actor=actor,
                action="backup.export",
                object_type="backup",
                metadata={"file_count": len(manifest_files)},
            )
        return buf.getvalue()


def restore_backup_archive(
    db: DatabaseManager,
    vault_dir: Path,
    archive_bytes: bytes,
    *,
    actor: str = "user",
) -> dict[str, int]:
    """Verify manifest integrity and restore SQLite DB + encrypted vault into target installation."""
    with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
        names = set(zf.namelist())
        if "manifest.json" not in names or "pentest_memory.db" not in names:
            raise ValueError("Invalid backup archive: missing manifest.json or database.")

        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        files_map: dict[str, str] = manifest.get("files", {})
        if "pentest_memory.db" not in files_map:
            raise ValueError("Invalid backup manifest: database entry missing.")

        for rel_path, expected_sha in files_map.items():
            # Prevent Zip Slip traversal
            if rel_path.startswith("/") or ".." in Path(rel_path).parts:
                raise ValueError(f"Unsafe path in backup archive: {rel_path}")
            if rel_path not in names:
                raise ValueError(f"Missing file from backup archive: {rel_path}")
            actual_sha = _sha256_bytes(zf.read(rel_path))
            if actual_sha != expected_sha:
                raise ValueError(f"Backup integrity check failed for {rel_path}")

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            restored_db = tmp_path / "pentest_memory.db"
            restored_db.write_bytes(zf.read("pentest_memory.db"))

            # Verify SQLite file integrity before replacing active DB
            check_conn = sqlite3.connect(str(restored_db))
            try:
                res = check_conn.execute("PRAGMA integrity_check;").fetchone()
                if not res or res[0] != "ok":
                    raise ValueError("Restored SQLite database failed integrity_check.")
            finally:
                check_conn.close()

            db.db_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(restored_db, db.db_path)

            # Remove stale WAL/SHM files if present
            for suffix in ("-wal", "-shm"):
                wal_file = Path(str(db.db_path) + suffix)
                if wal_file.exists():
                    wal_file.unlink()

            if vault_dir.exists():
                shutil.rmtree(vault_dir)
            vault_dir.mkdir(parents=True, exist_ok=True)

            vault_restored = 0
            for rel_path in files_map:
                if rel_path.startswith("vault/"):
                    sub = Path(rel_path).relative_to("vault")
                    dest = (vault_dir / sub).resolve()
                    if not str(dest).startswith(str(vault_dir.resolve())):
                        raise ValueError("Unsafe vault destination path.")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(zf.read(rel_path))
                    vault_restored += 1

    apply_migrations(db)
    with db.transaction() as conn:
        record_audit_event(
            conn,
            actor=actor,
            action="backup.restore",
            object_type="backup",
            metadata={"vault_files_restored": vault_restored},
        )
    return {"vault_files_restored": vault_restored}
