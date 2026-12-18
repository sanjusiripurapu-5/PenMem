from __future__ import annotations

import base64
import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, unquote


def run_micro_utility(operation: str, payload: str) -> dict[str, Any]:
    """Offline CyberChef-style local utilities so testers never paste secrets into public web tools."""
    op = operation.strip().lower()
    if op == "base64_decode":
        padded = payload.strip() + "=" * ((4 - len(payload.strip()) % 4) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
        return {"operation": op, "result": decoded}
    if op == "base64_encode":
        return {"operation": op, "result": base64.b64encode(payload.encode("utf-8")).decode("ascii")}
    if op == "url_decode":
        return {"operation": op, "result": unquote(payload)}
    if op == "url_encode":
        return {"operation": op, "result": quote(payload, safe="")}
    if op == "jwt_decode":
        parts = payload.strip().split(".")
        if len(parts) < 2:
            raise ValueError("Invalid JWT format; expected header.payload[.signature].")

        def _b64json(seg: str) -> Any:
            p = seg + "=" * ((4 - len(seg) % 4) % 4)
            return json.loads(base64.urlsafe_b64decode(p.encode("ascii")).decode("utf-8"))

        return {
            "operation": op,
            "result": json.dumps(
                {"header": _b64json(parts[0]), "payload": _b64json(parts[1]), "signature_present": len(parts) == 3 and bool(parts[2])},
                indent=2,
            ),
        }
    if op == "identify_hash":
        h = payload.strip()
        candidates = []
        if re.fullmatch(r"[0-9a-fA-F]{32}", h):
            candidates.extend(["MD5", "NTLM", "MD4"])
        elif re.fullmatch(r"[0-9a-fA-F]{40}", h):
            candidates.append("SHA-1")
        elif re.fullmatch(r"[0-9a-fA-F]{64}", h):
            candidates.append("SHA-256")
        elif re.fullmatch(r"[0-9a-fA-F]{128}", h):
            candidates.append("SHA-512")
        elif h.startswith(("$2a$", "$2b$", "$2y$")):
            candidates.append("bcrypt")
        elif h.startswith("$6$"):
            candidates.append("sha512crypt")
        return {
            "operation": op,
            "result": f"Length={len(h)}; Possible types: {', '.join(candidates) if candidates else 'Unknown / custom format'}",
        }
    if op == "epoch_to_iso":
        ts = float(payload.strip())
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        return {"operation": op, "result": dt.isoformat()}
    raise ValueError(f"Unsupported utility operation '{operation}'.")


def create_kb_note(
    conn: sqlite3.Connection, *, title: str, category: str = "technique", tags: str = "", content: str = ""
) -> dict[str, Any]:
    kid = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO kb_notes (id, title, category, tags, content, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (kid, title.strip(), category.strip(), tags.strip(), content, now, now),
    )
    return dict(conn.execute("SELECT * FROM kb_notes WHERE id = ?", (kid,)).fetchone())


def list_kb_notes(conn: sqlite3.Connection, query: str | None = None) -> list[dict[str, Any]]:
    if query and query.strip():
        like = f"%{query.strip()}%"
        rows = conn.execute(
            "SELECT * FROM kb_notes WHERE title LIKE ? OR tags LIKE ? OR content LIKE ? ORDER BY updated_at DESC",
            (like, like, like),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM kb_notes ORDER BY updated_at DESC").fetchall()
    return [dict(r) for r in rows]


def create_bookmark(
    conn: sqlite3.Connection, engagement_id: str, *, name: str, view_type: str = "graph", state: dict[str, Any]
) -> dict[str, Any]:
    bid = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO investigation_bookmarks (id, engagement_id, name, view_type, state_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (bid, engagement_id, name.strip(), view_type, json.dumps(state), now),
    )
    row = dict(conn.execute("SELECT * FROM investigation_bookmarks WHERE id = ?", (bid,)).fetchone())
    row["state"] = json.loads(row["state_json"] or "{}")
    return row


def list_bookmarks(conn: sqlite3.Connection, engagement_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM investigation_bookmarks WHERE engagement_id = ? ORDER BY created_at DESC",
        (engagement_id,),
    ).fetchall()
    return [{**dict(r), "state": json.loads(r["state_json"] or "{}")} for r in rows]
