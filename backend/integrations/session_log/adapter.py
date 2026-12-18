from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.core.activities.service import create_activity
from backend.core.evidence.service import store_evidence
from backend.core.graph.service import emit_graph_event
from backend.integrations.base import IntegrationAdapter
from backend.security.audit.service import record_audit_event
from backend.security.encryption.vault import EncryptedVault
from backend.security.redaction.service import redact_text
from shared.schemas import ActivityCreate, ActivityType, EvidenceType, RetentionMode

MAX_SESSION_LOG_BYTES = 10 * 1024 * 1024

_ZSH_EXTENDED_RE = re.compile(r"^:\s*(\d+):\d+;(.*)$")
_PROMPT_CMD_RE = re.compile(r"^(?:\$|PS\s+[^>]+>|[A-Za-z0-9_.-]+@[^#\$]+[#\$])\s*(.+)$")


class SessionLogAdapter(IntegrationAdapter):
    """
    Opt-in importer for terminal session logs (tmux captures, script transcripts,
    ~/.bash_history, ~/.zsh_history, PowerShell ConsoleHost_history.txt).
    Automatically redacts secrets before storing or indexing.
    """

    name = "session_log"
    parser_version = "1.0"

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("Session log payload is empty.")
        if len(source) > MAX_SESSION_LOG_BYTES:
            raise ValueError(f"Session log exceeds {MAX_SESSION_LOG_BYTES} bytes.")

    def parse(self, source: bytes) -> dict[str, Any]:
        self.validate(source)
        text = source.decode("utf-8", errors="replace")
        commands: list[str] = []

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            zsh_m = _ZSH_EXTENDED_RE.match(line)
            if zsh_m:
                cmd = zsh_m.group(2).strip()
            else:
                prompt_m = _PROMPT_CMD_RE.match(line)
                cmd = prompt_m.group(1).strip() if prompt_m else line
            if cmd and not cmd.startswith("#"):
                commands.append(redact_text(cmd).text)

        if not commands:
            raise ValueError("No commands or log lines extracted from session log.")
        return {"commands": commands[:500], "total_lines": len(text.splitlines())}

    def normalize(
        self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return [
            {
                "event_id": str(uuid.uuid4()),
                "engagement_id": engagement_id,
                "event_type": "command_execution",
                "source": "session_log",
                "timestamp": now,
                "data": {"command_redacted": cmd},
                "provenance": {"capture_method": "session_log_import", "source_file_hash": f"sha256:{source_hash}"},
            }
            for cmd in parsed_data["commands"]
        ]

    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return {"normalized_events": len(events)}

    def preview(
        self, conn: sqlite3.Connection, engagement_id: str, source: bytes, filename: str
    ) -> dict[str, Any]:
        parsed = self.parse(source)
        sha = hashlib.sha256(source).hexdigest()
        return {
            "filename": filename,
            "source_sha256": sha,
            "parser_version": self.parser_version,
            "counts": {"commands": len(parsed["commands"]), "total_lines": parsed["total_lines"]},
            "commands_preview": parsed["commands"][:30],
        }

    def commit(
        self,
        conn: sqlite3.Connection,
        vault: EncryptedVault,
        engagement_id: str,
        source: bytes,
        filename: str,
        *,
        retain_raw_evidence: bool = True,
        actor: str = "user",
    ) -> dict[str, Any]:
        parsed = self.parse(source)
        sha = hashlib.sha256(source).hexdigest()
        now = datetime.now(timezone.utc)
        import_id = str(uuid.uuid4())
        commands = parsed["commands"]

        ev_id: str | None = None
        if retain_raw_evidence:
            ev = store_evidence(
                conn,
                vault,
                engagement_id=engagement_id,
                filename=filename or "session.log",
                content_type="text/plain",
                data=source,
                evidence_type=EvidenceType.TERMINAL_OUTPUT,
                actor=actor,
            )
            ev_id = ev.id

        # Store one summary activity + up to 50 individual redacted command entries cleanly
        summary_act = create_activity(
            conn,
            engagement_id,
            ActivityCreate(
                activity_type=ActivityType.DISCOVERY_IMPORT,
                title=f"Session Log Import: {filename} ({len(commands)} commands)",
                source_tool="session_log",
                output_raw="\n".join(commands[:50]),
                retention_mode=RetentionMode.REDACTED,
            ),
            provenance={"capture_method": "session_log_import", "import_id": import_id, "source_file_hash": f"sha256:{sha}"},
            output_ref=ev_id,
            actor=actor,
        )
        if ev_id:
            conn.execute("UPDATE evidence SET activity_id = ? WHERE id = ?", (summary_act.id, ev_id))

        conn.execute(
            """
            INSERT INTO imports (id, engagement_id, source_tool, filename, source_sha256, parser_version, status, summary_json, created_at)
            VALUES (?, ?, 'session_log', ?, ?, ?, 'committed', '{}', ?)
            """,
            (import_id, engagement_id, filename, sha, self.parser_version, now.isoformat()),
        )

        activities_created = 1
        for cmd in commands[:50]:
            prog = cmd.split()[0] if cmd.split() else "shell"
            create_activity(
                conn,
                engagement_id,
                ActivityCreate(
                    activity_type=ActivityType.COMMAND_EXECUTION,
                    title=f"{prog}: {cmd[:80]}",
                    source_tool=prog,
                    command_raw=cmd,
                    retention_mode=RetentionMode.REDACTED,
                ),
                provenance={"capture_method": "session_log_import", "import_id": import_id},
                actor=actor,
            )
            activities_created += 1

        summary = {
            "import_id": import_id,
            "activity_id": summary_act.id,
            "evidence_id": ev_id,
            "source_sha256": sha,
            "commands_parsed": len(commands),
            "activities_created": activities_created,
        }
        conn.execute("UPDATE imports SET summary_json = ? WHERE id = ?", (json.dumps(summary), import_id))
        emit_graph_event(conn, engagement_id=engagement_id, event_type="import_committed", entity_type="import", entity_id=import_id, payload=summary)
        record_audit_event(conn, actor=actor, action="import.session_log.commit", object_type="import", object_id=import_id, engagement_id=engagement_id, metadata=summary)
        return summary
