from __future__ import annotations

import ipaddress
import subprocess
import uuid
from datetime import datetime, timezone

from backend.security.redaction.service import redact_arguments, redact_text
from shared.event_contracts import EventEnvelope, EventProvenance

COLLECTOR_VERSION = "0.1.0"
MAX_OUTPUT_EXCERPT_CHARS = 16000


def infer_target(args: list[str]) -> str | None:
    """Best-effort extraction of target IP/hostname/URL from command arguments."""
    for token in reversed(args):
        if token.startswith("-"):
            continue
        if "://" in token:
            return token
        try:
            ipaddress.ip_address(token)
            return token
        except ValueError:
            pass
        if "." in token and not token.endswith((".xml", ".txt", ".json", ".pcap", ".log")):
            return token
    return None


def execute_wrapped_command(
    *,
    engagement_id: str,
    device_id: str,
    command: list[str],
    target_override: str | None = None,
) -> tuple[int, EventEnvelope]:
    """Explicitly run a single user-specified command and package a redacted EventEnvelope."""
    if not command:
        raise ValueError("No command provided to wrapper.")

    started = datetime.now(timezone.utc)
    proc = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
    )
    ended = datetime.now(timezone.utc)

    program = command[0]
    raw_args = command[1:]
    safe_args, _ = redact_arguments(raw_args)

    combined_output = ""
    if proc.stdout:
        combined_output += proc.stdout
    if proc.stderr:
        combined_output += ("\n--- stderr ---\n" if combined_output else "") + proc.stderr

    redacted_output = redact_text(combined_output[:MAX_OUTPUT_EXCERPT_CHARS]).text
    target = target_override or infer_target(raw_args)

    envelope = EventEnvelope(
        schema_version="1.0",
        event_id=str(uuid.uuid4()),
        device_id=device_id,
        engagement_id=engagement_id,
        event_type="network_scan" if program.lower().endswith("nmap") else "command_completed",
        occurred_at=ended,
        source="terminal_wrapper",
        target=target,
        payload={
            "program": program,
            "arguments_redacted": safe_args,
            "exit_code": proc.returncode,
            "started_at": started.isoformat(),
            "ended_at": ended.isoformat(),
            "output_excerpt": redacted_output,
        },
        provenance=EventProvenance(
            capture_method="explicit_wrapper",
            collector_version=COLLECTOR_VERSION,
        ),
    )
    return proc.returncode, envelope
