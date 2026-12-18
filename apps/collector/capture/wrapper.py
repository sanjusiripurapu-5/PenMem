from __future__ import annotations

import ipaddress
import subprocess
import threading
import uuid
from datetime import datetime, timezone
from typing import IO

from backend.security.redaction.service import redact_arguments, redact_text
from shared.event_contracts import EventEnvelope, EventProvenance

COLLECTOR_VERSION = "0.1.0"
MAX_OUTPUT_EXCERPT_CHARS = 16000
MAX_STREAM_CAPTURE_BYTES = 1024 * 1024  # 1 MiB bounded stream buffer per pipe
DEFAULT_COMMAND_TIMEOUT_SECONDS = 300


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


def _read_bounded_stream(stream: IO[bytes] | None, limit_bytes: int, sink: list[bytes]) -> None:
    if stream is None:
        return
    captured = 0
    truncated = False
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if captured < limit_bytes:
                remaining = limit_bytes - captured
                sink.append(chunk[:remaining])
                captured += min(len(chunk), remaining)
                if len(chunk) > remaining:
                    truncated = True
            else:
                truncated = True
    finally:
        stream.close()
    if truncated:
        sink.append(b"\n[output truncated at bounded buffer limit]\n")


def execute_wrapped_command(
    *,
    engagement_id: str,
    device_id: str,
    command: list[str],
    target_override: str | None = None,
    timeout_seconds: int = DEFAULT_COMMAND_TIMEOUT_SECONDS,
) -> tuple[int, EventEnvelope]:
    """
    Explicitly run a single user-specified command with bounded streaming capture
    and an execution timeout, packaging a redacted EventEnvelope.
    """
    if not command:
        raise ValueError("No command provided to wrapper.")

    started = datetime.now(timezone.utc)
    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    t_out = threading.Thread(
        target=_read_bounded_stream,
        args=(proc.stdout, MAX_STREAM_CAPTURE_BYTES, stdout_chunks),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_read_bounded_stream,
        args=(proc.stderr, MAX_STREAM_CAPTURE_BYTES, stderr_chunks),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        returncode = proc.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        returncode = 124

    t_out.join(timeout=2)
    t_err.join(timeout=2)
    ended = datetime.now(timezone.utc)

    program = command[0]
    raw_args = command[1:]
    safe_args, _ = redact_arguments(raw_args)

    stdout_text = b"".join(stdout_chunks).decode("utf-8", errors="replace")
    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")
    combined_output = stdout_text
    if stderr_text:
        combined_output += ("\n--- stderr ---\n" if combined_output else "") + stderr_text
    if timed_out:
        combined_output += f"\n[pm: command timed out after {timeout_seconds}s and was terminated]"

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
            "exit_code": returncode,
            "timed_out": timed_out,
            "started_at": started.isoformat(),
            "ended_at": ended.isoformat(),
            "output_excerpt": redacted_output,
        },
        provenance=EventProvenance(
            capture_method="explicit_wrapper",
            collector_version=COLLECTOR_VERSION,
        ),
    )
    return returncode, envelope
