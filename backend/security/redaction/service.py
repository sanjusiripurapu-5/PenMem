from __future__ import annotations

import re
from dataclasses import dataclass

REDACTION_POLICY_VERSION = "default-secrets-v1"


@dataclass(frozen=True)
class RedactionResult:
    text: str
    redacted_count: int
    matched_categories: tuple[str, ...]
    policy_version: str = REDACTION_POLICY_VERSION


_SECRET_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED:JWT]",
    ),
    (
        "bearer_auth",
        re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)[^\s\"']+"),
        r"\1[REDACTED:BEARER_TOKEN]",
    ),
    (
        "basic_auth",
        re.compile(r"(?i)(Authorization\s*:\s*Basic\s+)[A-Za-z0-9+/=]{8,}"),
        r"\1[REDACTED:BASIC_AUTH]",
    ),
    (
        "cookie_header",
        re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)[^\r\n]+"),
        r"\1[REDACTED:COOKIE]",
    ),
    (
        "url_userinfo",
        re.compile(r"(https?://)([^:/\s]+):([^@/\s]+)@"),
        r"\1\2:[REDACTED:PASSWORD]@",
    ),
    (
        "cli_secret_flag",
        re.compile(
            r"(?i)(--?(?:password|passwd|pass|token|api[-_]?key|secret|auth|bearer)\s*[= ]\s*)(\"[^\"]+\"|'[^']+'|\S+)"
        ),
        r"\1[REDACTED:SECRET]",
    ),
    (
        "kv_secret",
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|api_key|apikey|secret_key|secret|token|auth_token|access_token|refresh_token|session_id|x-api-key)\s*[:=]\s*)(\"[^\"]+\"|'[^']+'|[^\s,;]+)"
        ),
        r"\1[REDACTED:SECRET]",
    ),
)


def redact_text(raw: str | None) -> RedactionResult:
    """Deterministically mask likely credentials, tokens, cookies, and keys."""
    if not raw:
        return RedactionResult(text=raw or "", redacted_count=0, matched_categories=())

    current = raw
    total_hits = 0
    categories: list[str] = []

    for category, pattern, replacement in _SECRET_RULES:
        current, count = pattern.subn(replacement, current)
        if count > 0:
            total_hits += count
            categories.append(category)

    return RedactionResult(
        text=current,
        redacted_count=total_hits,
        matched_categories=tuple(categories),
    )


def redact_arguments(args: list[str]) -> tuple[list[str], int]:
    """Redact secrets inside CLI argument lists while preserving command structure."""
    redacted_args: list[str] = []
    total_hits = 0
    mask_next = False
    secret_flags = {
        "-p",
        "--password",
        "--passwd",
        "--pass",
        "--token",
        "--api-key",
        "--apikey",
        "--secret",
        "--auth",
        "--cookie",
        "-H",
        "--header",
    }

    for arg in args:
        if mask_next:
            if arg.lower().startswith(("authorization:", "cookie:", "x-api-key:")):
                res = redact_text(arg)
                redacted_args.append(res.text if res.redacted_count else f"{arg.split(':', 1)[0]}: [REDACTED:HEADER]")
                total_hits += max(1, res.redacted_count)
            else:
                redacted_args.append("[REDACTED:SECRET]")
                total_hits += 1
            mask_next = False
            continue

        lowered = arg.lower()
        if lowered in secret_flags:
            redacted_args.append(arg)
            mask_next = True
            continue

        res = redact_text(arg)
        redacted_args.append(res.text)
        total_hits += res.redacted_count

    return redacted_args, total_hits
