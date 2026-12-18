from __future__ import annotations

import ipaddress
import sqlite3
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from backend.core.engagements.service import get_engagement
from backend.security.audit.service import record_audit_event
from shared.schemas import (
    ScopeDecision,
    ScopeEntry,
    ScopeEntryCreate,
    ScopePermission,
    ScopeTargetType,
    ScopeValidationResult,
)


def _row_to_scope_entry(row: sqlite3.Row) -> ScopeEntry:
    return ScopeEntry(
        id=row["id"],
        engagement_id=row["engagement_id"],
        target=row["target"],
        target_type=ScopeTargetType(row["target_type"]),
        permission=ScopePermission(row["permission"]),
        exclusion_flag=bool(row["exclusion_flag"]),
        notes=row["notes"],
        created_at=datetime.fromisoformat(row["created_at"]),
    )


def add_scope_entry(
    conn: sqlite3.Connection,
    engagement_id: str,
    payload: ScopeEntryCreate,
    *,
    actor: str = "user",
) -> ScopeEntry:
    entry_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    permission = ScopePermission.EXCLUDE if payload.exclusion_flag else ScopePermission.ALLOW
    target_norm = payload.target.strip()
    conn.execute(
        """
        INSERT INTO scope_entries (id, engagement_id, target, target_type, permission, exclusion_flag, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            entry_id,
            engagement_id,
            target_norm,
            payload.target_type.value,
            permission.value,
            1 if payload.exclusion_flag else 0,
            payload.notes,
            now.isoformat(),
        ),
    )
    record_audit_event(
        conn,
        actor=actor,
        action="scope.add",
        object_type="scope_entry",
        object_id=entry_id,
        engagement_id=engagement_id,
        metadata={
            "target": target_norm,
            "target_type": payload.target_type.value,
            "exclusion": payload.exclusion_flag,
        },
    )
    return ScopeEntry(
        id=entry_id,
        engagement_id=engagement_id,
        target=target_norm,
        target_type=payload.target_type,
        permission=permission,
        exclusion_flag=payload.exclusion_flag,
        notes=payload.notes,
        created_at=now,
    )


def list_scope_entries(conn: sqlite3.Connection, engagement_id: str) -> list[ScopeEntry]:
    rows = conn.execute(
        """
        SELECT * FROM scope_entries
        WHERE engagement_id = ?
        ORDER BY exclusion_flag DESC, created_at ASC
        """,
        (engagement_id,),
    ).fetchall()
    return [_row_to_scope_entry(r) for r in rows]


def remove_scope_entry(
    conn: sqlite3.Connection,
    engagement_id: str,
    entry_id: str,
    *,
    actor: str = "user",
) -> bool:
    row = conn.execute(
        "SELECT * FROM scope_entries WHERE id = ? AND engagement_id = ?",
        (entry_id, engagement_id),
    ).fetchone()
    if not row:
        return False
    conn.execute(
        "DELETE FROM scope_entries WHERE id = ? AND engagement_id = ?",
        (entry_id, engagement_id),
    )
    record_audit_event(
        conn,
        actor=actor,
        action="scope.remove",
        object_type="scope_entry",
        object_id=entry_id,
        engagement_id=engagement_id,
        metadata={"target": row["target"], "exclusion": bool(row["exclusion_flag"])},
    )
    return True


def _extract_host_and_path(raw: str) -> tuple[str, str]:
    text = raw.strip().lower()
    if "://" in text:
        parsed = urlparse(text)
        host = (parsed.hostname or "").lower().rstrip(".")
        path = parsed.path or "/"
        return host, path
    # Strip optional port for host/ip checks when not an IPv6 literal with colons
    if text.count(":") == 1 and "/" not in text:
        host_part = text.split(":", 1)[0]
        return host_part.rstrip("."), ""
    if "/" in text:
        try:
            ipaddress.ip_network(text, strict=False)
            return text, ""
        except ValueError:
            host_part, _, rest = text.partition("/")
            return host_part.rstrip("."), "/" + rest
    return text.rstrip("."), ""


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


def _matches_entry(candidate_raw: str, entry: ScopeEntry) -> bool:
    cand_host, cand_path = _extract_host_and_path(candidate_raw)
    rule_raw = entry.target.strip().lower()
    rule_host, rule_path = _extract_host_and_path(rule_raw)

    if entry.target_type == ScopeTargetType.CIDR:
        try:
            net = ipaddress.ip_network(rule_raw, strict=False)
        except ValueError:
            return False
        cand_ip = _parse_ip(cand_host)
        if cand_ip is not None:
            return cand_ip in net
        try:
            cand_net = ipaddress.ip_network(cand_host, strict=False)
            return cand_net.subnet_of(net)  # type: ignore[arg-type]
        except ValueError:
            return False

    if entry.target_type == ScopeTargetType.IP_ADDRESS:
        cand_ip = _parse_ip(cand_host)
        rule_ip = _parse_ip(rule_host)
        if cand_ip is not None and rule_ip is not None:
            return cand_ip == rule_ip
        return cand_host == rule_host

    if entry.target_type == ScopeTargetType.URL:
        if "://" in rule_raw and "://" in candidate_raw.strip().lower():
            p_cand = urlparse(candidate_raw.strip().lower())
            p_rule = urlparse(rule_raw)
            if p_cand.scheme != p_rule.scheme:
                return False
        if cand_host != rule_host:
            return False
        if rule_path and rule_path != "/":
            return cand_path.startswith(rule_path)
        return True

    if entry.target_type == ScopeTargetType.DOMAIN:
        if rule_host.startswith("*."):
            suffix = rule_host[2:]
            return cand_host == suffix or cand_host.endswith("." + suffix)
        return cand_host == rule_host or cand_host.endswith("." + rule_host)

    if entry.target_type == ScopeTargetType.HOSTNAME:
        return cand_host == rule_host

    return candidate_raw.strip().lower() == rule_raw


def validate_target_against_scope(
    conn: sqlite3.Connection, engagement_id: str, target: str
) -> ScopeValidationResult:
    """
    Deterministic scope check:
    1. Exclusions ALWAYS override inclusions.
    2. If no scope entries exist at all, return UNKNOWN.
    3. Otherwise match inclusions -> IN_SCOPE, else OUT_OF_SCOPE.
    4. Authorized is true only when explicitly IN_SCOPE and engagement has authorization_notes.
    """
    eng = get_engagement(conn, engagement_id)
    has_auth_notes = bool(eng and eng.authorization_notes and eng.authorization_notes.strip())

    entries = list_scope_entries(conn, engagement_id)
    if not entries:
        return ScopeValidationResult(
            target=target,
            decision=ScopeDecision.UNKNOWN,
            reason="No scope entries defined for engagement.",
            authorized=False,
        )

    exclusions = [e for e in entries if e.exclusion_flag]
    inclusions = [e for e in entries if not e.exclusion_flag]

    for exc in exclusions:
        if _matches_entry(target, exc):
            return ScopeValidationResult(
                target=target,
                decision=ScopeDecision.EXCLUDED,
                matched_entry_id=exc.id,
                matched_target=exc.target,
                reason=f"Target matches explicit exclusion '{exc.target}' (exclusions override inclusions).",
                authorized=False,
            )

    for inc in inclusions:
        if _matches_entry(target, inc):
            return ScopeValidationResult(
                target=target,
                decision=ScopeDecision.IN_SCOPE,
                matched_entry_id=inc.id,
                matched_target=inc.target,
                reason=(
                    f"Target matches allowed scope '{inc.target}'."
                    + ("" if has_auth_notes else " Note: authorization notes are empty.")
                ),
                authorized=has_auth_notes,
            )

    return ScopeValidationResult(
        target=target,
        decision=ScopeDecision.OUT_OF_SCOPE,
        reason="Target does not match any allowed scope entry.",
        authorized=False,
    )
