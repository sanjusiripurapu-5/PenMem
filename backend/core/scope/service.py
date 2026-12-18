from __future__ import annotations

import ipaddress
import posixpath
import sqlite3
import uuid
from datetime import datetime, timezone
from urllib.parse import unquote, urlparse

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


def _normalize_url_path(raw_path: str) -> str:
    decoded = raw_path or "/"
    for _ in range(3):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    decoded = decoded.replace("\\", "/")
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    norm = posixpath.normpath(decoded)
    # posixpath.normpath("//a") -> "//a"; collapse leading double slashes
    while norm.startswith("//"):
        norm = norm[1:]
    return norm


def _default_port(scheme: str) -> int | None:
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    return None


def _parse_target(raw: str) -> tuple[str | None, str, int | None, str]:
    """Return (scheme, host_or_cidr, port, normalized_path)."""
    text = raw.strip()
    lowered = text.lower()
    if "://" in lowered:
        parsed = urlparse(text)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        try:
            port = parsed.port
        except ValueError:
            port = None
        path = _normalize_url_path(parsed.path or "/")
        return scheme, host, port, path

    # Bracketed IPv6 with optional :port, e.g. [::1]:80 or [::1]/path
    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket != -1:
            host = text[1:end_bracket].lower()
            rest = text[end_bracket + 1 :]
            port: int | None = None
            path_part = ""
            if rest.startswith(":"):
                port_str, _, path_rest = rest[1:].partition("/")
                if port_str.isdigit():
                    port = int(port_str)
                if path_rest:
                    path_part = "/" + path_rest
            elif rest.startswith("/"):
                path_part = rest
            return None, host, port, _normalize_url_path(path_part) if path_part else ""

    # Bare IPv6 address (no brackets, multiple colons, no '/')
    if ":" in text and "/" not in text:
        try:
            ip_obj = ipaddress.ip_address(text)
            return None, str(ip_obj).lower(), None, ""
        except ValueError:
            pass

    # CIDR block (IPv4 or IPv6)
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
            return None, str(net).lower(), None, ""
        except ValueError:
            pass

    # host:port or host:port/path
    if ":" in text:
        host_part, _, rest = text.partition(":")
        if "/" in rest:
            port_str, _, path_rest = rest.partition("/")
            port_val = int(port_str) if port_str.isdigit() else None
            return None, host_part.lower().rstrip("."), port_val, _normalize_url_path("/" + path_rest)
        if rest.isdigit():
            return None, host_part.lower().rstrip("."), int(rest), ""

    if "/" in text:
        host_part, _, path_rest = text.partition("/")
        return None, host_part.lower().rstrip("."), None, _normalize_url_path("/" + path_rest)

    return None, lowered.rstrip("."), None, ""


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


def _parse_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(value.strip("[]"), strict=False)
    except ValueError:
        return None


def _path_matches_prefix(cand_path: str, rule_path: str) -> bool:
    if rule_path == "/":
        return True
    rule_clean = rule_path.rstrip("/")
    cand_clean = cand_path.rstrip("/") or "/"
    return cand_clean == rule_clean or cand_clean.startswith(rule_clean + "/")


def _matches_entry(candidate_raw: str, entry: ScopeEntry) -> bool:
    cand_scheme, cand_host, cand_port, cand_path = _parse_target(candidate_raw)
    rule_scheme, rule_host, rule_port, rule_path = _parse_target(entry.target)

    if entry.target_type == ScopeTargetType.CIDR:
        rule_net = _parse_network(entry.target.strip())
        if rule_net is None:
            return False
        cand_ip = _parse_ip(cand_host)
        if cand_ip is not None:
            return cand_ip in rule_net
        cand_net = _parse_network(cand_host)
        if cand_net is not None and cand_net.version == rule_net.version:
            if entry.exclusion_flag:
                return cand_net.overlaps(rule_net)
            return cand_net.subnet_of(rule_net)  # type: ignore[arg-type]
        return False

    if entry.target_type == ScopeTargetType.IP_ADDRESS:
        rule_ip = _parse_ip(rule_host)
        cand_ip = _parse_ip(cand_host)
        if cand_ip is not None and rule_ip is not None:
            if cand_ip != rule_ip:
                return False
            if rule_port is not None and cand_port != rule_port:
                return False
            return True
        cand_net = _parse_network(cand_host)
        if entry.exclusion_flag and cand_net is not None and rule_ip is not None and cand_net.version == rule_ip.version:
            return rule_ip in cand_net
        return cand_host == rule_host

    if entry.target_type == ScopeTargetType.URL:
        if rule_scheme and cand_scheme and cand_scheme != rule_scheme:
            return False
        if cand_host != rule_host:
            return False
        rule_eff_port = rule_port or (_default_port(rule_scheme) if rule_scheme else None)
        cand_eff_port = cand_port or (_default_port(cand_scheme) if cand_scheme else None)
        if rule_eff_port is not None and cand_eff_port is not None and rule_eff_port != cand_eff_port:
            return False
        if rule_path:
            return _path_matches_prefix(cand_path or "/", rule_path)
        return True

    if entry.target_type == ScopeTargetType.DOMAIN:
        if rule_host.startswith("*."):
            suffix = rule_host[2:]
            return cand_host == suffix or cand_host.endswith("." + suffix)
        return cand_host == rule_host or cand_host.endswith("." + rule_host)

    if entry.target_type == ScopeTargetType.HOSTNAME:
        return cand_host == rule_host

    return candidate_raw.strip().lower() == entry.target.strip().lower()


def validate_target_against_scope(
    conn: sqlite3.Connection, engagement_id: str, target: str
) -> ScopeValidationResult:
    """
    Deterministic scope check:
    1. Exclusions ALWAYS override inclusions (and any CIDR overlap with an exclusion is excluded).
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
                reason=f"Target matches or overlaps explicit exclusion '{exc.target}' (exclusions override inclusions).",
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
