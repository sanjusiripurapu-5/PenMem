from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.security.audit.service import record_audit_event

CHECKLIST_TEMPLATES: dict[str, list[tuple[str, str, str, str]]] = {
    "OWASP_WSTG": [
        ("INFO", "WSTG-INFO-01", "Search engine & OSINT reconnaissance", "Enumerate public exposure and metadata."),
        ("CONF", "WSTG-CONF-04", "Review backup and unreferenced files", "Check exposed config, git, and backup artifacts."),
        ("ATHN", "WSTG-ATHN-02", "Test default credentials & auth bypass", "Validate login flows, MFA enforcement, and lockout."),
        ("SESS", "WSTG-SESS-02", "Verify cookie & session attributes", "Check HttpOnly, Secure, SameSite, and session rotation."),
        ("ATHZ", "WSTG-ATHZ-04", "Test Insecure Direct Object References (IDOR)", "Verify object-level authorization across roles."),
        ("INPV", "WSTG-INPV-05", "Test SQL / Command / Template injection", "Validate input handling on query and body parameters."),
        ("CRYP", "WSTG-CRYP-01", "Inspect TLS versions and cipher suites", "Verify weak TLS protocols and HSTS headers."),
    ],
    "OWASP_ASVS": [
        ("V2", "ASVS-2.1", "Password & credential storage policy", "Verify length, hashing, and rate-limiting controls."),
        ("V3", "ASVS-3.2", "Session binding & invalidation on logout", "Verify token revocation and idle timeouts."),
        ("V4", "ASVS-4.1", "Access control enforcement at API layer", "Verify deny-by-default authorization checks."),
        ("V14", "ASVS-14.4", "HTTP security headers & CORS policy", "Inspect CSP, CORS origins, and frame protections."),
    ],
    "PTES": [
        ("RECON", "PTES-01", "Intelligence gathering & DNS/ASN mapping", "Identify external domains, subdomains, and IPs."),
        ("ENUM", "PTES-02", "Port, service & banner enumeration", "Map listening services and exposed software versions."),
        ("VULN", "PTES-03", "Vulnerability correlation & manual verification", "Confirm scanner outputs with repeatable evidence."),
        ("POST", "PTES-04", "Post-exploitation & lateral path analysis", "Document privilege boundaries and impact safely."),
    ],
    "ACTIVE_DIRECTORY": [
        ("AD-ENUM", "AD-01", "Domain & trust enumeration", "Map domains, domain controllers, and forest trusts."),
        ("AD-SMB", "AD-02", "SMB signing & relay exposure check", "Check SMB signing requirements across hosts."),
        ("AD-KERB", "AD-03", "Kerberoasting & AS-REP Roasting review", "Check SPNs and pre-authentication settings."),
        ("AD-ACL", "AD-04", "ADCS & delegation ACL review", "Identify unconstrained delegation or ESC templates."),
    ],
}


def list_frameworks() -> list[dict[str, Any]]:
    return [
        {"id": key, "name": key.replace("_", " "), "items_count": len(items)}
        for key, items in CHECKLIST_TEMPLATES.items()
    ]


def seed_checklist(
    conn: sqlite3.Connection,
    engagement_id: str,
    framework: str,
    *,
    actor: str = "user",
) -> list[dict[str, Any]]:
    items = CHECKLIST_TEMPLATES.get(framework)
    if not items:
        raise ValueError(f"Unknown checklist framework '{framework}'.")
    now = datetime.now(timezone.utc).isoformat()
    for category, code, title, desc in items:
        conn.execute(
            """
            INSERT OR IGNORE INTO checklist_items (
                id, engagement_id, framework, category, item_code, title, description, status, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'not_tested', ?)
            """,
            (str(uuid.uuid4()), engagement_id, framework, category, code, title, desc, now),
        )
    record_audit_event(
        conn,
        actor=actor,
        action="checklist.seed",
        object_type="checklist",
        engagement_id=engagement_id,
        metadata={"framework": framework, "items_count": len(items)},
    )
    return list_checklist_items(conn, engagement_id, framework=framework)


def list_checklist_items(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    framework: str | None = None,
) -> list[dict[str, Any]]:
    if framework:
        rows = conn.execute(
            "SELECT * FROM checklist_items WHERE engagement_id = ? AND framework = ? ORDER BY item_code ASC",
            (engagement_id, framework),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM checklist_items WHERE engagement_id = ? ORDER BY framework ASC, item_code ASC",
            (engagement_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def update_checklist_item(
    conn: sqlite3.Connection,
    engagement_id: str,
    item_id: str,
    *,
    status: str | None = None,
    linked_activity_id: str | None = None,
    linked_evidence_id: str | None = None,
    notes: str | None = None,
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM checklist_items WHERE id = ? AND engagement_id = ?",
        (item_id, engagement_id),
    ).fetchone()
    if not row:
        return None
    allowed = {"not_tested", "in_progress", "tested", "not_applicable"}
    next_status = status if status in allowed else row["status"]
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE checklist_items
        SET status = ?,
            linked_activity_id = COALESCE(?, linked_activity_id),
            linked_evidence_id = COALESCE(?, linked_evidence_id),
            notes = COALESCE(?, notes),
            updated_at = ?
        WHERE id = ?
        """,
        (next_status, linked_activity_id, linked_evidence_id, notes, now, item_id),
    )
    return dict(conn.execute("SELECT * FROM checklist_items WHERE id = ?", (item_id,)).fetchone())
