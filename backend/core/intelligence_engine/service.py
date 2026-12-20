from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.core.findings.service import create_finding, get_finding, update_finding
from backend.core.graph.service import add_manual_edge, emit_graph_event
from backend.security.audit.service import record_audit_event
from shared.schemas import (
    FindingCreate,
    FindingLifecycleStatus,
    FindingSeverity,
    FindingUpdate,
    ValidationStatus,
)

# --- Correlation Engine ---


def generate_correlation_suggestions(
    conn: sqlite3.Connection, engagement_id: str
) -> list[dict[str, Any]]:
    """
    Deterministic correlation engine proposing:
    1) Unlinked evidence -> findings sharing target/IP/title tokens
    2) Potentially duplicate findings sharing affected asset
    3) Root-cause clusters sharing technology/service
    All suggestions stay 'pending' until explicitly reviewed by the user.
    """
    now = datetime.now(timezone.utc).isoformat()
    created: list[dict[str, Any]] = []

    def _insert_suggestion(
        *,
        suggestion_type: str,
        source_type: str,
        source_id: str,
        target_type: str,
        target_id: str,
        relationship_type: str,
        rationale: str,
        confidence: float,
        source_records: list[str],
    ) -> None:
        exists = conn.execute(
            """
            SELECT id FROM correlation_suggestions
            WHERE engagement_id = ? AND source_type = ? AND source_id = ?
              AND target_type = ? AND target_id = ? AND relationship_type = ?
            """,
            (engagement_id, source_type, source_id, target_type, target_id, relationship_type),
        ).fetchone()
        if exists:
            return
        sid = str(uuid.uuid4())
        conn.execute(
            """
            INSERT INTO correlation_suggestions (
                id, engagement_id, suggestion_type, source_type, source_id,
                target_type, target_id, relationship_type, rationale, confidence,
                status, source_records_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (
                sid,
                engagement_id,
                suggestion_type,
                source_type,
                source_id,
                target_type,
                target_id,
                relationship_type,
                rationale,
                confidence,
                json.dumps(source_records),
                now,
            ),
        )
        created.append({"id": sid, "suggestion_type": suggestion_type, "rationale": rationale})

    findings = conn.execute(
        "SELECT id, asset_id, source_activity_id, title, description FROM findings WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    unlinked_ev = conn.execute(
        "SELECT id, activity_id, filename FROM evidence WHERE engagement_id = ? AND finding_id IS NULL AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    assets_by_id = {
        r["id"]: r
        for r in conn.execute(
            "SELECT id, canonical_value, asset_type FROM assets WHERE engagement_id = ? AND is_deleted = 0",
            (engagement_id,),
        ).fetchall()
    }

    # 1. Suggest linking unlinked evidence to findings sharing activity or asset tokens
    for ev in unlinked_ev:
        fname_lower = ev["filename"].lower()
        for f in findings:
            matched_reason = None
            conf = 0.65
            if ev["activity_id"] and f["source_activity_id"] and ev["activity_id"] == f["source_activity_id"]:
                matched_reason = f"Evidence '{ev['filename']}' came from the same activity as finding '{f['title']}'."
                conf = 0.85
            elif f["asset_id"] and f["asset_id"] in assets_by_id:
                canon = assets_by_id[f["asset_id"]]["canonical_value"].lower()
                if canon and canon in fname_lower:
                    matched_reason = f"Filename '{ev['filename']}' references affected asset '{canon}'."
                    conf = 0.72
            if matched_reason:
                _insert_suggestion(
                    suggestion_type="evidence_link",
                    source_type="finding",
                    source_id=f["id"],
                    target_type="evidence",
                    target_id=ev["id"],
                    relationship_type="SUPPORTED_BY",
                    rationale=matched_reason,
                    confidence=conf,
                    source_records=[f["id"], ev["id"]],
                )

    # 2. Suggest potential duplicate findings on the same asset
    for idx, f1 in enumerate(findings):
        tokens1 = {t for t in f1["title"].lower().split() if len(t) > 3}
        for f2 in findings[idx + 1 :]:
            if f1["asset_id"] and f1["asset_id"] == f2["asset_id"]:
                tokens2 = {t for t in f2["title"].lower().split() if len(t) > 3}
                overlap = tokens1 & tokens2
                if overlap:
                    _insert_suggestion(
                        suggestion_type="duplicate_finding",
                        source_type="finding",
                        source_id=f1["id"],
                        target_type="finding",
                        target_id=f2["id"],
                        relationship_type="RELATED_TO",
                        rationale=f"Both findings affect the same asset and share keywords ({', '.join(sorted(overlap)[:4])}). Review whether they are duplicates or share root cause.",
                        confidence=0.68,
                        source_records=[f1["id"], f2["id"]],
                    )

    return created


def list_correlation_suggestions(
    conn: sqlite3.Connection, engagement_id: str, *, status: str | None = None
) -> list[dict[str, Any]]:
    if status:
        rows = conn.execute(
            "SELECT * FROM correlation_suggestions WHERE engagement_id = ? AND status = ? ORDER BY created_at DESC",
            (engagement_id, status),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM correlation_suggestions WHERE engagement_id = ? ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()
    return [
        {
            **dict(r),
            "source_records": json.loads(r["source_records_json"] or "[]"),
        }
        for r in rows
    ]


def review_correlation_suggestion(
    conn: sqlite3.Connection,
    engagement_id: str,
    suggestion_id: str,
    *,
    decision: str,  # accepted | rejected
    reason: str = "",
    actor: str = "user",
) -> dict[str, Any] | None:
    if decision not in ("accepted", "rejected"):
        raise ValueError("Decision must be 'accepted' or 'rejected'.")
    row = conn.execute(
        "SELECT * FROM correlation_suggestions WHERE id = ? AND engagement_id = ?",
        (suggestion_id, engagement_id),
    ).fetchone()
    if not row:
        return None

    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE correlation_suggestions
        SET status = ?, decision_reason = ?, reviewed_at = ?
        WHERE id = ?
        """,
        (decision, reason, now, suggestion_id),
    )

    if decision == "accepted":
        if row["suggestion_type"] == "evidence_link" and row["source_type"] == "finding" and row["target_type"] == "evidence":
            conn.execute(
                "UPDATE evidence SET finding_id = ? WHERE id = ? AND engagement_id = ? AND finding_id IS NULL",
                (row["source_id"], row["target_id"], engagement_id),
            )
        add_manual_edge(
            conn,
            engagement_id,
            source_type=row["source_type"],
            source_id=row["source_id"],
            target_type=row["target_type"],
            target_id=row["target_id"],
            relationship_type=row["relationship_type"],
            validation_status="confirmed",
            confidence=float(row["confidence"]),
            rationale=reason or row["rationale"],
            actor=actor,
        )

    record_audit_event(
        conn,
        actor=actor,
        action=f"correlation.{decision}",
        object_type="correlation_suggestion",
        object_id=suggestion_id,
        engagement_id=engagement_id,
        metadata={"reason": reason},
    )
    updated = conn.execute("SELECT * FROM correlation_suggestions WHERE id = ?", (suggestion_id,)).fetchone()
    return dict(updated) if updated else None


# --- Coverage, Gaps, & Contextual Risk Prioritization ---


def compute_investigation_intelligence(
    conn: sqlite3.Connection, engagement_id: str
) -> dict[str, Any]:
    """
    Compute explainable Engagement Progress Score (not a target security rating!),
    unassessed services (accounting for activities and findings), evidence gaps,
    root-cause clusters (by shared technology/service/rule), and prioritized findings.
    """
    assets = conn.execute(
        "SELECT id, asset_type, canonical_value, metadata_json FROM assets WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    findings = conn.execute(
        "SELECT * FROM findings WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    activities = conn.execute(
        "SELECT id, activity_type, title, source_tool, target, notes FROM activities WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    activities_count = len(activities)
    scope_count = int(
        conn.execute("SELECT COUNT(*) AS c FROM scope_entries WHERE engagement_id = ? AND exclusion_flag = 0", (engagement_id,)).fetchone()["c"]
    )
    open_hypotheses = int(
        conn.execute("SELECT COUNT(*) AS c FROM hypotheses WHERE engagement_id = ? AND is_deleted = 0 AND status IN ('proposed', 'investigating')", (engagement_id,)).fetchone()["c"]
    )

    finding_ids_by_asset = {f["asset_id"] for f in findings if f["asset_id"]}
    # Activities (other than raw discovery imports) count as assessment checks against matching targets/ports
    assessment_activities = [
        a for a in activities if a["activity_type"] not in ("discovery_import",)
    ]
    unassessed_services: list[dict[str, Any]] = []
    services_total = 0
    for a in assets:
        if a["asset_type"] != "service":
            continue
        services_total += 1
        meta = json.loads(a["metadata_json"] or "{}")
        canon = a["canonical_value"]
        host_part = canon.split(":")[0] if ":" in canon else canon
        port_str = str(meta.get("port", ""))
        has_finding = a["id"] in finding_ids_by_asset
        has_activity = any(
            (act["target"] and (host_part in act["target"] or canon in act["target"]))
            or (port_str and port_str in f"{act['title']} {act['notes'] or ''}")
            for act in assessment_activities
        )
        if not has_finding and not has_activity:
            unassessed_services.append({"id": a["id"], "canonical_value": canon, "metadata": meta})

    ev_counts = {
        r["finding_id"]: int(r["c"])
        for r in conn.execute(
            "SELECT finding_id, COUNT(*) AS c FROM evidence WHERE engagement_id = ? AND finding_id IS NOT NULL AND is_deleted = 0 GROUP BY finding_id",
            (engagement_id,),
        ).fetchall()
    }
    findings_without_evidence = [
        {"id": f["id"], "title": f["title"], "severity": f["severity"]}
        for f in findings
        if ev_counts.get(f["id"], 0) == 0
    ]
    unvalidated_findings = [
        {"id": f["id"], "title": f["title"], "validation_status": f["validation_status"]}
        for f in findings
        if f["validation_status"] in ("unverified", "needs_validation")
    ]

    # Checklist progress
    chk_total = int(
        conn.execute("SELECT COUNT(*) AS c FROM checklist_items WHERE engagement_id = ?", (engagement_id,)).fetchone()["c"]
    )
    chk_done = int(
        conn.execute("SELECT COUNT(*) AS c FROM checklist_items WHERE engagement_id = ? AND status IN ('tested', 'not_applicable')", (engagement_id,)).fetchone()["c"]
    )

    # Engagement Progress Score (transparent contributing factors)
    scope_pts = 20 if scope_count > 0 else 0
    act_pts = min(20, activities_count * 4)
    svc_assessed_ratio = (
        (services_total - len(unassessed_services)) / services_total if services_total > 0 else (1.0 if len(assets) > 0 and activities_count > 0 else 0.0)
    )
    svc_pts = round(25 * svc_assessed_ratio)
    val_ratio = (len(findings) - len(unvalidated_findings)) / len(findings) if findings else 0.0
    val_pts = round(20 * val_ratio) if findings else (10 if activities_count > 0 else 0)
    chk_pts = round(15 * (chk_done / chk_total)) if chk_total > 0 else 0
    coverage_score = min(100, scope_pts + act_pts + svc_pts + val_pts + chk_pts)

    # Root cause clustering by shared service/technology/rule prefix (not solely affected asset)
    clusters_map: dict[str, list[dict[str, Any]]] = {}
    asset_meta_lookup = {a["id"]: json.loads(a["metadata_json"] or "{}") for a in assets}
    for f in findings:
        ameta = asset_meta_lookup.get(f["asset_id"], {})
        svc_name = ameta.get("service") or ameta.get("product")
        if svc_name:
            cluster_key = f"service:{svc_name}"
        elif f["title"].startswith("[") and "]" in f["title"]:
            cluster_key = f"rule:{f['title'][1:f['title'].index(']')]}"
        else:
            cluster_key = f"severity:{f['severity']}"
        clusters_map.setdefault(cluster_key, []).append({"id": f["id"], "title": f["title"], "severity": f["severity"]})
    root_cause_clusters = [
        {"group": grp, "count": len(items), "findings": items}
        for grp, items in clusters_map.items()
        if len(items) >= 2
    ]

    # Contextual Risk Prioritization
    overrides = {
        r["finding_id"]: dict(r)
        for r in conn.execute("SELECT * FROM finding_risk_overrides").fetchall()
    }
    sev_weights = {"critical": 45, "high": 35, "medium": 22, "low": 10, "info": 4}
    val_weights = {"confirmed": 25, "needs_validation": 12, "unverified": 8, "inconclusive": 5, "rejected": 0}
    prioritized: list[dict[str, Any]] = []
    for f in findings:
        sev_score = sev_weights.get(f["severity"], 10)
        val_score = val_weights.get(f["validation_status"], 8)
        ev_cnt = ev_counts.get(f["id"], 0)
        ev_score = min(15, ev_cnt * 8)
        asset_score = 10 if f["asset_id"] else 0
        open_bonus = 5 if f["status"] not in ("closed",) else -20
        computed = max(0, min(100, sev_score + val_score + ev_score + asset_score + open_bonus))
        ov = overrides.get(f["id"])
        final_score = int(ov["override_score"]) if ov else computed
        prioritized.append(
            {
                "finding_id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "validation_status": f["validation_status"],
                "lifecycle_status": f["status"],
                "evidence_count": ev_cnt,
                "computed_score": computed,
                "final_score": final_score,
                "override": ov,
                "factors": {
                    "severity": sev_score,
                    "validation": val_score,
                    "evidence_confidence": ev_score,
                    "asset_context": asset_score,
                    "remediation_state": open_bonus,
                },
            }
        )
    prioritized.sort(key=lambda x: x["final_score"], reverse=True)

    recommendations: list[str] = []
    if scope_count == 0:
        recommendations.append("Define authorized scope entries and exclusions before further testing.")
    if unvalidated_findings:
        recommendations.append(f"Validate {len(unvalidated_findings)} unverified/needs-validation finding(s).")
    if findings_without_evidence:
        recommendations.append(f"Attach supporting evidence to {len(findings_without_evidence)} finding(s).")
    if unassessed_services:
        recommendations.append(f"Review {len(unassessed_services)} discovered service(s) with no linked findings or checks yet.")
    if open_hypotheses:
        recommendations.append(f"Investigate {open_hypotheses} open hypothesis/hypotheses on the Investigation Board.")

    # Service-specific deterministic investigation task leads (linked to triggering assets/activities, requiring human approval)
    existing_task_titles = {
        r["title"].strip().lower()
        for r in conn.execute(
            "SELECT title FROM notes_tasks WHERE engagement_id = ? AND is_deleted = 0 AND item_type = 'task'",
            (engagement_id,),
        ).fetchall()
    }
    suggested_tasks: list[dict[str, Any]] = []
    seen_suggestion_titles: set[str] = set()
    _SERVICE_PLAYBOOKS: dict[str, tuple[str, str]] = {
        "ssh": (
            "Enumerate SSH auth methods & host key posture",
            "Check supported authentication methods (pubkey vs password), banner/version, and weak KEX/cipher support as an assessment lead.",
        ),
        "http": (
            "Review HTTP security headers, endpoints & auth surface",
            "Inspect response headers, directory/route structure, authentication boundaries, and cookie flags.",
        ),
        "https": (
            "Verify HTTPS TLS posture, certificates & web surface",
            "Inspect TLS certificate/ciphers, HSTS/CSP headers, and exposed application endpoints.",
        ),
        "mysql": (
            "Assess MySQL network exposure & authentication controls",
            "Check whether remote access is restricted, verify TLS requirements, and validate non-default credentials within authorized scope.",
        ),
        "postgresql": (
            "Assess PostgreSQL exposure & pg_hba authentication posture",
            "Confirm network exposure, SSL enforcement, and authentication configuration within authorized scope.",
        ),
        "smb": (
            "Verify SMB signing, dialect & share permissions",
            "Check SMB message signing requirement, dialect versions, and accessible shares.",
        ),
        "microsoft-ds": (
            "Verify SMB signing, dialect & share permissions",
            "Check SMB message signing requirement, dialect versions, and accessible shares.",
        ),
        "rdp": (
            "Assess RDP Network Level Authentication (NLA) & encryption",
            "Verify NLA enforcement, TLS security layer, and authorized user exposure.",
        ),
        "ms-wbt-server": (
            "Assess RDP Network Level Authentication (NLA) & encryption",
            "Verify NLA enforcement, TLS security layer, and authorized user exposure.",
        ),
        "dns": (
            "Check DNS zone transfer, recursion & record hygiene",
            "Inspect whether AXFR/recursion is exposed on authorized DNS services and record observed hostnames.",
        ),
    }

    for a in unassessed_services[:12]:
        canon = a["canonical_value"]
        meta = a.get("metadata") or {}
        svc_raw = str(meta.get("service") or meta.get("scheme") or "").lower()
        port_raw = str(meta.get("port") or "")
        if not svc_raw:
            if port_raw == "22":
                svc_raw = "ssh"
            elif port_raw in ("80", "8080"):
                svc_raw = "http"
            elif port_raw in ("443", "8443"):
                svc_raw = "https"
            elif port_raw == "3306":
                svc_raw = "mysql"
            elif port_raw == "5432":
                svc_raw = "postgresql"
            elif port_raw == "445":
                svc_raw = "smb"
            elif port_raw == "3389":
                svc_raw = "rdp"
            elif port_raw == "53":
                svc_raw = "dns"
        lead_tpl = _SERVICE_PLAYBOOKS.get(svc_raw)
        if not lead_tpl:
            lead_title = f"Assess service {canon}"
            lead_rationale = f"Discovered service '{canon}' has no recorded assessment activity or finding yet."
        else:
            lead_title = f"{lead_tpl[0]} on {canon}"
            lead_rationale = lead_tpl[1]

        tkey = lead_title.strip().lower()
        if tkey in existing_task_titles or tkey in seen_suggestion_titles:
            continue
        seen_suggestion_titles.add(tkey)
        src_act_row = conn.execute(
            "SELECT source_activity_id FROM assets WHERE id = ?",
            (a["id"],),
        ).fetchone()
        suggested_tasks.append(
            {
                "title": lead_title,
                "rationale": f"{lead_rationale} (Investigation lead only — not a vulnerability claim.)",
                "service": svc_raw or "service",
                "target": canon,
                "source_asset_id": a["id"],
                "source_activity_id": src_act_row["source_activity_id"] if src_act_row else None,
            }
        )

    return {
        "engagement_progress_score": coverage_score,
        "coverage_score": coverage_score,
        "coverage_disclaimer": "Engagement progress score reflects recorded assessment activity and checklist completion, not target security.",
        "coverage_factors": {
            "scope_defined": scope_pts,
            "activity_depth": act_pts,
            "services_assessed": svc_pts,
            "finding_validation": val_pts,
            "checklist_completion": chk_pts,
        },
        "gaps": {
            "unassessed_services": unassessed_services[:25],
            "findings_without_evidence": findings_without_evidence,
            "unvalidated_findings": unvalidated_findings,
            "open_hypotheses_count": open_hypotheses,
        },
        "root_cause_clusters": root_cause_clusters,
        "prioritized_findings": prioritized,
        "recommendations": recommendations,
        "suggested_tasks": suggested_tasks,
    }


# --- Hypotheses & Investigation Board ---


def create_hypothesis(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    title: str,
    description: str = "",
    confidence: float = 0.5,
    linked_asset_id: str | None = None,
    actor: str = "user",
) -> dict[str, Any]:
    hid = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO hypotheses (id, engagement_id, title, description, status, confidence, linked_asset_id, is_deleted, created_at, updated_at)
        VALUES (?, ?, ?, ?, 'proposed', ?, ?, 0, ?, ?)
        """,
        (hid, engagement_id, title, description, confidence, linked_asset_id, now, now),
    )
    emit_graph_event(
        conn,
        engagement_id=engagement_id,
        event_type="hypothesis_created",
        entity_type="hypothesis",
        entity_id=hid,
        payload={"title": title},
    )
    record_audit_event(conn, actor=actor, action="hypothesis.create", object_type="hypothesis", object_id=hid, engagement_id=engagement_id)
    return dict(conn.execute("SELECT * FROM hypotheses WHERE id = ?", (hid,)).fetchone())


def list_hypotheses(conn: sqlite3.Connection, engagement_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM hypotheses WHERE engagement_id = ? AND is_deleted = 0 ORDER BY updated_at DESC",
        (engagement_id,),
    ).fetchall()
    result = []
    for r in rows:
        item = dict(r)
        ev_links = [
            dict(er)
            for er in conn.execute(
                """
                SELECT he.*, e.filename
                FROM hypothesis_evidence he
                LEFT JOIN evidence e ON e.id = he.evidence_id
                WHERE he.hypothesis_id = ?
                ORDER BY he.created_at DESC
                """,
                (r["id"],),
            ).fetchall()
        ]
        item["evidence_links"] = ev_links
        result.append(item)
    return result


def update_hypothesis(
    conn: sqlite3.Connection,
    engagement_id: str,
    hypothesis_id: str,
    *,
    status: str | None = None,
    confidence: float | None = None,
    description: str | None = None,
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM hypotheses WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (hypothesis_id, engagement_id),
    ).fetchone()
    if not row:
        return None
    allowed_statuses = {"proposed", "investigating", "supported", "rejected", "inconclusive"}
    next_status = status if status in allowed_statuses else row["status"]
    next_conf = confidence if confidence is not None else row["confidence"]
    next_desc = description if description is not None else row["description"]
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "UPDATE hypotheses SET status = ?, confidence = ?, description = ?, updated_at = ? WHERE id = ?",
        (next_status, next_conf, next_desc, now, hypothesis_id),
    )
    emit_graph_event(
        conn,
        engagement_id=engagement_id,
        event_type="hypothesis_updated",
        entity_type="hypothesis",
        entity_id=hypothesis_id,
        payload={"status": next_status},
    )
    return dict(conn.execute("SELECT * FROM hypotheses WHERE id = ?", (hypothesis_id,)).fetchone())


def attach_hypothesis_evidence(
    conn: sqlite3.Connection,
    engagement_id: str,
    hypothesis_id: str,
    *,
    evidence_id: str | None = None,
    activity_id: str | None = None,
    relation: str = "supports",
    notes: str | None = None,
) -> dict[str, Any]:
    if relation not in ("supports", "contradicts"):
        raise ValueError("Relation must be 'supports' or 'contradicts'.")
    lid = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO hypothesis_evidence (id, engagement_id, hypothesis_id, evidence_id, activity_id, relation, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (lid, engagement_id, hypothesis_id, evidence_id, activity_id, relation, notes, now),
    )
    emit_graph_event(
        conn,
        engagement_id=engagement_id,
        event_type="hypothesis_evidence_linked",
        entity_type="hypothesis",
        entity_id=hypothesis_id,
        payload={"relation": relation, "evidence_id": evidence_id},
    )
    return dict(conn.execute("SELECT * FROM hypothesis_evidence WHERE id = ?", (lid,)).fetchone())


def promote_hypothesis_to_finding(
    conn: sqlite3.Connection,
    engagement_id: str,
    hypothesis_id: str,
    *,
    severity: FindingSeverity = FindingSeverity.MEDIUM,
    actor: str = "user",
) -> dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM hypotheses WHERE id = ? AND engagement_id = ? AND is_deleted = 0",
        (hypothesis_id, engagement_id),
    ).fetchone()
    if not row:
        raise ValueError("Hypothesis not found.")
    if row["status"] != "supported":
        raise ValueError("Only a 'supported' hypothesis can be promoted to a finding through validation.")
    finding = create_finding(
        conn,
        engagement_id,
        FindingCreate(
            asset_id=row["linked_asset_id"],
            title=row["title"],
            summary="Promoted from supported hypothesis",
            severity=severity,
            validation_status=ValidationStatus.CONFIRMED,
            status=FindingLifecycleStatus.DOCUMENTED,
            description=row["description"],
        ),
        actor=actor,
    )
    conn.execute(
        "UPDATE hypotheses SET promoted_finding_id = ?, updated_at = ? WHERE id = ?",
        (finding.id, datetime.now(timezone.utc).isoformat(), hypothesis_id),
    )
    add_manual_edge(
        conn,
        engagement_id,
        source_type="hypothesis",
        source_id=hypothesis_id,
        target_type="finding",
        target_id=finding.id,
        relationship_type="CONFIRMED_BY",
        validation_status="confirmed",
        confidence=1.0,
        rationale="Explicit promotion of supported hypothesis to finding",
        actor=actor,
    )
    return finding.model_dump(mode="json")


# --- Retests & Regressions ---


def record_retest(
    conn: sqlite3.Connection,
    engagement_id: str,
    finding_id: str,
    *,
    result: str,  # fixed | still_vulnerable | partially_fixed | inconclusive
    activity_id: str | None = None,
    evidence_id: str | None = None,
    notes: str | None = None,
    actor: str = "user",
) -> dict[str, Any]:
    if result not in ("fixed", "still_vulnerable", "partially_fixed", "inconclusive"):
        raise ValueError("Invalid retest result.")
    finding = get_finding(conn, engagement_id, finding_id)
    if not finding:
        raise ValueError("Finding not found.")

    rid = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO retest_records (id, engagement_id, finding_id, result, activity_id, evidence_id, notes, retested_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (rid, engagement_id, finding_id, result, activity_id, evidence_id, notes, now),
    )

    regression_detected = False
    if result == "fixed":
        update_finding(
            conn,
            engagement_id,
            finding_id,
            FindingUpdate(status=FindingLifecycleStatus.CLOSED),
            actor=actor,
        )
    elif result == "still_vulnerable":
        if finding.status == FindingLifecycleStatus.CLOSED:
            regression_detected = True
            next_status = FindingLifecycleStatus.REOPENED
        else:
            next_status = FindingLifecycleStatus.RETEST
        update_finding(
            conn,
            engagement_id,
            finding_id,
            FindingUpdate(status=next_status, validation_status=ValidationStatus.CONFIRMED),
            actor=actor,
        )
    elif result == "partially_fixed":
        update_finding(
            conn,
            engagement_id,
            finding_id,
            FindingUpdate(status=FindingLifecycleStatus.REMEDIATION_PENDING),
            actor=actor,
        )

    emit_graph_event(
        conn,
        engagement_id=engagement_id,
        event_type="retest_recorded",
        entity_type="finding",
        entity_id=finding_id,
        payload={"result": result, "regression_detected": regression_detected},
    )
    record_audit_event(
        conn,
        actor=actor,
        action="finding.retest",
        object_type="finding",
        object_id=finding_id,
        engagement_id=engagement_id,
        metadata={"result": result, "regression_detected": regression_detected},
    )
    return {
        "retest": dict(conn.execute("SELECT * FROM retest_records WHERE id = ?", (rid,)).fetchone()),
        "regression_detected": regression_detected,
    }


def list_retests(conn: sqlite3.Connection, engagement_id: str, finding_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM retest_records WHERE engagement_id = ? AND finding_id = ? ORDER BY retested_at DESC",
        (engagement_id, finding_id),
    ).fetchall()
    return [dict(r) for r in rows]
