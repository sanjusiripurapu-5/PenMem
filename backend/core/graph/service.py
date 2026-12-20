from __future__ import annotations

import json
import sqlite3
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

from backend.security.audit.service import record_audit_event
from backend.security.redaction.service import redact_text


def _redact_obj(obj: Any) -> Any:
    """Recursively redact sensitive patterns from graph metadata and rationales."""
    if isinstance(obj, str):
        return redact_text(obj).text
    if isinstance(obj, list):
        return [_redact_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v) for k, v in obj.items()}
    return obj


def emit_graph_event(
    conn: sqlite3.Connection,
    *,
    engagement_id: str,
    event_type: str,
    entity_type: str,
    entity_id: str,
    payload: dict[str, Any] | None = None,
) -> int:
    now = datetime.now(timezone.utc).isoformat()
    cur = conn.execute(
        """
        INSERT INTO graph_events (engagement_id, event_type, entity_type, entity_id, payload_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (engagement_id, event_type, entity_type, entity_id, json.dumps(_redact_obj(payload or {})), now),
    )
    return int(cur.lastrowid or 0)


def list_graph_events_since(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    since_seq: int = 0,
    limit: int = 100,
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT seq, engagement_id, event_type, entity_type, entity_id, payload_json, created_at
        FROM graph_events
        WHERE engagement_id = ? AND seq > ?
        ORDER BY seq ASC
        LIMIT ?
        """,
        (engagement_id, since_seq, limit),
    ).fetchall()
    return [
        {
            "seq": int(r["seq"]),
            "engagement_id": r["engagement_id"],
            "event_type": r["event_type"],
            "entity_type": r["entity_type"],
            "entity_id": r["entity_id"],
            "payload": json.loads(r["payload_json"] or "{}"),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def _node_key(node_type: str, node_id: str) -> str:
    return f"{node_type}:{node_id}"


def _map_asset_node_type(asset_type: str) -> str:
    if asset_type in ("domain", "subdomain"):
        return "domain"
    if asset_type in ("host", "ip"):
        return "host"
    if asset_type == "service":
        return "service"
    if asset_type in ("web_application", "endpoint", "parameter"):
        return "endpoint"
    if asset_type == "technology":
        return "technology"
    return "host"


def _map_rel_type(rel_type: str) -> str:
    mapping = {
        "resolves_to": "RESOLVES_TO",
        "exposes_service": "HOSTS_SERVICE",
        "hosts_service": "HOSTS_SERVICE",
        "exposes_endpoint": "EXPOSES_ENDPOINT",
        "has_subdomain": "HAS_SUBDOMAIN",
        "uses_technology": "USES_TECHNOLOGY",
        "member_of_domain": "RELATED_TO",
        "has_ip": "RESOLVES_TO",
    }
    return mapping.get(rel_type.lower(), rel_type.upper())


def build_engagement_graph(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    as_of: str | None = None,
    view: str = "all",
    node_types: set[str] | None = None,
    validation_states: set[str] | None = None,
    search: str | None = None,
    center_key: str | None = None,
    depth: int = 2,
    limit: int = 180,
) -> dict[str, Any]:
    """
    Build a derived, provenance-aware Knowledge Graph projection from canonical SQLite tables
    plus explicit/suggested `graph_edges`. Supports separated views (`all`, `infrastructure`,
    `evidence`, `attack_path`). When `as_of` is supplied, reconstructs asset metadata from
    immutable `asset_observations` up to `as_of`. Redacts all labels and metadata.
    """
    view_norm = (view or "all").strip().lower()
    if view_norm not in ("all", "infrastructure", "evidence", "attack_path"):
        view_norm = "all"

    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[str, dict[str, Any]] = {}

    def _within_time(ts: str | None) -> bool:
        if not as_of or not ts:
            return True
        return ts <= as_of

    def _add_node(
        ntype: str,
        nid: str,
        label: str,
        *,
        status: str = "confirmed",
        severity: str | None = None,
        created_at: str = "",
        meta: dict[str, Any] | None = None,
    ) -> None:
        key = _node_key(ntype, nid)
        if key in nodes:
            return
        nodes[key] = {
            "id": key,
            "entity_type": ntype,
            "entity_id": nid,
            "label": redact_text(label).text[:80],
            "status": status,
            "severity": severity,
            "created_at": created_at,
            "meta": _redact_obj(meta or {}),
        }

    def _add_edge(
        eid: str,
        src_type: str,
        src_id: str,
        dst_type: str,
        dst_id: str,
        rel_type: str,
        *,
        validation_status: str = "confirmed",
        confidence: float = 1.0,
        provenance: str = "canonical",
        source_activity_id: str | None = None,
        source_evidence_id: str | None = None,
        rationale: str | None = None,
        first_seen_at: str = "",
        last_seen_at: str = "",
    ) -> None:
        s_key = _node_key(src_type, src_id)
        t_key = _node_key(dst_type, dst_id)
        if s_key not in nodes or t_key not in nodes:
            return
        dedup_key = f"{s_key}->{t_key}:{rel_type}"
        if dedup_key in edges:
            return
        edges[dedup_key] = {
            "id": eid,
            "source": s_key,
            "target": t_key,
            "relationship_type": rel_type,
            "validation_status": validation_status,
            "confidence": confidence,
            "provenance": provenance,
            "source_activity_id": source_activity_id,
            "source_evidence_id": source_evidence_id,
            "rationale": redact_text(rationale).text if rationale else None,
            "first_seen_at": first_seen_at,
            "last_seen_at": last_seen_at or first_seen_at,
        }

    # 1. Canonical Engagement root
    eng = conn.execute(
        "SELECT id, name, engagement_type, status, created_at FROM engagements WHERE id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchone()
    if not eng:
        raise ValueError("Engagement not found.")
    _add_node(
        "engagement",
        eng["id"],
        eng["name"],
        status=eng["status"],
        created_at=eng["created_at"],
        meta={"engagement_type": eng["engagement_type"]},
    )

    # 2. Activities
    act_rows = conn.execute(
        "SELECT id, activity_type, title, source_tool, target, scope_decision, created_at FROM activities WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    for r in act_rows:
        if not _within_time(r["created_at"]):
            continue
        _add_node(
            "activity",
            r["id"],
            r["title"],
            status=r["scope_decision"],
            created_at=r["created_at"],
            meta={"tool": r["source_tool"], "target": r["target"], "activity_type": r["activity_type"]},
        )

    # Preload immutable observation snapshots when reconstructing historical state (as_of)
    obs_by_asset: dict[str, sqlite3.Row] = {}
    if as_of:
        obs_rows = conn.execute(
            """
            SELECT asset_id, observed_value, observed_metadata_json, observed_at, source_activity_id, confidence
            FROM asset_observations
            WHERE engagement_id = ? AND observed_at <= ?
            ORDER BY observed_at ASC
            """,
            (engagement_id, as_of),
        ).fetchall()
        for orow in obs_rows:
            obs_by_asset[orow["asset_id"]] = orow

    # 3. Assets & Asset Relationships
    asset_node_types_by_id: dict[str, str] = {}
    asset_rows = conn.execute(
        "SELECT id, asset_type, canonical_value, original_value, source_activity_id, confidence, metadata_json, first_seen_at, last_seen_at FROM assets WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    for r in asset_rows:
        if not _within_time(r["first_seen_at"]):
            continue
        gtype = _map_asset_node_type(r["asset_type"])
        asset_node_types_by_id[r["id"]] = gtype

        if as_of and r["id"] in obs_by_asset:
            snap = obs_by_asset[r["id"]]
            meta = json.loads(snap["observed_metadata_json"] or "{}")
            last_seen = snap["observed_at"]
            conf = float(snap["confidence"])
            src_act = snap["source_activity_id"]
        else:
            meta = json.loads(r["metadata_json"] or "{}")
            last_seen = r["last_seen_at"]
            conf = float(r["confidence"])
            src_act = r["source_activity_id"]

        meta["raw_asset_type"] = r["asset_type"]
        meta["first_seen_at"] = r["first_seen_at"]
        meta["last_seen_at"] = last_seen
        _add_node(
            gtype,
            r["id"],
            r["canonical_value"],
            status="confirmed",
            created_at=r["first_seen_at"],
            meta=meta,
        )
        if src_act:
            _add_edge(
                f"disc-{r['id']}",
                gtype,
                r["id"],
                "activity",
                src_act,
                "DISCOVERED_BY",
                validation_status="confirmed",
                confidence=conf,
                provenance="canonical_observation",
                source_activity_id=src_act,
                first_seen_at=r["first_seen_at"],
            )

    rel_rows = conn.execute(
        "SELECT id, source_asset_id, target_asset_id, relationship_type, source_activity_id, confidence, created_at FROM asset_relationships WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()
    for r in rel_rows:
        if not _within_time(r["created_at"]):
            continue
        st = asset_node_types_by_id.get(r["source_asset_id"])
        tt = asset_node_types_by_id.get(r["target_asset_id"])
        if st and tt:
            _add_edge(
                r["id"],
                st,
                r["source_asset_id"],
                tt,
                r["target_asset_id"],
                _map_rel_type(r["relationship_type"]),
                validation_status="confirmed",
                confidence=float(r["confidence"]),
                provenance="canonical_relationship",
                source_activity_id=r["source_activity_id"],
                first_seen_at=r["created_at"],
            )

    # 4. Findings + Retests
    find_rows = conn.execute(
        "SELECT id, asset_id, source_activity_id, title, severity, validation_status, status, created_at FROM findings WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    for r in find_rows:
        if not _within_time(r["created_at"]):
            continue
        _add_node(
            "finding",
            r["id"],
            r["title"],
            status=r["validation_status"],
            severity=r["severity"],
            created_at=r["created_at"],
            meta={"lifecycle": r["status"], "validation_status": r["validation_status"]},
        )
        if r["asset_id"] and r["asset_id"] in asset_node_types_by_id:
            _add_edge(
                f"aff-{r['id']}",
                "finding",
                r["id"],
                asset_node_types_by_id[r["asset_id"]],
                r["asset_id"],
                "AFFECTS",
                validation_status="confirmed" if r["validation_status"] == "confirmed" else "inferred",
                confidence=1.0 if r["validation_status"] == "confirmed" else 0.7,
                provenance="finding_link",
                source_activity_id=r["source_activity_id"],
                first_seen_at=r["created_at"],
            )
        if r["source_activity_id"]:
            _add_edge(
                f"fdisc-{r['id']}",
                "finding",
                r["id"],
                "activity",
                r["source_activity_id"],
                "DISCOVERED_BY",
                validation_status="confirmed",
                confidence=1.0,
                provenance="finding_link",
                source_activity_id=r["source_activity_id"],
                first_seen_at=r["created_at"],
            )

    retest_rows = conn.execute(
        "SELECT id, finding_id, result, activity_id, evidence_id, retested_at FROM retest_records WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()
    for r in retest_rows:
        if not _within_time(r["retested_at"]):
            continue
        if r["activity_id"]:
            _add_edge(
                f"ret-{r['id']}",
                "finding",
                r["finding_id"],
                "activity",
                r["activity_id"],
                "RETESTED_BY",
                validation_status="confirmed",
                confidence=1.0,
                provenance=f"retest:{r['result']}",
                source_activity_id=r["activity_id"],
                source_evidence_id=r["evidence_id"],
                first_seen_at=r["retested_at"],
            )

    # 5. Evidence
    ev_rows = conn.execute(
        "SELECT id, finding_id, activity_id, filename, evidence_type, redaction_status, sha256, created_at FROM evidence WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    for r in ev_rows:
        if not _within_time(r["created_at"]):
            continue
        _add_node(
            "evidence",
            r["id"],
            r["filename"],
            status=r["redaction_status"],
            created_at=r["created_at"],
            meta={"evidence_type": r["evidence_type"], "sha256_prefix": r["sha256"][:12]},
        )
        if r["finding_id"]:
            _add_edge(
                f"sup-{r['id']}",
                "finding",
                r["finding_id"],
                "evidence",
                r["id"],
                "SUPPORTED_BY",
                validation_status="confirmed",
                confidence=1.0,
                provenance="evidence_link",
                source_evidence_id=r["id"],
                first_seen_at=r["created_at"],
            )
        if r["activity_id"]:
            _add_edge(
                f"evact-{r['id']}",
                "evidence",
                r["id"],
                "activity",
                r["activity_id"],
                "DISCOVERED_BY",
                validation_status="confirmed",
                confidence=1.0,
                provenance="evidence_link",
                source_activity_id=r["activity_id"],
                first_seen_at=r["created_at"],
            )

    # 6. Hypotheses + Hypothesis Evidence
    hyp_rows = conn.execute(
        "SELECT id, title, status, confidence, linked_asset_id, promoted_finding_id, created_at FROM hypotheses WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    for r in hyp_rows:
        if not _within_time(r["created_at"]):
            continue
        _add_node(
            "hypothesis",
            r["id"],
            r["title"],
            status=r["status"],
            created_at=r["created_at"],
            meta={"confidence": r["confidence"], "promoted_finding_id": r["promoted_finding_id"]},
        )
        if r["linked_asset_id"] and r["linked_asset_id"] in asset_node_types_by_id:
            _add_edge(
                f"hyp-ast-{r['id']}",
                "hypothesis",
                r["id"],
                asset_node_types_by_id[r["linked_asset_id"]],
                r["linked_asset_id"],
                "POTENTIALLY_LEADS_TO",
                validation_status="proposed" if r["status"] in ("proposed", "investigating") else "confirmed",
                confidence=float(r["confidence"]),
                provenance="hypothesis",
                first_seen_at=r["created_at"],
            )

    he_rows = conn.execute(
        "SELECT id, hypothesis_id, evidence_id, activity_id, relation, created_at FROM hypothesis_evidence WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()
    for r in he_rows:
        if not _within_time(r["created_at"]):
            continue
        if r["evidence_id"]:
            rel_name = "CONFIRMED_BY" if r["relation"] == "supports" else "CONTRADICTED_BY"
            _add_edge(
                f"he-{r['id']}",
                "hypothesis",
                r["hypothesis_id"],
                "evidence",
                r["evidence_id"],
                rel_name,
                validation_status="contradicted" if r["relation"] == "contradicts" else "confirmed",
                confidence=0.9,
                provenance="hypothesis_review",
                source_evidence_id=r["evidence_id"],
                first_seen_at=r["created_at"],
            )

    # 7. Safe Identity / Credential References (NEVER expose plaintext secrets!)
    cred_rows = conn.execute(
        "SELECT id, asset_id, source_activity_id, label, username, credential_type, created_at FROM credentials WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall()
    for r in cred_rows:
        if not _within_time(r["created_at"]):
            continue
        safe_label = f"Identity: {r['username'] or r['label']} ({r['credential_type']})"
        _add_node(
            "identity_ref",
            r["id"],
            safe_label,
            status="confirmed",
            created_at=r["created_at"],
            meta={"credential_type": r["credential_type"], "label": r["label"]},
        )
        if r["asset_id"] and r["asset_id"] in asset_node_types_by_id:
            _add_edge(
                f"cred-ast-{r['id']}",
                "identity_ref",
                r["id"],
                asset_node_types_by_id[r["asset_id"]],
                r["asset_id"],
                "RELATED_TO",
                validation_status="confirmed",
                confidence=1.0,
                provenance="credential_ref",
                source_activity_id=r["source_activity_id"],
                first_seen_at=r["created_at"],
            )

    # 8. Explicit & Suggested graph_edges
    ge_rows = conn.execute(
        "SELECT * FROM graph_edges WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall()
    for r in ge_rows:
        if not _within_time(r["first_seen_at"]):
            continue
        if r["valid_to"] and as_of and r["valid_to"] < as_of:
            continue
        _add_edge(
            r["id"],
            r["source_type"],
            r["source_id"],
            r["target_type"],
            r["target_id"],
            r["relationship_type"],
            validation_status=r["validation_status"],
            confidence=float(r["confidence"]),
            provenance=r["provenance"],
            source_activity_id=r["source_activity_id"],
            source_evidence_id=r["source_evidence_id"],
            rationale=r["rationale"],
            first_seen_at=r["first_seen_at"],
            last_seen_at=r["last_seen_at"] or r["first_seen_at"],
        )

    # 9. Pending correlation suggestions rendered as dotted 'proposed' edges
    sug_rows = conn.execute(
        "SELECT * FROM correlation_suggestions WHERE engagement_id = ? AND status = 'pending'",
        (engagement_id,),
    ).fetchall()
    for r in sug_rows:
        if not _within_time(r["created_at"]):
            continue
        st = r["source_type"]
        tt = r["target_type"]
        if st == "asset" and r["source_id"] in asset_node_types_by_id:
            st = asset_node_types_by_id[r["source_id"]]
        if tt == "asset" and r["target_id"] in asset_node_types_by_id:
            tt = asset_node_types_by_id[r["target_id"]]
        _add_edge(
            f"sug-{r['id']}",
            st,
            r["source_id"],
            tt,
            r["target_id"],
            r["relationship_type"],
            validation_status="proposed",
            confidence=float(r["confidence"]),
            provenance="correlation_suggestion",
            rationale=r["rationale"],
            first_seen_at=r["created_at"],
        )

    # Logically separate graph views (Report Section 02)
    _VIEW_NODE_TYPES: dict[str, set[str] | None] = {
        "all": None,
        "infrastructure": {"domain", "host", "service", "endpoint", "technology"},
        "evidence": {"evidence", "activity", "hypothesis", "finding"},
        "attack_path": {"domain", "host", "service", "endpoint", "technology", "identity_ref", "hypothesis", "finding"},
    }
    _VIEW_REL_TYPES: dict[str, set[str] | None] = {
        "all": None,
        "infrastructure": {"HAS_SUBDOMAIN", "RESOLVES_TO", "HOSTS_SERVICE", "EXPOSES_ENDPOINT", "USES_TECHNOLOGY", "RELATED_TO"},
        "evidence": {"DISCOVERED_BY", "AFFECTS", "SUPPORTED_BY", "CONFIRMED_BY", "CONTRADICTED_BY", "RETESTED_BY", "POTENTIALLY_LEADS_TO", "RELATED_TO"},
        "attack_path": _FORWARD_ATTACK_RELATIONS | _REVERSE_TO_FINDING_RELATIONS,
    }
    _VIEW_GUARDRAILS: dict[str, str] = {
        "all": "Combined engagement projection. Keep infrastructure reachability, evidence provenance, and hypothetical attack paths conceptually distinct.",
        "infrastructure": "Infrastructure View: observed domains, hosts, ports, services, and technologies only. Preserves source and timestamps.",
        "evidence": "Evidence View: evidence, activities, hypotheses, and findings only. Evidence links show provenance and do NOT imply network reachability.",
        "attack_path": "Attack Path View: directed relationship traversal only (excludes raw evidence/activity links). Graph connectivity is not proof of exploitability.",
    }

    # Apply separated view & progressive expansion / filters
    view_allowed_nodes = _VIEW_NODE_TYPES[view_norm]
    view_allowed_rels = _VIEW_REL_TYPES[view_norm]

    all_edges = list(edges.values())
    if view_allowed_rels is not None:
        all_edges = [e for e in all_edges if e["relationship_type"] in view_allowed_rels]
    if view_allowed_nodes is not None:
        all_edges = [
            e
            for e in all_edges
            if nodes[e["source"]]["entity_type"] in view_allowed_nodes
            and nodes[e["target"]]["entity_type"] in view_allowed_nodes
        ]
    if validation_states:
        all_edges = [e for e in all_edges if e["validation_status"] in validation_states]

    selected_keys: set[str] = {
        k
        for k, n in nodes.items()
        if view_allowed_nodes is None or n["entity_type"] in view_allowed_nodes
    }
    if center_key and center_key in selected_keys:
        visited = {center_key}
        frontier = deque([(center_key, 0)])
        while frontier:
            cur, d = frontier.popleft()
            if d >= depth:
                continue
            for e in all_edges:
                nxt = None
                if e["source"] == cur:
                    nxt = e["target"]
                elif e["target"] == cur:
                    nxt = e["source"]
                if nxt and nxt in selected_keys and nxt not in visited:
                    visited.add(nxt)
                    frontier.append((nxt, d + 1))
        selected_keys = visited

    if node_types:
        selected_keys = {k for k in selected_keys if nodes[k]["entity_type"] in node_types}

    if search and search.strip():
        q = search.strip().lower()
        matched = {k for k in selected_keys if q in nodes[k]["label"].lower() or q in nodes[k]["entity_type"].lower()}
        expanded = set(matched)
        for e in all_edges:
            if e["source"] in matched and e["target"] in selected_keys:
                expanded.add(e["target"])
            if e["target"] in matched and e["source"] in selected_keys:
                expanded.add(e["source"])
        selected_keys = expanded

    ordered_nodes = sorted(
        (nodes[k] for k in selected_keys),
        key=lambda n: (n["entity_type"] != "engagement", n["entity_type"], n["label"]),
    )
    truncated = len(ordered_nodes) > limit
    capped_nodes = ordered_nodes[:limit]
    capped_keys = {n["id"] for n in capped_nodes}
    filtered_edges = [e for e in all_edges if e["source"] in capped_keys and e["target"] in capped_keys]

    return {
        "engagement_id": engagement_id,
        "view_mode": view_norm,
        "view_guardrail": _VIEW_GUARDRAILS[view_norm],
        "total_nodes": len(selected_keys) if view_norm != "all" else len(nodes),
        "total_edges": len(all_edges),
        "truncated": truncated,
        "nodes": capped_nodes,
        "edges": filtered_edges,
    }


# Directional rules for attack-path traversal only.
# Provenance/evidence edges (DISCOVERED_BY, SUPPORTED_BY, CONFIRMED_BY, CONTRADICTED_BY, RETESTED_BY)
# are intentionally excluded so evidence links never fabricate an attack chain.
_FORWARD_ATTACK_RELATIONS = {
    "HAS_SUBDOMAIN",
    "RESOLVES_TO",
    "HOSTS_SERVICE",
    "EXPOSES_ENDPOINT",
    "USES_TECHNOLOGY",
    "POTENTIALLY_LEADS_TO",
    "RELATED_TO",
}
_REVERSE_TO_FINDING_RELATIONS = {"AFFECTS"}
_EXCLUDED_PATH_NODE_TYPES = {"evidence", "activity", "engagement"}


def find_attack_paths(
    conn: sqlite3.Connection,
    engagement_id: str,
    source_key: str,
    target_key: str,
    *,
    include_hypothetical: bool = True,
    max_depth: int = 6,
) -> list[dict[str, Any]]:
    """
    Find directed attack-path chains between infrastructure/identity/finding/hypothesis nodes.
    Excludes provenance/evidence edges and marks hypothetical vs confirmed links explicitly.
    """
    graph = build_engagement_graph(conn, engagement_id, limit=500)
    nodes_by_id = {n["id"]: n for n in graph["nodes"]}
    if source_key not in nodes_by_id or target_key not in nodes_by_id:
        return []
    if (
        nodes_by_id[source_key]["entity_type"] in _EXCLUDED_PATH_NODE_TYPES
        or nodes_by_id[target_key]["entity_type"] in _EXCLUDED_PATH_NODE_TYPES
    ):
        return []

    adj: dict[str, list[dict[str, Any]]] = {}
    for e in graph["edges"]:
        src_node = nodes_by_id.get(e["source"])
        dst_node = nodes_by_id.get(e["target"])
        if not src_node or not dst_node:
            continue
        if (
            src_node["entity_type"] in _EXCLUDED_PATH_NODE_TYPES
            or dst_node["entity_type"] in _EXCLUDED_PATH_NODE_TYPES
        ):
            continue
        if not include_hypothetical and e["validation_status"] in ("proposed", "inferred"):
            continue
        if e["validation_status"] in ("rejected", "contradicted"):
            continue

        rel = e["relationship_type"]
        if rel in _FORWARD_ATTACK_RELATIONS:
            adj.setdefault(e["source"], []).append({**e, "next_node": e["target"], "direction": "forward"})
        elif rel in _REVERSE_TO_FINDING_RELATIONS:
            # AFFECTS is stored as finding -> asset; attack progression reaches the finding via the affected asset
            adj.setdefault(e["target"], []).append({**e, "next_node": e["source"], "direction": "affects_target"})

    paths: list[dict[str, Any]] = []
    queue: deque[tuple[str, list[str], list[dict[str, Any]]]] = deque([(source_key, [source_key], [])])

    while queue and len(paths) < 8:
        cur, node_path, edge_path = queue.popleft()
        if cur == target_key and edge_path:
            has_hyp = any(e["validation_status"] in ("proposed", "inferred") for e in edge_path)
            paths.append(
                {
                    "path_type": "hypothetical" if has_hyp else "confirmed",
                    "hops": len(edge_path),
                    "disclaimer": "Graph connectivity reflects structural/hypothetical relationships and does not prove exploitability.",
                    "nodes": [nodes_by_id[k] for k in node_path],
                    "edges": edge_path,
                    "explanation": " -> ".join(
                        f"{nodes_by_id[e['source']]['label']} [{e['relationship_type']}:{e['validation_status']}] {nodes_by_id[e['target']]['label']}"
                        for e in edge_path
                    ),
                }
            )
            continue
        if len(edge_path) >= max_depth:
            continue
        for step in adj.get(cur, []):
            nxt = step["next_node"]
            if nxt not in node_path:
                queue.append((nxt, [*node_path, nxt], [*edge_path, step]))

    return paths


def _validate_entity_ownership(
    conn: sqlite3.Connection,
    engagement_id: str,
    entity_type: str,
    entity_id: str,
) -> None:
    """Verify graph edge endpoints exist and belong to the target engagement (prevent cross-engagement links)."""
    norm_type = entity_type.strip().lower()
    if norm_type == "engagement":
        if entity_id != engagement_id:
            raise ValueError(f"Cross-engagement graph link denied: engagement '{entity_id}' != '{engagement_id}'.")
        row = conn.execute(
            "SELECT id FROM engagements WHERE id = ? AND is_deleted = 0",
            (entity_id,),
        ).fetchone()
        if not row:
            raise ValueError(f"Engagement endpoint '{entity_id}' not found.")
        return

    table_by_type = {
        "asset": "assets",
        "domain": "assets",
        "host": "assets",
        "service": "assets",
        "endpoint": "assets",
        "technology": "assets",
        "activity": "activities",
        "finding": "findings",
        "evidence": "evidence",
        "hypothesis": "hypotheses",
        "identity_ref": "credentials",
    }
    table = table_by_type.get(norm_type)
    if not table:
        raise ValueError(f"Unsupported graph endpoint entity_type '{entity_type}'.")

    row = conn.execute(
        f"SELECT engagement_id FROM {table} WHERE id = ? AND is_deleted = 0",
        (entity_id,),
    ).fetchone()
    if not row:
        raise ValueError(f"Graph endpoint {entity_type}:{entity_id} not found.")
    if row["engagement_id"] != engagement_id:
        raise ValueError(
            f"Cross-engagement graph link denied: {entity_type}:{entity_id} belongs to another engagement."
        )


def add_manual_edge(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    source_type: str,
    source_id: str,
    target_type: str,
    target_id: str,
    relationship_type: str,
    validation_status: str = "confirmed",
    confidence: float = 1.0,
    rationale: str | None = None,
    actor: str = "user",
) -> dict[str, Any]:
    _validate_entity_ownership(conn, engagement_id, source_type, source_id)
    _validate_entity_ownership(conn, engagement_id, target_type, target_id)
    edge_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    safe_rationale = redact_text(rationale).text if rationale else None
    conn.execute(
        """
        INSERT INTO graph_edges (
            id, engagement_id, source_type, source_id, target_type, target_id,
            relationship_type, confidence, validation_status, provenance,
            rationale, first_seen_at, last_seen_at, valid_from
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'manual', ?, ?, ?, ?)
        ON CONFLICT(engagement_id, source_type, source_id, target_type, target_id, relationship_type)
        DO UPDATE SET validation_status = excluded.validation_status,
                      confidence = excluded.confidence,
                      last_seen_at = excluded.last_seen_at,
                      rationale = COALESCE(excluded.rationale, graph_edges.rationale)
        """,
        (
            edge_id,
            engagement_id,
            source_type,
            source_id,
            target_type,
            target_id,
            relationship_type.upper(),
            confidence,
            validation_status,
            safe_rationale,
            now,
            now,
            now,
        ),
    )
    emit_graph_event(
        conn,
        engagement_id=engagement_id,
        event_type="edge_upserted",
        entity_type="graph_edge",
        entity_id=edge_id,
        payload={"relationship_type": relationship_type.upper(), "validation_status": validation_status},
    )
    record_audit_event(
        conn,
        actor=actor,
        action="graph.edge.upsert",
        object_type="graph_edge",
        object_id=edge_id,
        engagement_id=engagement_id,
        metadata={"relationship_type": relationship_type.upper(), "validation_status": validation_status},
    )
    return {
        "id": edge_id,
        "source": _node_key(source_type, source_id),
        "target": _node_key(target_type, target_id),
        "relationship_type": relationship_type.upper(),
        "validation_status": validation_status,
        "confidence": confidence,
    }
