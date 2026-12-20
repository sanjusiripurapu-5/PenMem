from __future__ import annotations

import json
import sqlite3
from typing import Any

from backend.core.graph.service import build_engagement_graph


def diff_imports(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    baseline_import_id: str | None = None,
    current_import_id: str | None = None,
) -> dict[str, Any]:
    """
    Compare two scan/recon imports (or latest vs previous) using immutable `asset_observations`
    snapshots to detect newly discovered assets, changed service properties/versions,
    not-observed-this-time items (never auto-marked 'confirmed removed'), and affected findings.
    """
    imports = conn.execute(
        """
        SELECT id, source_tool, filename, source_sha256, created_at
        FROM imports
        WHERE engagement_id = ?
        ORDER BY created_at DESC
        """,
        (engagement_id,),
    ).fetchall()

    if len(imports) < 2 and (not baseline_import_id or not current_import_id):
        return {
            "comparable": False,
            "reason": "At least two imports are required to compute a scan-to-scan diff.",
            "imports": [dict(i) for i in imports],
        }

    cur_id = current_import_id or imports[0]["id"]
    base_id = baseline_import_id or imports[1]["id"]

    cur_meta = next((dict(i) for i in imports if i["id"] == cur_id), None)
    base_meta = next((dict(i) for i in imports if i["id"] == base_id), None)
    if not cur_meta or not base_meta:
        raise ValueError("Selected import IDs not found in engagement.")

    def _obs_map(imp_id: str) -> dict[tuple[str, str], dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT a.id AS asset_id, a.asset_type, a.canonical_value,
                   ao.observed_metadata_json, a.metadata_json AS fallback_meta, ao.observed_value
            FROM asset_observations ao
            JOIN assets a ON a.id = ao.asset_id
            WHERE ao.engagement_id = ? AND ao.import_id = ? AND a.is_deleted = 0
            """,
            (engagement_id, imp_id),
        ).fetchall()
        out: dict[tuple[str, str], dict[str, Any]] = {}
        for r in rows:
            key = (r["asset_type"], r["canonical_value"])
            snap_meta = json.loads(r["observed_metadata_json"] or "{}")
            if not snap_meta:
                snap_meta = json.loads(r["fallback_meta"] or "{}")
            out[key] = {
                "asset_id": r["asset_id"],
                "asset_type": r["asset_type"],
                "canonical_value": r["canonical_value"],
                "observed_value": r["observed_value"],
                "metadata": snap_meta,
            }
        return out

    base_obs = _obs_map(base_id)
    cur_obs = _obs_map(cur_id)

    newly_discovered = [v for k, v in cur_obs.items() if k not in base_obs]
    not_observed_this_time = [
        {**v, "status_note": "not_observed_this_time (not confirmed removed)"}
        for k, v in base_obs.items()
        if k not in cur_obs
    ]

    persisting: list[dict[str, Any]] = []
    changed_services: list[dict[str, Any]] = []
    compare_keys = (
        "service",
        "product",
        "version",
        "state",
        "extrainfo",
        "title",
        "status_code",
        "os",
        "host_status",
        "port",
        "scheme",
        "banner",
        "tech",
        "headers",
        "tls_subject",
        "tls_issuer",
        "dns_records",
    )

    for k, cur_item in cur_obs.items():
        if k not in base_obs:
            continue
        persisting.append(cur_item)
        base_meta_map = base_obs[k]["metadata"]
        cur_meta_map = cur_item["metadata"]
        diffs: dict[str, dict[str, Any]] = {}
        for field in compare_keys:
            b_val = base_meta_map.get(field)
            c_val = cur_meta_map.get(field)
            if (b_val or "") != (c_val or ""):
                diffs[field] = {"before": b_val, "after": c_val}
        if diffs:
            changed_services.append(
                {
                    "asset_id": cur_item["asset_id"],
                    "asset_type": cur_item["asset_type"],
                    "canonical_value": cur_item["canonical_value"],
                    "changes": diffs,
                }
            )

    changed_asset_ids = [
        item["asset_id"] for item in [*newly_discovered, *not_observed_this_time, *changed_services]
    ]
    dependent_findings: list[dict[str, Any]] = []
    if changed_asset_ids:
        placeholders = ",".join("?" for _ in changed_asset_ids)
        rows = conn.execute(
            f"""
            SELECT id, asset_id, title, severity, validation_status, status
            FROM findings
            WHERE engagement_id = ? AND asset_id IN ({placeholders}) AND is_deleted = 0
            """,
            [engagement_id, *changed_asset_ids],
        ).fetchall()
        dependent_findings = [dict(r) for r in rows]

    return {
        "comparable": True,
        "baseline_import": base_meta,
        "current_import": cur_meta,
        "imports": [dict(i) for i in imports],
        "summary": {
            "newly_discovered_count": len(newly_discovered),
            "not_observed_this_time_count": len(not_observed_this_time),
            "changed_services_count": len(changed_services),
            "persisting_count": len(persisting),
            "dependent_findings_count": len(dependent_findings),
        },
        "newly_discovered": newly_discovered,
        "not_observed_this_time": not_observed_this_time,
        "changed_services": changed_services,
        "persisting": persisting,
        "dependent_findings": dependent_findings,
    }


def get_engagement_replay(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Reconstruct chronological replay frames and historical graph state at a selected timestamp."""
    frames: list[dict[str, Any]] = []

    for r in conn.execute(
        "SELECT id, title, source_tool, created_at FROM activities WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall():
        frames.append(
            {
                "timestamp": r["created_at"],
                "event_kind": "activity",
                "id": r["id"],
                "label": r["title"],
                "detail": r["source_tool"] or "manual",
            }
        )
    for r in conn.execute(
        "SELECT id, filename, source_tool, created_at FROM imports WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall():
        frames.append(
            {
                "timestamp": r["created_at"],
                "event_kind": "import",
                "id": r["id"],
                "label": f"Import: {r['filename']}",
                "detail": r["source_tool"],
            }
        )
    for r in conn.execute(
        "SELECT id, title, severity, validation_status, created_at FROM findings WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall():
        frames.append(
            {
                "timestamp": r["created_at"],
                "event_kind": "finding",
                "id": r["id"],
                "label": r["title"],
                "detail": f"{r['severity']} ({r['validation_status']})",
            }
        )
    for r in conn.execute(
        "SELECT id, finding_id, result, retested_at FROM retest_records WHERE engagement_id = ?",
        (engagement_id,),
    ).fetchall():
        frames.append(
            {
                "timestamp": r["retested_at"],
                "event_kind": "retest",
                "id": r["id"],
                "label": f"Retest: {r['result']}",
                "detail": f"finding:{r['finding_id'][:8]}",
            }
        )
    for r in conn.execute(
        "SELECT id, title, status, created_at FROM hypotheses WHERE engagement_id = ? AND is_deleted = 0",
        (engagement_id,),
    ).fetchall():
        frames.append(
            {
                "timestamp": r["created_at"],
                "event_kind": "hypothesis",
                "id": r["id"],
                "label": r["title"],
                "detail": r["status"],
            }
        )

    frames.sort(key=lambda f: f["timestamp"])
    target_ts = as_of or (frames[-1]["timestamp"] if frames else None)
    graph_snapshot = build_engagement_graph(conn, engagement_id, as_of=target_ts, limit=150)

    return {
        "engagement_id": engagement_id,
        "as_of": target_ts,
        "frames": frames,
        "snapshot_counts": {
            "nodes": len(graph_snapshot["nodes"]),
            "edges": len(graph_snapshot["edges"]),
        },
        "graph": graph_snapshot,
    }
