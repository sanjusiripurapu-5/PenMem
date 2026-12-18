from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.core.activities.service import create_activity
from backend.core.assets.service import upsert_asset
from backend.core.evidence.service import store_evidence
from backend.core.findings.service import create_finding
from backend.core.graph.service import emit_graph_event
from backend.integrations.base import IntegrationAdapter
from backend.security.audit.service import record_audit_event
from backend.security.encryption.vault import EncryptedVault
from backend.security.redaction.service import redact_text
from shared.schemas import (
    ActivityCreate,
    ActivityType,
    AssetCreate,
    AssetType,
    EvidenceType,
    FindingCreate,
    FindingLifecycleStatus,
    FindingSeverity,
    RetentionMode,
    ValidationStatus,
)

MAX_SARIF_BYTES = 20 * 1024 * 1024


class SarifAdapter(IntegrationAdapter):
    """Universal SARIF 2.1.0 importer covering Semgrep, CodeQL, Trivy, Gitleaks, and Nuclei SARIF."""

    name = "sarif"
    parser_version = "1.0"

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("SARIF payload is empty.")
        if len(source) > MAX_SARIF_BYTES:
            raise ValueError(f"SARIF payload exceeds {MAX_SARIF_BYTES} bytes.")

    def parse(self, source: bytes) -> dict[str, Any]:
        self.validate(source)
        data = json.loads(source.decode("utf-8", errors="replace"))
        if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
            raise ValueError("Invalid SARIF 2.1.0 JSON: missing 'runs' array.")

        results: list[dict[str, Any]] = []
        tools: list[str] = []
        for run in data["runs"]:
            if not isinstance(run, dict):
                continue
            driver = (run.get("tool") or {}).get("driver") or {}
            tool_name = str(driver.get("name") or "sarif-scanner")
            tools.append(tool_name)
            rules_by_id = {
                str(rule.get("id")): rule
                for rule in (driver.get("rules") or [])
                if isinstance(rule, dict) and rule.get("id")
            }
            for res in run.get("results") or []:
                if not isinstance(res, dict):
                    continue
                rule_id = str(res.get("ruleId") or "unknown-rule")
                rule_meta = rules_by_id.get(rule_id, {})
                locs = res.get("locations") or []
                uri = ""
                line = None
                if locs and isinstance(locs[0], dict):
                    pl = locs[0].get("physicalLocation") or {}
                    uri = str(((pl.get("artifactLocation") or {}).get("uri")) or "")
                    line = (pl.get("region") or {}).get("startLine")
                level = str(res.get("level") or (rule_meta.get("defaultConfiguration") or {}).get("level") or "warning").lower()
                msg = str((res.get("message") or {}).get("text") or (rule_meta.get("shortDescription") or {}).get("text") or rule_id)
                results.append(
                    {
                        "tool": tool_name,
                        "rule_id": rule_id,
                        "level": level,
                        "message": msg,
                        "uri": uri,
                        "line": line,
                    }
                )

        if not results:
            raise ValueError("No findings present in SARIF runs.")
        return {"tools": sorted(set(tools)), "results": results}

    def normalize(
        self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return [
            {
                "event_id": str(uuid.uuid4()),
                "engagement_id": engagement_id,
                "event_type": "static_analysis",
                "source": r["tool"],
                "timestamp": now,
                "target": r["uri"],
                "data": r,
                "provenance": {"capture_method": "sarif_2_1", "source_file_hash": f"sha256:{source_hash}"},
            }
            for r in parsed_data["results"]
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
            "tools": parsed["tools"],
            "counts": {"results": len(parsed["results"])},
            "preview_results": parsed["results"][:25],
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
        results = parsed["results"]

        ev_id: str | None = None
        if retain_raw_evidence:
            ev = store_evidence(
                conn,
                vault,
                engagement_id=engagement_id,
                filename=filename or "results.sarif",
                content_type="application/sarif+json",
                data=source,
                evidence_type=EvidenceType.SCAN_REPORT,
                actor=actor,
            )
            ev_id = ev.id

        tools_str = ", ".join(parsed["tools"]) or "sarif"
        activity = create_activity(
            conn,
            engagement_id,
            ActivityCreate(
                activity_type=ActivityType.DISCOVERY_IMPORT,
                title=f"SARIF 2.1.0 Import ({tools_str}): {filename}",
                source_tool="sarif",
                output_raw=f"Imported {len(results)} SARIF result(s) from {tools_str}",
                retention_mode=RetentionMode.REDACTED,
            ),
            provenance={"capture_method": "sarif_2_1", "import_id": import_id, "source_file_hash": f"sha256:{sha}"},
            output_ref=ev_id,
            actor=actor,
        )
        if ev_id:
            conn.execute("UPDATE evidence SET activity_id = ? WHERE id = ?", (activity.id, ev_id))

        conn.execute(
            """
            INSERT INTO imports (id, engagement_id, source_tool, filename, source_sha256, parser_version, status, summary_json, created_at)
            VALUES (?, ?, 'sarif', ?, ?, ?, 'committed', '{}', ?)
            """,
            (import_id, engagement_id, filename, sha, self.parser_version, now.isoformat()),
        )

        level_map = {
            "error": FindingSeverity.HIGH,
            "warning": FindingSeverity.MEDIUM,
            "note": FindingSeverity.LOW,
            "none": FindingSeverity.INFO,
        }

        assets_created = 0
        findings_created = 0
        for r in results[:300]:
            asset_id = None
            if r["uri"]:
                atype = AssetType.ENDPOINT if r["uri"].startswith("http") else AssetType.TECHNOLOGY
                ast, created = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(asset_type=atype, original_value=r["uri"], source_activity_id=activity.id),
                    import_id=import_id,
                    source_tool=r["tool"],
                    actor=actor,
                )
                asset_id = ast.id
                assets_created += 1 if created else 0

            loc_str = f"{r['uri']}:{r['line']}" if r["line"] else r["uri"]
            desc = redact_text(f"Tool: {r['tool']}\nRule: {r['rule_id']}\nLocation: {loc_str}\n\n{r['message']}").text
            create_finding(
                conn,
                engagement_id,
                FindingCreate(
                    asset_id=asset_id,
                    source_activity_id=activity.id,
                    title=f"[{r['tool']}:{r['rule_id']}] {r['message'][:120]}"[:300],
                    summary=f"SARIF finding at {loc_str}"[:2000] if loc_str else None,
                    severity=level_map.get(r["level"], FindingSeverity.MEDIUM),
                    validation_status=ValidationStatus.UNVERIFIED,
                    status=FindingLifecycleStatus.TRIAGE,
                    description=desc,
                ),
                actor=actor,
            )
            findings_created += 1

        summary = {
            "import_id": import_id,
            "activity_id": activity.id,
            "evidence_id": ev_id,
            "source_sha256": sha,
            "assets_created": assets_created,
            "findings_created": findings_created,
        }
        conn.execute("UPDATE imports SET summary_json = ? WHERE id = ?", (json.dumps(summary), import_id))
        emit_graph_event(conn, engagement_id=engagement_id, event_type="import_committed", entity_type="import", entity_id=import_id, payload=summary)
        record_audit_event(conn, actor=actor, action="import.sarif.commit", object_type="import", object_id=import_id, engagement_id=engagement_id, metadata=summary)
        return summary
