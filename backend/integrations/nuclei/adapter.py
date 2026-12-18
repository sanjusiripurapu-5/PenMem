from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from backend.core.activities.service import create_activity
from backend.core.assets.service import create_relationship, upsert_asset
from backend.core.evidence.service import store_evidence
from backend.core.findings.service import create_finding
from backend.core.graph.service import emit_graph_event
from backend.core.scope.service import validate_target_against_scope
from backend.integrations.base import IntegrationAdapter
from backend.security.audit.service import record_audit_event
from backend.security.encryption.vault import EncryptedVault
from backend.security.redaction.service import redact_text
from shared.schemas import (
    ActivityCreate,
    ActivityType,
    AssetCreate,
    AssetRelationshipCreate,
    AssetType,
    EvidenceType,
    FindingCreate,
    FindingLifecycleStatus,
    FindingSeverity,
    RetentionMode,
    ScopeDecision,
    ValidationStatus,
)

MAX_NUCLEI_BYTES = 20 * 1024 * 1024


class NucleiJsonlAdapter(IntegrationAdapter):
    """Parses Nuclei JSONL (-jsonl / -je) output into web/host assets and unverified findings."""

    name = "nuclei"
    parser_version = "1.0"

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("Nuclei payload is empty.")
        if len(source) > MAX_NUCLEI_BYTES:
            raise ValueError(f"Nuclei payload exceeds {MAX_NUCLEI_BYTES} bytes.")

    def parse(self, source: bytes) -> dict[str, Any]:
        self.validate(source)
        text = source.decode("utf-8", errors="replace").strip()
        records: list[dict[str, Any]] = []
        if text.startswith("["):
            parsed = json.loads(text)
            if isinstance(parsed, list):
                records = [r for r in parsed if isinstance(r, dict)]
        else:
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)

        valid_records = [r for r in records if r.get("template-id") or r.get("templateID") or r.get("info")]
        if not valid_records:
            raise ValueError("No Nuclei findings found. Expected JSONL lines with 'template-id' and 'info'.")
        return {"records": valid_records}

    def normalize(
        self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return [
            {
                "event_id": str(uuid.uuid4()),
                "engagement_id": engagement_id,
                "event_type": "vulnerability_scan",
                "source": "nuclei",
                "timestamp": now,
                "target": r.get("matched-at") or r.get("host"),
                "data": {"template_id": r.get("template-id"), "severity": r.get("info", {}).get("severity")},
                "provenance": {"capture_method": "nuclei_jsonl", "source_file_hash": f"sha256:{source_hash}"},
            }
            for r in parsed_data["records"]
        ]

    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return {"normalized_events": len(events)}

    def preview(
        self, conn: sqlite3.Connection, engagement_id: str, source: bytes, filename: str
    ) -> dict[str, Any]:
        parsed = self.parse(source)
        sha = hashlib.sha256(source).hexdigest()
        records = parsed["records"]
        targets = sorted({str(r.get("matched-at") or r.get("host") or "") for r in records if r.get("matched-at") or r.get("host")})
        excluded = sum(
            1 for t in targets if validate_target_against_scope(conn, engagement_id, t).decision == ScopeDecision.EXCLUDED
        )
        return {
            "filename": filename,
            "source_sha256": sha,
            "parser_version": self.parser_version,
            "counts": {
                "findings": len(records),
                "unique_targets": len(targets),
                "excluded_targets": excluded,
            },
            "preview_items": [
                {
                    "template_id": r.get("template-id") or r.get("templateID"),
                    "name": (r.get("info") or {}).get("name", "Nuclei Match"),
                    "severity": (r.get("info") or {}).get("severity", "info"),
                    "target": r.get("matched-at") or r.get("host") or "",
                }
                for r in records[:25]
            ],
        }

    def commit(
        self,
        conn: sqlite3.Connection,
        vault: EncryptedVault,
        engagement_id: str,
        source: bytes,
        filename: str,
        *,
        skip_excluded: bool = True,
        retain_raw_evidence: bool = True,
        actor: str = "user",
    ) -> dict[str, Any]:
        parsed = self.parse(source)
        sha = hashlib.sha256(source).hexdigest()
        now = datetime.now(timezone.utc)
        import_id = str(uuid.uuid4())
        records = parsed["records"]

        ev_id: str | None = None
        if retain_raw_evidence:
            ev = store_evidence(
                conn,
                vault,
                engagement_id=engagement_id,
                filename=filename or "nuclei.jsonl",
                content_type="application/x-ndjson",
                data=source,
                evidence_type=EvidenceType.SCAN_REPORT,
                actor=actor,
            )
            ev_id = ev.id

        first_target = str(records[0].get("matched-at") or records[0].get("host") or "")[:500] or None
        activity = create_activity(
            conn,
            engagement_id,
            ActivityCreate(
                activity_type=ActivityType.DISCOVERY_IMPORT,
                title=f"Nuclei JSONL Import: {filename}",
                source_tool="nuclei",
                target=first_target,
                output_raw=f"Imported {len(records)} Nuclei template match(es) from {filename}",
                retention_mode=RetentionMode.REDACTED,
            ),
            provenance={"capture_method": "nuclei_jsonl", "import_id": import_id, "source_file_hash": f"sha256:{sha}"},
            output_ref=ev_id,
            actor=actor,
        )
        if ev_id:
            conn.execute("UPDATE evidence SET activity_id = ? WHERE id = ?", (activity.id, ev_id))

        conn.execute(
            """
            INSERT INTO imports (id, engagement_id, source_tool, filename, source_sha256, parser_version, status, summary_json, created_at)
            VALUES (?, ?, 'nuclei', ?, ?, ?, 'committed', '{}', ?)
            """,
            (import_id, engagement_id, filename, sha, self.parser_version, now.isoformat()),
        )

        sev_map = {
            "critical": FindingSeverity.CRITICAL,
            "high": FindingSeverity.HIGH,
            "medium": FindingSeverity.MEDIUM,
            "low": FindingSeverity.LOW,
            "info": FindingSeverity.INFO,
        }

        assets_created = 0
        findings_created = 0
        skipped_excluded = 0

        for r in records:
            matched = str(r.get("matched-at") or r.get("host") or "").strip()
            if not matched:
                continue
            if skip_excluded and validate_target_against_scope(conn, engagement_id, matched).decision == ScopeDecision.EXCLUDED:
                skipped_excluded += 1
                continue

            parsed_url = urlparse(matched)
            if parsed_url.scheme and parsed_url.netloc:
                base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
                app_asset, created_app = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(asset_type=AssetType.WEB_APPLICATION, original_value=base_url, source_activity_id=activity.id),
                    import_id=import_id,
                    source_tool="nuclei",
                    actor=actor,
                )
                assets_created += 1 if created_app else 0
                ep_path = parsed_url.path or "/"
                ep_asset, created_ep = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=AssetType.ENDPOINT,
                        original_value=f"{base_url}{ep_path}",
                        source_activity_id=activity.id,
                    ),
                    import_id=import_id,
                    source_tool="nuclei",
                    actor=actor,
                )
                assets_created += 1 if created_ep else 0
                create_relationship(
                    conn,
                    engagement_id,
                    AssetRelationshipCreate(
                        source_asset_id=app_asset.id,
                        target_asset_id=ep_asset.id,
                        relationship_type="exposes_endpoint",
                        source_activity_id=activity.id,
                    ),
                )
                target_asset_id = ep_asset.id
            else:
                host_asset, created_h = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(asset_type=AssetType.HOST, original_value=matched, source_activity_id=activity.id),
                    import_id=import_id,
                    source_tool="nuclei",
                    actor=actor,
                )
                assets_created += 1 if created_h else 0
                target_asset_id = host_asset.id

            info = r.get("info") or {}
            tmpl_id = str(r.get("template-id") or r.get("templateID") or "nuclei-template")
            title = str(info.get("name") or tmpl_id)
            sev = sev_map.get(str(info.get("severity", "info")).lower(), FindingSeverity.INFO)
            desc = redact_text(
                f"Template: {tmpl_id}\nMatched at: {matched}\n"
                + (f"Description: {info.get('description', '')}\n" if info.get("description") else "")
                + (f"Extracted: {r.get('extracted-results')}" if r.get("extracted-results") else "")
            ).text

            create_finding(
                conn,
                engagement_id,
                FindingCreate(
                    asset_id=target_asset_id,
                    source_activity_id=activity.id,
                    title=f"[{tmpl_id}] {title}"[:300],
                    summary=f"Nuclei match at {matched}"[:2000],
                    severity=sev,
                    validation_status=ValidationStatus.UNVERIFIED,
                    status=FindingLifecycleStatus.TRIAGE,
                    description=desc,
                    references=[str(ref) for ref in (info.get("reference") or []) if isinstance(ref, str)][:10],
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
            "skipped_excluded": skipped_excluded,
        }
        conn.execute("UPDATE imports SET summary_json = ? WHERE id = ?", (json.dumps(summary), import_id))
        emit_graph_event(conn, engagement_id=engagement_id, event_type="import_committed", entity_type="import", entity_id=import_id, payload=summary)
        record_audit_event(conn, actor=actor, action="import.nuclei.commit", object_type="import", object_id=import_id, engagement_id=engagement_id, metadata=summary)
        return summary
