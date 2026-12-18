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
from backend.core.graph.service import emit_graph_event
from backend.core.scope.service import validate_target_against_scope
from backend.integrations.base import IntegrationAdapter
from backend.security.audit.service import record_audit_event
from backend.security.encryption.vault import EncryptedVault
from shared.schemas import (
    ActivityCreate,
    ActivityType,
    AssetCreate,
    AssetRelationshipCreate,
    AssetType,
    EvidenceType,
    RetentionMode,
    ScopeDecision,
)

MAX_FUZZ_BYTES = 20 * 1024 * 1024


class WebFuzzJsonAdapter(IntegrationAdapter):
    """Parses ffuf / feroxbuster / gobuster JSON output into web applications and endpoints."""

    name = "web_fuzz"
    parser_version = "1.0"

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("Web fuzz payload is empty.")
        if len(source) > MAX_FUZZ_BYTES:
            raise ValueError(f"Web fuzz payload exceeds {MAX_FUZZ_BYTES} bytes.")

    def parse(self, source: bytes) -> dict[str, Any]:
        self.validate(source)
        text = source.decode("utf-8", errors="replace").strip()
        endpoints: list[dict[str, Any]] = []

        if text.startswith("{"):
            obj = json.loads(text)
            if isinstance(obj.get("results"), list):  # ffuf
                for r in obj["results"]:
                    if isinstance(r, dict) and r.get("url"):
                        endpoints.append(
                            {
                                "url": str(r["url"]),
                                "status": r.get("status"),
                                "length": r.get("length"),
                                "redirectlocation": r.get("redirectlocation"),
                            }
                        )
        else:
            for line in text.splitlines():  # feroxbuster JSONL
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, dict) and obj.get("url"):
                    endpoints.append(
                        {
                            "url": str(obj["url"]),
                            "status": obj.get("status"),
                            "length": obj.get("content_length"),
                            "redirectlocation": obj.get("headers", {}).get("location") if isinstance(obj.get("headers"), dict) else None,
                        }
                    )

        if not endpoints:
            raise ValueError("No discovered endpoints found in ffuf/feroxbuster JSON output.")
        return {"endpoints": endpoints}

    def normalize(
        self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return [
            {
                "event_id": str(uuid.uuid4()),
                "engagement_id": engagement_id,
                "event_type": "web_test",
                "source": "web_fuzz",
                "timestamp": now,
                "target": ep["url"],
                "data": ep,
                "provenance": {"capture_method": "web_fuzz_json", "source_file_hash": f"sha256:{source_hash}"},
            }
            for ep in parsed_data["endpoints"]
        ]

    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return {"normalized_events": len(events)}

    def preview(
        self, conn: sqlite3.Connection, engagement_id: str, source: bytes, filename: str
    ) -> dict[str, Any]:
        parsed = self.parse(source)
        sha = hashlib.sha256(source).hexdigest()
        eps = parsed["endpoints"]
        excluded = sum(
            1 for ep in eps if validate_target_against_scope(conn, engagement_id, ep["url"]).decision == ScopeDecision.EXCLUDED
        )
        return {
            "filename": filename,
            "source_sha256": sha,
            "parser_version": self.parser_version,
            "counts": {"endpoints": len(eps), "excluded_targets": excluded},
            "preview_endpoints": eps[:25],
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
        eps = parsed["endpoints"]

        ev_id: str | None = None
        if retain_raw_evidence:
            ev = store_evidence(
                conn,
                vault,
                engagement_id=engagement_id,
                filename=filename or "ffuf.json",
                content_type="application/json",
                data=source,
                evidence_type=EvidenceType.SCAN_REPORT,
                actor=actor,
            )
            ev_id = ev.id

        activity = create_activity(
            conn,
            engagement_id,
            ActivityCreate(
                activity_type=ActivityType.WEB_TEST,
                title=f"Web Content Discovery Import: {filename}",
                source_tool="web_fuzz",
                target=eps[0]["url"],
                output_raw=f"Imported {len(eps)} discovered endpoint(s) from {filename}",
                retention_mode=RetentionMode.REDACTED,
            ),
            provenance={"capture_method": "web_fuzz_json", "import_id": import_id, "source_file_hash": f"sha256:{sha}"},
            output_ref=ev_id,
            actor=actor,
        )
        if ev_id:
            conn.execute("UPDATE evidence SET activity_id = ? WHERE id = ?", (activity.id, ev_id))

        conn.execute(
            """
            INSERT INTO imports (id, engagement_id, source_tool, filename, source_sha256, parser_version, status, summary_json, created_at)
            VALUES (?, ?, 'web_fuzz', ?, ?, ?, 'committed', '{}', ?)
            """,
            (import_id, engagement_id, filename, sha, self.parser_version, now.isoformat()),
        )

        assets_created = 0
        skipped_excluded = 0
        for ep in eps[:500]:
            url = ep["url"]
            if skip_excluded and validate_target_against_scope(conn, engagement_id, url).decision == ScopeDecision.EXCLUDED:
                skipped_excluded += 1
                continue
            p = urlparse(url)
            base_url = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else url
            app_asset, c1 = upsert_asset(
                conn,
                engagement_id,
                AssetCreate(asset_type=AssetType.WEB_APPLICATION, original_value=base_url, source_activity_id=activity.id),
                import_id=import_id,
                source_tool="web_fuzz",
                actor=actor,
            )
            assets_created += 1 if c1 else 0
            ep_asset, c2 = upsert_asset(
                conn,
                engagement_id,
                AssetCreate(
                    asset_type=AssetType.ENDPOINT,
                    original_value=url,
                    source_activity_id=activity.id,
                    metadata={"status": ep.get("status"), "length": ep.get("length"), "redirect": ep.get("redirectlocation")},
                ),
                import_id=import_id,
                source_tool="web_fuzz",
                actor=actor,
            )
            assets_created += 1 if c2 else 0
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

        summary = {
            "import_id": import_id,
            "activity_id": activity.id,
            "evidence_id": ev_id,
            "source_sha256": sha,
            "assets_created": assets_created,
            "skipped_excluded": skipped_excluded,
        }
        conn.execute("UPDATE imports SET summary_json = ? WHERE id = ?", (json.dumps(summary), import_id))
        emit_graph_event(conn, engagement_id=engagement_id, event_type="import_committed", entity_type="import", entity_id=import_id, payload=summary)
        record_audit_event(conn, actor=actor, action="import.web_fuzz.commit", object_type="import", object_id=import_id, engagement_id=engagement_id, metadata=summary)
        return summary
