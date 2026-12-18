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

MAX_PD_BYTES = 20 * 1024 * 1024


class ProjectDiscoveryAdapter(IntegrationAdapter):
    """
    Parses ProjectDiscovery JSONL outputs (subfinder, httpx, naabu, dnsx)
    into domains, subdomains, IPs, ports/services, web apps, and technologies.
    """

    name = "projectdiscovery"
    parser_version = "1.0"

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("ProjectDiscovery payload is empty.")
        if len(source) > MAX_PD_BYTES:
            raise ValueError(f"ProjectDiscovery payload exceeds {MAX_PD_BYTES} bytes.")

    def parse(self, source: bytes) -> dict[str, Any]:
        self.validate(source)
        text = source.decode("utf-8", errors="replace").strip()
        items: list[dict[str, Any]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if isinstance(obj, dict):
                items.append(obj)
        if not items:
            raise ValueError("No JSONL records found in ProjectDiscovery output.")
        return {"items": items}

    def normalize(
        self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return [
            {
                "event_id": str(uuid.uuid4()),
                "engagement_id": engagement_id,
                "event_type": "recon_discovery",
                "source": "projectdiscovery",
                "timestamp": now,
                "target": item.get("url") or item.get("host") or item.get("ip"),
                "data": item,
                "provenance": {"capture_method": "pd_jsonl", "source_file_hash": f"sha256:{source_hash}"},
            }
            for item in parsed_data["items"]
        ]

    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return {"normalized_events": len(events)}

    def preview(
        self, conn: sqlite3.Connection, engagement_id: str, source: bytes, filename: str
    ) -> dict[str, Any]:
        parsed = self.parse(source)
        sha = hashlib.sha256(source).hexdigest()
        items = parsed["items"]
        hosts = sorted({str(i.get("host") or i.get("input") or i.get("url") or "") for i in items if i.get("host") or i.get("input") or i.get("url")})
        excluded = sum(
            1 for h in hosts if validate_target_against_scope(conn, engagement_id, h).decision == ScopeDecision.EXCLUDED
        )
        return {
            "filename": filename,
            "source_sha256": sha,
            "parser_version": self.parser_version,
            "counts": {
                "records": len(items),
                "unique_targets": len(hosts),
                "excluded_targets": excluded,
            },
            "preview_targets": hosts[:30],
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
        items = parsed["items"]

        ev_id: str | None = None
        if retain_raw_evidence:
            ev = store_evidence(
                conn,
                vault,
                engagement_id=engagement_id,
                filename=filename or "recon.jsonl",
                content_type="application/x-ndjson",
                data=source,
                evidence_type=EvidenceType.SCAN_REPORT,
                actor=actor,
            )
            ev_id = ev.id

        first_target = str(items[0].get("url") or items[0].get("host") or items[0].get("ip") or "")[:500] or None
        activity = create_activity(
            conn,
            engagement_id,
            ActivityCreate(
                activity_type=ActivityType.DISCOVERY_IMPORT,
                title=f"ProjectDiscovery Recon Import: {filename}",
                source_tool="projectdiscovery",
                target=first_target,
                output_raw=f"Imported {len(items)} recon record(s) from {filename}",
                retention_mode=RetentionMode.REDACTED,
            ),
            provenance={"capture_method": "pd_jsonl", "import_id": import_id, "source_file_hash": f"sha256:{sha}"},
            output_ref=ev_id,
            actor=actor,
        )
        if ev_id:
            conn.execute("UPDATE evidence SET activity_id = ? WHERE id = ?", (activity.id, ev_id))

        conn.execute(
            """
            INSERT INTO imports (id, engagement_id, source_tool, filename, source_sha256, parser_version, status, summary_json, created_at)
            VALUES (?, ?, 'projectdiscovery', ?, ?, ?, 'committed', '{}', ?)
            """,
            (import_id, engagement_id, filename, sha, self.parser_version, now.isoformat()),
        )

        assets_created = 0
        relationships_created = 0
        skipped_excluded = 0

        for item in items:
            raw_host = str(item.get("host") or item.get("input") or "").strip()
            raw_url = str(item.get("url") or "").strip()
            if not raw_host and raw_url:
                raw_host = urlparse(raw_url).hostname or ""

            check_target = raw_url or raw_host or str(item.get("ip") or "")
            if not check_target:
                continue
            if skip_excluded and validate_target_against_scope(conn, engagement_id, check_target).decision == ScopeDecision.EXCLUDED:
                skipped_excluded += 1
                continue

            domain_asset = None
            if raw_host:
                parts = raw_host.split(".")
                asset_t = AssetType.SUBDOMAIN if len(parts) >= 3 else AssetType.DOMAIN
                domain_asset, created_d = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(asset_type=asset_t, original_value=raw_host, source_activity_id=activity.id),
                    import_id=import_id,
                    source_tool="projectdiscovery",
                    actor=actor,
                )
                assets_created += 1 if created_d else 0

                if len(parts) >= 3:
                    root_dom = ".".join(parts[-2:])
                    root_asset, created_rd = upsert_asset(
                        conn,
                        engagement_id,
                        AssetCreate(asset_type=AssetType.DOMAIN, original_value=root_dom, source_activity_id=activity.id),
                        import_id=import_id,
                        source_tool="projectdiscovery",
                        actor=actor,
                    )
                    assets_created += 1 if created_rd else 0
                    create_relationship(
                        conn,
                        engagement_id,
                        AssetRelationshipCreate(
                            source_asset_id=root_asset.id,
                            target_asset_id=domain_asset.id,
                            relationship_type="has_subdomain",
                            source_activity_id=activity.id,
                        ),
                    )
                    relationships_created += 1

            ips = []
            if isinstance(item.get("ip"), str):
                ips.append(item["ip"])
            for k in ("a", "aaaa"):
                if isinstance(item.get(k), list):
                    ips.extend(str(x) for x in item[k])

            ip_assets = []
            for ip_val in dict.fromkeys(i.strip() for i in ips if i and str(i).strip()):
                ip_asset, created_ip = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(asset_type=AssetType.IP, original_value=ip_val, source_activity_id=activity.id),
                    import_id=import_id,
                    source_tool="projectdiscovery",
                    actor=actor,
                )
                assets_created += 1 if created_ip else 0
                ip_assets.append(ip_asset)
                if domain_asset:
                    create_relationship(
                        conn,
                        engagement_id,
                        AssetRelationshipCreate(
                            source_asset_id=domain_asset.id,
                            target_asset_id=ip_asset.id,
                            relationship_type="resolves_to",
                            source_activity_id=activity.id,
                        ),
                    )
                    relationships_created += 1

            port = item.get("port")
            if port and (ip_assets or domain_asset):
                host_target = ip_assets[0] if ip_assets else domain_asset
                assert host_target is not None
                svc_asset, created_svc = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=AssetType.SERVICE,
                        original_value=f"{host_target.canonical_value}:{port}/tcp",
                        source_activity_id=activity.id,
                        metadata={"port": port, "protocol": "tcp"},
                    ),
                    import_id=import_id,
                    source_tool="projectdiscovery",
                    actor=actor,
                )
                assets_created += 1 if created_svc else 0
                create_relationship(
                    conn,
                    engagement_id,
                    AssetRelationshipCreate(
                        source_asset_id=host_target.id,
                        target_asset_id=svc_asset.id,
                        relationship_type="exposes_service",
                        source_activity_id=activity.id,
                    ),
                )
                relationships_created += 1

            web_asset = None
            if raw_url:
                web_asset, created_w = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=AssetType.WEB_APPLICATION,
                        original_value=raw_url,
                        source_activity_id=activity.id,
                        metadata={
                            "title": item.get("title", ""),
                            "status_code": item.get("status_code") or item.get("status-code") or "",
                        },
                    ),
                    import_id=import_id,
                    source_tool="projectdiscovery",
                    actor=actor,
                )
                assets_created += 1 if created_w else 0

            techs = item.get("tech") or item.get("technologies") or []
            if isinstance(techs, list) and (web_asset or domain_asset):
                parent_asset = web_asset or domain_asset
                assert parent_asset is not None
                for tech in techs:
                    if not isinstance(tech, str) or not tech.strip():
                        continue
                    t_asset, created_t = upsert_asset(
                        conn,
                        engagement_id,
                        AssetCreate(asset_type=AssetType.TECHNOLOGY, original_value=tech.strip(), source_activity_id=activity.id),
                        import_id=import_id,
                        source_tool="projectdiscovery",
                        actor=actor,
                    )
                    assets_created += 1 if created_t else 0
                    create_relationship(
                        conn,
                        engagement_id,
                        AssetRelationshipCreate(
                            source_asset_id=parent_asset.id,
                            target_asset_id=t_asset.id,
                            relationship_type="uses_technology",
                            source_activity_id=activity.id,
                        ),
                    )
                    relationships_created += 1

        summary = {
            "import_id": import_id,
            "activity_id": activity.id,
            "evidence_id": ev_id,
            "source_sha256": sha,
            "assets_created": assets_created,
            "relationships_created": relationships_created,
            "skipped_excluded": skipped_excluded,
        }
        conn.execute("UPDATE imports SET summary_json = ? WHERE id = ?", (json.dumps(summary), import_id))
        emit_graph_event(conn, engagement_id=engagement_id, event_type="import_committed", entity_type="import", entity_id=import_id, payload=summary)
        record_audit_event(conn, actor=actor, action="import.projectdiscovery.commit", object_type="import", object_id=import_id, engagement_id=engagement_id, metadata=summary)
        return summary
