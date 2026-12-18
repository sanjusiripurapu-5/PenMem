from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from defusedxml import ElementTree as DefusedET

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

MAX_BURP_XML_BYTES = 20 * 1024 * 1024
BURP_PARSER_VERSION = "1.0"


@dataclass
class ParsedBurpEndpoint:
    base_url: str
    method: str
    path: str
    status_code: str | None = None


@dataclass
class ParsedBurpIssue:
    name: str
    severity: FindingSeverity
    host: str
    path: str
    detail: str
    remediation: str


class BurpExportAdapter(IntegrationAdapter):
    """Safely parses Burp Suite XML exports (<items> HTTP history or <issues> scanner reports)."""

    name = "burp"
    parser_version = BURP_PARSER_VERSION

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("Burp export payload is empty.")
        if len(source) > MAX_BURP_XML_BYTES:
            raise ValueError(f"Burp export exceeds {MAX_BURP_XML_BYTES} bytes.")
        try:
            root = DefusedET.fromstring(source)
        except Exception as exc:
            raise ValueError(f"Invalid or unsafe Burp XML: {exc}") from exc
        if root.tag not in ("items", "issues"):
            raise ValueError(f"Unsupported Burp XML root tag '{root.tag}'; expected 'items' or 'issues'.")

    def parse(self, source: bytes) -> dict[str, Any]:
        self.validate(source)
        root = DefusedET.fromstring(source)
        endpoints: list[ParsedBurpEndpoint] = []
        issues: list[ParsedBurpIssue] = []

        if root.tag == "items":
            for item_el in root.findall("item"):
                url_text = (item_el.findtext("url") or "").strip()
                method = (item_el.findtext("method") or "GET").strip().upper()
                path = (item_el.findtext("path") or "/").strip()
                status = (item_el.findtext("status") or "").strip() or None
                if url_text:
                    p = urlparse(url_text)
                    base_url = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else url_text
                    endpoints.append(
                        ParsedBurpEndpoint(
                            base_url=base_url,
                            method=method,
                            path=p.path or path or "/",
                            status_code=status,
                        )
                    )
        elif root.tag == "issues":
            sev_map = {
                "high": FindingSeverity.HIGH,
                "medium": FindingSeverity.MEDIUM,
                "low": FindingSeverity.LOW,
                "information": FindingSeverity.INFO,
                "info": FindingSeverity.INFO,
            }
            for issue_el in root.findall("issue"):
                name = (issue_el.findtext("name") or "Burp Issue").strip()
                sev_raw = (issue_el.findtext("severity") or "info").strip().lower()
                host_el = issue_el.find("host")
                host_text = (host_el.text or "").strip() if host_el is not None else ""
                path = (issue_el.findtext("path") or "/").strip()
                detail = redact_text(
                    (issue_el.findtext("issueDetail") or issue_el.findtext("issueBackground") or "").strip()
                ).text
                remed = redact_text(
                    (issue_el.findtext("remediationDetail") or issue_el.findtext("remediationBackground") or "").strip()
                ).text
                issues.append(
                    ParsedBurpIssue(
                        name=name,
                        severity=sev_map.get(sev_raw, FindingSeverity.INFO),
                        host=host_text,
                        path=path,
                        detail=detail,
                        remediation=remed,
                    )
                )
                if host_text:
                    endpoints.append(ParsedBurpEndpoint(base_url=host_text, method="GET", path=path))

        return {"root_tag": root.tag, "endpoints": endpoints, "issues": issues}

    def normalize(
        self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        return [
            {
                "event_id": str(uuid.uuid4()),
                "engagement_id": engagement_id,
                "event_type": "web_test",
                "source": "burp",
                "timestamp": now,
                "target": ep.base_url,
                "data": {"method": ep.method, "path": ep.path, "status": ep.status_code},
                "provenance": {
                    "capture_method": "burp_xml_import",
                    "source_file_hash": f"sha256:{source_hash}",
                    "parser_version": self.parser_version,
                },
            }
            for ep in parsed_data["endpoints"]
        ]

    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return {"normalized_events": len(events)}

    def preview(
        self,
        conn: sqlite3.Connection,
        engagement_id: str,
        source: bytes,
        filename: str,
    ) -> dict[str, Any]:
        parsed = self.parse(source)
        source_sha256 = hashlib.sha256(source).hexdigest()
        endpoints: list[ParsedBurpEndpoint] = parsed["endpoints"]
        issues: list[ParsedBurpIssue] = parsed["issues"]

        unique_hosts = sorted({ep.base_url for ep in endpoints if ep.base_url})
        host_scopes = [
            {
                "target": h,
                "scope_decision": validate_target_against_scope(conn, engagement_id, h).decision.value,
            }
            for h in unique_hosts
        ]
        excluded_count = sum(1 for s in host_scopes if s["scope_decision"] == ScopeDecision.EXCLUDED.value)

        return {
            "filename": filename,
            "root_tag": parsed["root_tag"],
            "source_sha256": source_sha256,
            "parser_version": self.parser_version,
            "counts": {
                "web_apps": len(unique_hosts),
                "endpoints": len(endpoints),
                "issues": len(issues),
                "excluded_targets": excluded_count,
            },
            "hosts": host_scopes,
            "issues_preview": [
                {"name": i.name, "severity": i.severity.value, "host": i.host, "path": i.path}
                for i in issues[:25]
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
        import_issues_as_unverified: bool = True,
        retain_raw_evidence: bool = True,
        actor: str = "user",
    ) -> dict[str, Any]:
        parsed = self.parse(source)
        source_sha256 = hashlib.sha256(source).hexdigest()
        now = datetime.now(timezone.utc)
        import_id = str(uuid.uuid4())
        endpoints: list[ParsedBurpEndpoint] = parsed["endpoints"]
        issues: list[ParsedBurpIssue] = parsed["issues"]

        ev_id: str | None = None
        if retain_raw_evidence:
            ev = store_evidence(
                conn,
                vault,
                engagement_id=engagement_id,
                filename=filename or "burp-export.xml",
                content_type="application/xml",
                data=source,
                evidence_type=EvidenceType.SCAN_REPORT,
                actor=actor,
            )
            ev_id = ev.id

        first_target = endpoints[0].base_url if endpoints else None
        activity = create_activity(
            conn,
            engagement_id,
            ActivityCreate(
                activity_type=ActivityType.WEB_TEST,
                title=f"Burp Suite XML Import: {filename}",
                source_tool="burp",
                target=first_target,
                output_raw=f"Parsed {len(endpoints)} endpoint(s) and {len(issues)} scanner issue(s) from {filename}",
                retention_mode=RetentionMode.REDACTED,
            ),
            provenance={
                "capture_method": "burp_xml_import",
                "import_id": import_id,
                "source_file_hash": f"sha256:{source_sha256}",
                "parser_version": self.parser_version,
            },
            output_ref=ev_id,
            actor=actor,
        )
        if ev_id:
            conn.execute("UPDATE evidence SET activity_id = ? WHERE id = ?", (activity.id, ev_id))

        conn.execute(
            """
            INSERT INTO imports (
                id, engagement_id, source_tool, filename, source_sha256,
                parser_version, status, summary_json, created_at
            )
            VALUES (?, ?, 'burp', ?, ?, ?, 'committed', '{}', ?)
            """,
            (import_id, engagement_id, filename, source_sha256, self.parser_version, now.isoformat()),
        )

        web_apps_by_url: dict[str, str] = {}
        assets_created = 0
        findings_created = 0
        skipped_excluded = 0

        for ep in endpoints:
            if skip_excluded and validate_target_against_scope(conn, engagement_id, ep.base_url).decision == ScopeDecision.EXCLUDED:
                skipped_excluded += 1
                continue

            if ep.base_url not in web_apps_by_url:
                app_asset, created = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=AssetType.WEB_APPLICATION,
                        original_value=ep.base_url,
                        source_activity_id=activity.id,
                        confidence=0.95,
                    ),
                    import_id=import_id,
                    source_tool="burp",
                    actor=actor,
                )
                web_apps_by_url[ep.base_url] = app_asset.id
                assets_created += 1 if created else 0

            app_id = web_apps_by_url[ep.base_url]
            ep_label = f"{ep.method} {ep.base_url}{ep.path}"
            ep_asset, created_ep = upsert_asset(
                conn,
                engagement_id,
                AssetCreate(
                    asset_type=AssetType.ENDPOINT,
                    original_value=ep_label,
                    source_activity_id=activity.id,
                    confidence=0.9,
                    metadata={"method": ep.method, "path": ep.path, "status": ep.status_code or ""},
                ),
                import_id=import_id,
                source_tool="burp",
                actor=actor,
            )
            assets_created += 1 if created_ep else 0
            create_relationship(
                conn,
                engagement_id,
                AssetRelationshipCreate(
                    source_asset_id=app_id,
                    target_asset_id=ep_asset.id,
                    relationship_type="exposes_endpoint",
                    source_activity_id=activity.id,
                ),
            )

        if import_issues_as_unverified:
            for issue in issues:
                if skip_excluded and issue.host and validate_target_against_scope(conn, engagement_id, issue.host).decision == ScopeDecision.EXCLUDED:
                    continue
                create_finding(
                    conn,
                    engagement_id,
                    FindingCreate(
                        asset_id=web_apps_by_url.get(issue.host),
                        source_activity_id=activity.id,
                        title=issue.name,
                        summary=f"Imported from Burp Suite ({issue.host}{issue.path})",
                        severity=issue.severity,
                        validation_status=ValidationStatus.UNVERIFIED,
                        status=FindingLifecycleStatus.TRIAGE,
                        description=issue.detail or None,
                        remediation=issue.remediation or None,
                    ),
                    actor=actor,
                )
                findings_created += 1

        summary = {
            "import_id": import_id,
            "activity_id": activity.id,
            "evidence_id": ev_id,
            "source_sha256": source_sha256,
            "assets_created": assets_created,
            "findings_created": findings_created,
            "skipped_excluded": skipped_excluded,
        }
        conn.execute("UPDATE imports SET summary_json = ? WHERE id = ?", (json.dumps(summary), import_id))
        emit_graph_event(
            conn,
            engagement_id=engagement_id,
            event_type="import_committed",
            entity_type="import",
            entity_id=import_id,
            payload=summary,
        )
        record_audit_event(
            conn,
            actor=actor,
            action="import.burp.commit",
            object_type="import",
            object_id=import_id,
            engagement_id=engagement_id,
            metadata=summary,
        )
        return summary
