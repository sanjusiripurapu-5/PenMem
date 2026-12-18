from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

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

MAX_ZAP_BYTES = 20 * 1024 * 1024


class OwaspZapAdapter(IntegrationAdapter):
    """Safely parses OWASP ZAP JSON or XML alert reports into web apps, endpoints, and unverified findings."""

    name = "owasp_zap"
    parser_version = "1.0"

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("OWASP ZAP payload is empty.")
        if len(source) > MAX_ZAP_BYTES:
            raise ValueError(f"OWASP ZAP payload exceeds {MAX_ZAP_BYTES} bytes.")

    def parse(self, source: bytes) -> dict[str, Any]:
        self.validate(source)
        text = source.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
        sites: list[dict[str, Any]] = []

        if text.startswith("{"):
            data = json.loads(text)
            for site in data.get("site") or []:
                if not isinstance(site, dict):
                    continue
                site_name = str(site.get("@name") or site.get("name") or "")
                alerts = []
                for al in site.get("alerts") or []:
                    if not isinstance(al, dict):
                        continue
                    uris = [str(inst.get("uri")) for inst in (al.get("instances") or []) if isinstance(inst, dict) and inst.get("uri")]
                    alerts.append(
                        {
                            "name": str(al.get("name") or al.get("alert") or "ZAP Alert"),
                            "risk": str(al.get("riskdesc") or al.get("riskcode") or "Medium"),
                            "desc": str(al.get("desc") or ""),
                            "solution": str(al.get("solution") or ""),
                            "uris": uris,
                        }
                    )
                if site_name or alerts:
                    sites.append({"site": site_name, "alerts": alerts})
        else:
            root = DefusedET.fromstring(source)
            for site_el in root.findall(".//site"):
                site_name = site_el.attrib.get("name", "")
                alerts = []
                for al_el in site_el.findall(".//alertitem"):
                    uris = [u.text.strip() for u in al_el.findall(".//uri") if u.text and u.text.strip()]
                    alerts.append(
                        {
                            "name": (al_el.findtext("name") or al_el.findtext("alert") or "ZAP Alert").strip(),
                            "risk": (al_el.findtext("riskdesc") or "Medium").strip(),
                            "desc": (al_el.findtext("desc") or "").strip(),
                            "solution": (al_el.findtext("solution") or "").strip(),
                            "uris": uris,
                        }
                    )
                if site_name or alerts:
                    sites.append({"site": site_name, "alerts": alerts})

        if not sites:
            raise ValueError("No OWASP ZAP site or alert records found in JSON/XML report.")
        return {"sites": sites}

    def normalize(
        self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        events = []
        for s in parsed_data["sites"]:
            for al in s["alerts"]:
                events.append(
                    {
                        "event_id": str(uuid.uuid4()),
                        "engagement_id": engagement_id,
                        "event_type": "web_test",
                        "source": "owasp_zap",
                        "timestamp": now,
                        "target": s["site"],
                        "data": {"name": al["name"], "risk": al["risk"]},
                        "provenance": {"capture_method": "zap_report", "source_file_hash": f"sha256:{source_hash}"},
                    }
                )
        return events

    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return {"normalized_events": len(events)}

    def preview(
        self, conn: sqlite3.Connection, engagement_id: str, source: bytes, filename: str
    ) -> dict[str, Any]:
        parsed = self.parse(source)
        sha = hashlib.sha256(source).hexdigest()
        sites = parsed["sites"]
        total_alerts = sum(len(s["alerts"]) for s in sites)
        excluded = sum(
            1 for s in sites if s["site"] and validate_target_against_scope(conn, engagement_id, s["site"]).decision == ScopeDecision.EXCLUDED
        )
        return {
            "filename": filename,
            "source_sha256": sha,
            "parser_version": self.parser_version,
            "counts": {"sites": len(sites), "alerts": total_alerts, "excluded_targets": excluded},
            "sites_preview": [{"site": s["site"], "alerts_count": len(s["alerts"])} for s in sites],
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
        sites = parsed["sites"]

        ev_id: str | None = None
        if retain_raw_evidence:
            ev = store_evidence(
                conn,
                vault,
                engagement_id=engagement_id,
                filename=filename or "zap-report.json",
                content_type="application/json" if filename.endswith(".json") else "application/xml",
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
                title=f"OWASP ZAP Import: {filename}",
                source_tool="owasp_zap",
                target=sites[0]["site"] or None,
                output_raw=f"Imported {sum(len(s['alerts']) for s in sites)} ZAP alert(s) across {len(sites)} site(s).",
                retention_mode=RetentionMode.REDACTED,
            ),
            provenance={"capture_method": "zap_report", "import_id": import_id, "source_file_hash": f"sha256:{sha}"},
            output_ref=ev_id,
            actor=actor,
        )
        if ev_id:
            conn.execute("UPDATE evidence SET activity_id = ? WHERE id = ?", (activity.id, ev_id))

        conn.execute(
            """
            INSERT INTO imports (id, engagement_id, source_tool, filename, source_sha256, parser_version, status, summary_json, created_at)
            VALUES (?, ?, 'owasp_zap', ?, ?, ?, 'committed', '{}', ?)
            """,
            (import_id, engagement_id, filename, sha, self.parser_version, now.isoformat()),
        )

        def _map_risk(risk_text: str) -> FindingSeverity:
            low = risk_text.lower()
            if "high" in low or low.startswith("3"):
                return FindingSeverity.HIGH
            if "medium" in low or low.startswith("2"):
                return FindingSeverity.MEDIUM
            if "low" in low or low.startswith("1"):
                return FindingSeverity.LOW
            return FindingSeverity.INFO

        assets_created = 0
        findings_created = 0
        skipped_excluded = 0

        for s in sites:
            site_url = s["site"]
            if site_url and skip_excluded and validate_target_against_scope(conn, engagement_id, site_url).decision == ScopeDecision.EXCLUDED:
                skipped_excluded += 1
                continue
            app_asset = None
            if site_url:
                app_asset, c1 = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(asset_type=AssetType.WEB_APPLICATION, original_value=site_url, source_activity_id=activity.id),
                    import_id=import_id,
                    source_tool="owasp_zap",
                    actor=actor,
                )
                assets_created += 1 if c1 else 0

            for al in s["alerts"]:
                target_asset_id = app_asset.id if app_asset else None
                for uri in al["uris"][:10]:
                    ep_asset, c2 = upsert_asset(
                        conn,
                        engagement_id,
                        AssetCreate(asset_type=AssetType.ENDPOINT, original_value=uri, source_activity_id=activity.id),
                        import_id=import_id,
                        source_tool="owasp_zap",
                        actor=actor,
                    )
                    assets_created += 1 if c2 else 0
                    target_asset_id = target_asset_id or ep_asset.id
                    if app_asset:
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

                create_finding(
                    conn,
                    engagement_id,
                    FindingCreate(
                        asset_id=target_asset_id,
                        source_activity_id=activity.id,
                        title=al["name"][:300],
                        summary=f"OWASP ZAP alert on {site_url or 'web target'}",
                        severity=_map_risk(al["risk"]),
                        validation_status=ValidationStatus.UNVERIFIED,
                        status=FindingLifecycleStatus.TRIAGE,
                        description=redact_text(al["desc"]).text or None,
                        remediation=redact_text(al["solution"]).text or None,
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
        record_audit_event(conn, actor=actor, action="import.zap.commit", object_type="import", object_id=import_id, engagement_id=engagement_id, metadata=summary)
        return summary
