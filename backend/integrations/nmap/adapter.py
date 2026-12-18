from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from defusedxml import ElementTree as DefusedET

from backend.core.activities.service import create_activity
from backend.core.assets.service import (
    canonicalize_asset_value,
    create_relationship,
    upsert_asset,
)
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

MAX_NMAP_XML_BYTES = 20 * 1024 * 1024  # 20 MiB
NMAP_PARSER_VERSION = "1.0"


@dataclass
class ParsedService:
    protocol: str
    port: int
    state: str
    service_name: str
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None


@dataclass
class ParsedHost:
    addresses: list[tuple[str, str]]  # (addr, addrtype)
    hostnames: list[str]
    status: str
    services: list[ParsedService]


class NmapXmlAdapter(IntegrationAdapter):
    name = "nmap"
    parser_version = NMAP_PARSER_VERSION

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("Nmap XML payload is empty.")
        if len(source) > MAX_NMAP_XML_BYTES:
            raise ValueError(f"Nmap XML exceeds maximum allowed size ({MAX_NMAP_XML_BYTES} bytes).")
        try:
            root = DefusedET.fromstring(source)
        except Exception as exc:
            raise ValueError(f"Invalid or unsafe XML content: {exc}") from exc
        if root.tag != "nmaprun":
            raise ValueError(f"Unsupported XML root tag '{root.tag}'; expected 'nmaprun'.")

    def parse(self, source: bytes) -> dict[str, Any]:
        self.validate(source)
        root = DefusedET.fromstring(source)
        scan_info = {
            "scanner": root.attrib.get("scanner", "nmap"),
            "args": root.attrib.get("args", ""),
            "version": root.attrib.get("version", ""),
            "startstr": root.attrib.get("startstr", ""),
        }

        hosts: list[ParsedHost] = []
        for host_el in root.findall("host"):
            status_el = host_el.find("status")
            host_status = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"

            addresses: list[tuple[str, str]] = []
            for addr_el in host_el.findall("address"):
                addr = addr_el.attrib.get("addr", "").strip()
                addrtype = addr_el.attrib.get("addrtype", "ipv4").strip().lower()
                if addr and addrtype in ("ipv4", "ipv6", "mac"):
                    addresses.append((addr, addrtype))

            hostnames: list[str] = []
            hostnames_el = host_el.find("hostnames")
            if hostnames_el is not None:
                for hn_el in hostnames_el.findall("hostname"):
                    name = hn_el.attrib.get("name", "").strip()
                    if name and name not in hostnames:
                        hostnames.append(name)

            services: list[ParsedService] = []
            ports_el = host_el.find("ports")
            if ports_el is not None:
                for port_el in ports_el.findall("port"):
                    proto = port_el.attrib.get("protocol", "tcp").lower()
                    portid_str = port_el.attrib.get("portid", "")
                    if not portid_str.isdigit():
                        continue
                    portid = int(portid_str)
                    state_el = port_el.find("state")
                    port_state = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
                    svc_el = port_el.find("service")
                    svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
                    services.append(
                        ParsedService(
                            protocol=proto,
                            port=portid,
                            state=port_state,
                            service_name=svc_name,
                            product=svc_el.attrib.get("product") if svc_el is not None else None,
                            version=svc_el.attrib.get("version") if svc_el is not None else None,
                            extrainfo=svc_el.attrib.get("extrainfo") if svc_el is not None else None,
                        )
                    )

            if addresses or hostnames:
                hosts.append(
                    ParsedHost(
                        addresses=addresses,
                        hostnames=hostnames,
                        status=host_status,
                        services=services,
                    )
                )

        return {"scan_info": scan_info, "hosts": hosts}

    def normalize(
        self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        events: list[dict[str, Any]] = []
        for host in parsed_data["hosts"]:
            primary = next((a for a, t in host.addresses if t in ("ipv4", "ipv6")), None)
            if not primary and host.hostnames:
                primary = host.hostnames[0]
            for svc in host.services:
                events.append(
                    {
                        "event_id": str(uuid.uuid4()),
                        "engagement_id": engagement_id,
                        "event_type": "network_scan",
                        "source": "nmap",
                        "timestamp": now,
                        "target": primary,
                        "data": {
                            "port": svc.port,
                            "protocol": svc.protocol,
                            "service": svc.service_name,
                            "state": svc.state,
                            "product": svc.product,
                            "version": svc.version,
                        },
                        "provenance": {
                            "capture_method": "xml_import",
                            "source_file_hash": f"sha256:{source_hash}",
                            "parser_version": self.parser_version,
                        },
                    }
                )
        return events

    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        # Preview/commit methods below own transactional persistence with DatabaseManager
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
        hosts: list[ParsedHost] = parsed["hosts"]

        preview_hosts: list[dict[str, Any]] = []
        existing_duplicates = 0
        excluded_count = 0
        out_of_scope_count = 0
        total_services = 0

        for h in hosts:
            ip_addrs = [a for a, t in h.addresses if t in ("ipv4", "ipv6")]
            primary_target = ip_addrs[0] if ip_addrs else (h.hostnames[0] if h.hostnames else "unknown")

            # Check scope across primary IP and hostnames; exclusions take priority
            scope_res = validate_target_against_scope(conn, engagement_id, primary_target)
            for cand in [*ip_addrs, *h.hostnames]:
                cand_res = validate_target_against_scope(conn, engagement_id, cand)
                if cand_res.decision == ScopeDecision.EXCLUDED:
                    scope_res = cand_res
                    break
                if cand_res.decision == ScopeDecision.IN_SCOPE and scope_res.decision != ScopeDecision.IN_SCOPE:
                    scope_res = cand_res

            if scope_res.decision == ScopeDecision.EXCLUDED:
                excluded_count += 1
            elif scope_res.decision == ScopeDecision.OUT_OF_SCOPE:
                out_of_scope_count += 1

            is_dup = False
            if ip_addrs:
                canon_ip = canonicalize_asset_value(AssetType.IP, ip_addrs[0])
                row = conn.execute(
                    "SELECT id FROM assets WHERE engagement_id = ? AND asset_type = 'ip' AND canonical_value = ? AND is_deleted = 0",
                    (engagement_id, canon_ip),
                ).fetchone()
                if row:
                    is_dup = True
                    existing_duplicates += 1

            open_ports = [s for s in h.services if s.state == "open"]
            total_services += len(h.services)
            preview_hosts.append(
                {
                    "primary_target": primary_target,
                    "addresses": [{"addr": a, "type": t} for a, t in h.addresses],
                    "hostnames": h.hostnames,
                    "status": h.status,
                    "scope_decision": scope_res.decision.value,
                    "scope_reason": scope_res.reason,
                    "already_exists": is_dup,
                    "services_count": len(h.services),
                    "open_ports_count": len(open_ports),
                    "services": [
                        {
                            "port": s.port,
                            "protocol": s.protocol,
                            "state": s.state,
                            "service": s.service_name,
                            "product": s.product,
                            "version": s.version,
                        }
                        for s in h.services
                    ],
                }
            )

        already_imported = conn.execute(
            "SELECT id, created_at FROM imports WHERE engagement_id = ? AND source_sha256 = ? ORDER BY created_at DESC LIMIT 1",
            (engagement_id, source_sha256),
        ).fetchone()

        return {
            "filename": filename,
            "source_sha256": source_sha256,
            "parser_version": self.parser_version,
            "scan_info": parsed["scan_info"],
            "counts": {
                "hosts": len(hosts),
                "services": total_services,
                "existing_duplicates": existing_duplicates,
                "excluded_targets": excluded_count,
                "out_of_scope_targets": out_of_scope_count,
            },
            "duplicate_file_warning": bool(already_imported),
            "previous_import_at": already_imported["created_at"] if already_imported else None,
            "hosts": preview_hosts,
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
        source_sha256 = hashlib.sha256(source).hexdigest()
        now = datetime.now(timezone.utc)
        import_id = str(uuid.uuid4())
        scan_info = parsed["scan_info"]
        hosts: list[ParsedHost] = parsed["hosts"]

        ev_id: str | None = None
        if retain_raw_evidence:
            ev = store_evidence(
                conn,
                vault,
                engagement_id=engagement_id,
                filename=filename or "nmap-scan.xml",
                content_type="application/xml",
                data=source,
                evidence_type=EvidenceType.SCAN_REPORT,
                actor=actor,
            )
            ev_id = ev.id

        target_summary = ", ".join(
            [a for h in hosts[:3] for a, t in h.addresses if t in ("ipv4", "ipv6")]
        ) or filename
        activity = create_activity(
            conn,
            engagement_id,
            ActivityCreate(
                activity_type=ActivityType.DISCOVERY_IMPORT,
                title=f"Nmap XML Import: {filename}",
                source_tool="nmap",
                target=target_summary[:500],
                command_raw=scan_info.get("args") or None,
                output_raw=f"Parsed {len(hosts)} host(s) from {filename} (sha256:{source_sha256[:12]}...)",
                retention_mode=RetentionMode.REDACTED,
                notes=f"Parser v{self.parser_version}; Nmap {scan_info.get('version', '')}".strip(),
            ),
            provenance={
                "capture_method": "xml_import",
                "import_id": import_id,
                "source_file_hash": f"sha256:{source_sha256}",
                "parser_version": self.parser_version,
            },
            output_ref=ev_id,
            actor=actor,
        )

        # Link retained scan evidence to activity
        if ev_id:
            conn.execute(
                "UPDATE evidence SET activity_id = ? WHERE id = ?",
                (activity.id, ev_id),
            )

        # Record import row BEFORE creating assets so assets(import_id) FK is satisfied
        conn.execute(
            """
            INSERT INTO imports (
                id, engagement_id, source_tool, filename, source_sha256,
                parser_version, status, summary_json, created_at
            )
            VALUES (?, ?, 'nmap', ?, ?, ?, 'committed', '{}', ?)
            """,
            (
                import_id,
                engagement_id,
                filename,
                source_sha256,
                self.parser_version,
                now.isoformat(),
            ),
        )

        assets_created = 0
        assets_updated = 0
        services_recorded = 0
        relationships_created = 0
        skipped_excluded = 0

        for h in hosts:
            ip_addrs = [a for a, t in h.addresses if t in ("ipv4", "ipv6")]
            primary_cand = ip_addrs[0] if ip_addrs else (h.hostnames[0] if h.hostnames else "")
            if not primary_cand:
                continue

            is_excluded = False
            for cand in [*ip_addrs, *h.hostnames]:
                if validate_target_against_scope(conn, engagement_id, cand).decision == ScopeDecision.EXCLUDED:
                    is_excluded = True
                    break
            if is_excluded and skip_excluded:
                skipped_excluded += 1
                continue

            host_assets = []
            for addr, addrtype in h.addresses:
                if addrtype not in ("ipv4", "ipv6"):
                    continue
                asset, created = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=AssetType.IP,
                        original_value=addr,
                        source_activity_id=activity.id,
                        confidence=0.95,
                        metadata={"addrtype": addrtype, "host_status": h.status, "hostnames": h.hostnames},
                    ),
                    import_id=import_id,
                    source_tool="nmap",
                    actor=actor,
                )
                host_assets.append(asset)
                assets_created += 1 if created else 0
                assets_updated += 0 if created else 1

            primary_host_asset = host_assets[0] if host_assets else None

            for hn in h.hostnames:
                hn_type = AssetType.DOMAIN if "." in hn else AssetType.HOST
                hn_asset, created = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=hn_type,
                        original_value=hn,
                        source_activity_id=activity.id,
                        confidence=0.9,
                        metadata={"host_status": h.status},
                    ),
                    import_id=import_id,
                    source_tool="nmap",
                    actor=actor,
                )
                assets_created += 1 if created else 0
                assets_updated += 0 if created else 1
                if primary_host_asset is None:
                    primary_host_asset = hn_asset
                else:
                    create_relationship(
                        conn,
                        engagement_id,
                        AssetRelationshipCreate(
                            source_asset_id=hn_asset.id,
                            target_asset_id=primary_host_asset.id,
                            relationship_type="resolves_to",
                            source_activity_id=activity.id,
                            confidence=0.9,
                        ),
                    )
                    relationships_created += 1

            if primary_host_asset is None:
                continue

            for svc in h.services:
                svc_label = f"{primary_host_asset.canonical_value}:{svc.port}/{svc.protocol}"
                svc_asset, created = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=AssetType.SERVICE,
                        original_value=svc_label,
                        source_activity_id=activity.id,
                        confidence=0.95 if svc.state == "open" else 0.7,
                        metadata={
                            "port": svc.port,
                            "protocol": svc.protocol,
                            "state": svc.state,
                            "service": svc.service_name,
                            "product": svc.product or "",
                            "version": svc.version or "",
                            "extrainfo": svc.extrainfo or "",
                        },
                    ),
                    import_id=import_id,
                    source_tool="nmap",
                    actor=actor,
                )
                services_recorded += 1
                assets_created += 1 if created else 0
                assets_updated += 0 if created else 1
                create_relationship(
                    conn,
                    engagement_id,
                    AssetRelationshipCreate(
                        source_asset_id=primary_host_asset.id,
                        target_asset_id=svc_asset.id,
                        relationship_type="exposes_service",
                        source_activity_id=activity.id,
                        confidence=0.95,
                    ),
                )
                relationships_created += 1

        summary = {
            "import_id": import_id,
            "activity_id": activity.id,
            "evidence_id": ev_id,
            "source_sha256": source_sha256,
            "hosts_parsed": len(hosts),
            "assets_created": assets_created,
            "assets_updated": assets_updated,
            "services_recorded": services_recorded,
            "relationships_created": relationships_created,
            "skipped_excluded": skipped_excluded,
        }
        conn.execute(
            "UPDATE imports SET summary_json = ? WHERE id = ?",
            (json.dumps(summary), import_id),
        )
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
            action="import.nmap.commit",
            object_type="import",
            object_id=import_id,
            engagement_id=engagement_id,
            metadata=summary,
        )
        return summary
