from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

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

MAX_WINDOWS_IMPORT_BYTES = 15 * 1024 * 1024  # 15 MiB
WINDOWS_PARSER_VERSION = "1.0"

_NETSTAT_RE = re.compile(
    r"^\s*(TCP|UDP)\s+(\[?[0-9a-fA-F:.]+\]?):(\d+)\s+\S+\s+(LISTENING|ESTABLISHED|BOUND)?",
    re.IGNORECASE,
)
_SYSINFO_HOST_RE = re.compile(r"(?i)^Host Name:\s*(.+)$", re.MULTILINE)
_SYSINFO_OS_RE = re.compile(r"(?i)^OS Name:\s*(.+)$", re.MULTILINE)
_SYSINFO_DOMAIN_RE = re.compile(r"(?i)^Domain:\s*(.+)$", re.MULTILINE)
_IPCONFIG_HOST_RE = re.compile(r"(?i)Host Name[.\s]*:\s*(\S+)")
_IPCONFIG_IPV4_RE = re.compile(r"(?i)IPv4 Address[.\s]*:\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})")


@dataclass
class ParsedWindowsHost:
    hostname: str
    domain: str | None = None
    os_name: str | None = None
    ips: list[str] = field(default_factory=list)
    listening_ports: list[tuple[str, int, str]] = field(default_factory=list)  # (proto, port, addr)
    extra_meta: dict[str, Any] = field(default_factory=dict)


class WindowsReconAdapter(IntegrationAdapter):
    """
    Safely parses Windows assessment artefacts without execution:
    - BloodHound / SharpHound computers JSON (data[].Properties)
    - PowerShell JSON exports (Get-NetTCPConnection, Get-ADComputer, Get-NetIPAddress)
    - Windows CLI text captures (systeminfo, ipconfig /all, netstat -ano)
    """

    name = "windows_recon"
    parser_version = WINDOWS_PARSER_VERSION

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("Windows recon payload is empty.")
        if len(source) > MAX_WINDOWS_IMPORT_BYTES:
            raise ValueError(f"Windows recon payload exceeds {MAX_WINDOWS_IMPORT_BYTES} bytes.")

    def parse(self, source: bytes) -> dict[str, Any]:
        self.validate(source)
        text = source.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
        if not text:
            raise ValueError("Windows recon payload is empty.")

        hosts: list[ParsedWindowsHost] = []
        detected_format = "windows_text"

        if text.startswith("{") or text.startswith("["):
            try:
                data = json.loads(text)
                detected_format = "windows_json"
                hosts = self._parse_json(data)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON payload: {exc}") from exc
        else:
            hosts = self._parse_cli_text(text)

        if not hosts:
            raise ValueError(
                "No Windows hosts, IPs, AD computers, or listening ports could be extracted. "
                "Supported formats: SharpHound/BloodHound JSON, PowerShell JSON, or systeminfo/ipconfig/netstat text."
            )

        return {"format": detected_format, "hosts": hosts}

    def _parse_json(self, data: Any) -> list[ParsedWindowsHost]:
        by_name: dict[str, ParsedWindowsHost] = {}

        def _get_host(name: str) -> ParsedWindowsHost:
            key = name.strip().lower()
            if key not in by_name:
                by_name[key] = ParsedWindowsHost(hostname=name.strip())
            return by_name[key]

        items: list[Any]
        if isinstance(data, dict) and isinstance(data.get("data"), list):
            items = data["data"]
        elif isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            items = [data]
        else:
            return []

        for item in items:
            if not isinstance(item, dict):
                continue
            props = item.get("Properties") if isinstance(item.get("Properties"), dict) else item

            # SharpHound / AD Computer
            name = (
                props.get("name")
                or props.get("DNSHostName")
                or props.get("HostName")
                or props.get("ComputerName")
                or props.get("CSName")
            )
            if isinstance(name, str) and name.strip():
                h = _get_host(name)
                domain = props.get("domain") or props.get("Domain")
                if isinstance(domain, str) and domain.strip():
                    h.domain = domain.strip()
                os_val = props.get("operatingsystem") or props.get("OperatingSystem") or props.get("OsName")
                if isinstance(os_val, str) and os_val.strip():
                    h.os_name = os_val.strip()
                for ip_key in ("IPv4Address", "IPAddress", "ip"):
                    ip_val = props.get(ip_key)
                    if isinstance(ip_val, str) and ip_val.strip():
                        if self._is_valid_ip(ip_val.strip()) and ip_val.strip() not in h.ips:
                            h.ips.append(ip_val.strip())
                continue

            # PowerShell Get-NetTCPConnection JSON
            local_port = item.get("LocalPort")
            local_addr = item.get("LocalAddress")
            state = str(item.get("State", "")).lower()
            if isinstance(local_port, int) and isinstance(local_addr, str):
                host_label = local_addr if local_addr not in ("0.0.0.0", "::", "::1", "127.0.0.1") else "localhost"
                h = _get_host(host_label)
                if self._is_valid_ip(local_addr) and local_addr not in ("0.0.0.0", "::") and local_addr not in h.ips:
                    h.ips.append(local_addr)
                if state in ("", "listen", "2", "listening", "established"):
                    entry = ("tcp", local_port, local_addr)
                    if entry not in h.listening_ports:
                        h.listening_ports.append(entry)

        return list(by_name.values())

    def _parse_cli_text(self, text: str) -> list[ParsedWindowsHost]:
        host_match = _SYSINFO_HOST_RE.search(text) or _IPCONFIG_HOST_RE.search(text)
        hostname = host_match.group(1).strip() if host_match else "windows-host"

        os_match = _SYSINFO_OS_RE.search(text)
        dom_match = _SYSINFO_DOMAIN_RE.search(text)
        ips = list(dict.fromkeys(_IPCONFIG_IPV4_RE.findall(text)))

        listening_ports: list[tuple[str, int, str]] = []
        for line in text.splitlines():
            m = _NETSTAT_RE.match(line)
            if m:
                proto = m.group(1).lower()
                addr = m.group(2).strip("[]")
                port = int(m.group(3))
                state = (m.group(4) or "").upper()
                if state in ("LISTENING", "") or proto == "udp":
                    entry = (proto, port, addr)
                    if entry not in listening_ports:
                        listening_ports.append(entry)
                    if self._is_valid_ip(addr) and addr not in ("0.0.0.0", "::", "127.0.0.1", "::1") and addr not in ips:
                        ips.append(addr)

        if not host_match and not ips and not listening_ports:
            return []

        return [
            ParsedWindowsHost(
                hostname=hostname,
                domain=dom_match.group(1).strip() if dom_match else None,
                os_name=os_match.group(1).strip() if os_match else None,
                ips=ips,
                listening_ports=listening_ports,
            )
        ]

    @staticmethod
    def _is_valid_ip(val: str) -> bool:
        try:
            ipaddress.ip_address(val.strip("[]"))
            return True
        except ValueError:
            return False

    def normalize(
        self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str
    ) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        events: list[dict[str, Any]] = []
        for host in parsed_data["hosts"]:
            events.append(
                {
                    "event_id": str(uuid.uuid4()),
                    "engagement_id": engagement_id,
                    "event_type": "windows_recon",
                    "source": "windows_recon",
                    "timestamp": now,
                    "target": host.ips[0] if host.ips else host.hostname,
                    "data": {
                        "hostname": host.hostname,
                        "domain": host.domain,
                        "os_name": host.os_name,
                        "ips": host.ips,
                        "ports_count": len(host.listening_ports),
                    },
                    "provenance": {
                        "capture_method": "windows_import",
                        "source_file_hash": f"sha256:{source_hash}",
                        "parser_version": self.parser_version,
                    },
                }
            )
        return events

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
        hosts: list[ParsedWindowsHost] = parsed["hosts"]

        preview_hosts: list[dict[str, Any]] = []
        excluded_count = 0
        out_of_scope_count = 0
        total_ports = 0

        for h in hosts:
            candidates = [*h.ips, h.hostname]
            primary = h.ips[0] if h.ips else h.hostname
            scope_res = validate_target_against_scope(conn, engagement_id, primary)
            for cand in candidates:
                r = validate_target_against_scope(conn, engagement_id, cand)
                if r.decision == ScopeDecision.EXCLUDED:
                    scope_res = r
                    break
                if r.decision == ScopeDecision.IN_SCOPE and scope_res.decision != ScopeDecision.IN_SCOPE:
                    scope_res = r

            if scope_res.decision == ScopeDecision.EXCLUDED:
                excluded_count += 1
            elif scope_res.decision == ScopeDecision.OUT_OF_SCOPE:
                out_of_scope_count += 1

            total_ports += len(h.listening_ports)
            preview_hosts.append(
                {
                    "primary_target": primary,
                    "hostname": h.hostname,
                    "domain": h.domain,
                    "os_name": h.os_name,
                    "ips": h.ips,
                    "ports_count": len(h.listening_ports),
                    "scope_decision": scope_res.decision.value,
                    "scope_reason": scope_res.reason,
                }
            )

        return {
            "filename": filename,
            "format": parsed["format"],
            "source_sha256": source_sha256,
            "parser_version": self.parser_version,
            "counts": {
                "hosts": len(hosts),
                "services": total_ports,
                "excluded_targets": excluded_count,
                "out_of_scope_targets": out_of_scope_count,
            },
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
        hosts: list[ParsedWindowsHost] = parsed["hosts"]

        ev_id: str | None = None
        if retain_raw_evidence:
            ev = store_evidence(
                conn,
                vault,
                engagement_id=engagement_id,
                filename=filename or "windows-recon.json",
                content_type="application/json" if parsed["format"] == "windows_json" else "text/plain",
                data=source,
                evidence_type=EvidenceType.TERMINAL_OUTPUT,
                actor=actor,
            )
            ev_id = ev.id

        activity = create_activity(
            conn,
            engagement_id,
            ActivityCreate(
                activity_type=ActivityType.DISCOVERY_IMPORT,
                title=f"Windows Recon Import: {filename}",
                source_tool="windows_recon",
                target=hosts[0].ips[0] if hosts[0].ips else hosts[0].hostname,
                output_raw=f"Parsed {len(hosts)} Windows host record(s) from {filename} ({parsed['format']})",
                retention_mode=RetentionMode.REDACTED,
                notes=f"Parser v{self.parser_version}",
            ),
            provenance={
                "capture_method": "windows_import",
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
            VALUES (?, ?, 'windows_recon', ?, ?, ?, 'committed', '{}', ?)
            """,
            (import_id, engagement_id, filename, source_sha256, self.parser_version, now.isoformat()),
        )

        assets_created = 0
        assets_updated = 0
        services_recorded = 0
        relationships_created = 0
        skipped_excluded = 0

        for h in hosts:
            candidates = [*h.ips, h.hostname]
            is_excluded = any(
                validate_target_against_scope(conn, engagement_id, c).decision == ScopeDecision.EXCLUDED
                for c in candidates
            )
            if is_excluded and skip_excluded:
                skipped_excluded += 1
                continue

            host_type = AssetType.DOMAIN if "." in h.hostname else AssetType.HOST
            host_asset, created = upsert_asset(
                conn,
                engagement_id,
                AssetCreate(
                    asset_type=host_type,
                    original_value=h.hostname,
                    source_activity_id=activity.id,
                    confidence=0.9,
                    metadata={
                        "platform": "windows",
                        "os": h.os_name or "",
                        "domain": h.domain or "",
                    },
                ),
                import_id=import_id,
                source_tool="windows_recon",
                actor=actor,
            )
            assets_created += 1 if created else 0
            assets_updated += 0 if created else 1

            for ip_val in h.ips:
                ip_asset, created_ip = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=AssetType.IP,
                        original_value=ip_val,
                        source_activity_id=activity.id,
                        confidence=0.95,
                        metadata={"platform": "windows", "hostname": h.hostname},
                    ),
                    import_id=import_id,
                    source_tool="windows_recon",
                    actor=actor,
                )
                assets_created += 1 if created_ip else 0
                assets_updated += 0 if created_ip else 1
                create_relationship(
                    conn,
                    engagement_id,
                    AssetRelationshipCreate(
                        source_asset_id=host_asset.id,
                        target_asset_id=ip_asset.id,
                        relationship_type="has_ip",
                        source_activity_id=activity.id,
                    ),
                )
                relationships_created += 1

            if h.domain:
                dom_asset, created_dom = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=AssetType.DOMAIN,
                        original_value=h.domain,
                        source_activity_id=activity.id,
                        confidence=0.9,
                        metadata={"role": "active_directory_domain"},
                    ),
                    import_id=import_id,
                    source_tool="windows_recon",
                    actor=actor,
                )
                assets_created += 1 if created_dom else 0
                assets_updated += 0 if created_dom else 1
                if dom_asset.id != host_asset.id:
                    create_relationship(
                        conn,
                        engagement_id,
                        AssetRelationshipCreate(
                            source_asset_id=host_asset.id,
                            target_asset_id=dom_asset.id,
                            relationship_type="member_of_domain",
                            source_activity_id=activity.id,
                        ),
                    )
                    relationships_created += 1

            for proto, port, addr in h.listening_ports:
                svc_label = f"{h.hostname}:{port}/{proto}"
                svc_asset, created_svc = upsert_asset(
                    conn,
                    engagement_id,
                    AssetCreate(
                        asset_type=AssetType.SERVICE,
                        original_value=svc_label,
                        source_activity_id=activity.id,
                        confidence=0.9,
                        metadata={
                            "port": port,
                            "protocol": proto,
                            "state": "listening",
                            "bind_address": addr,
                            "platform": "windows",
                        },
                    ),
                    import_id=import_id,
                    source_tool="windows_recon",
                    actor=actor,
                )
                services_recorded += 1
                assets_created += 1 if created_svc else 0
                assets_updated += 0 if created_svc else 1
                create_relationship(
                    conn,
                    engagement_id,
                    AssetRelationshipCreate(
                        source_asset_id=host_asset.id,
                        target_asset_id=svc_asset.id,
                        relationship_type="exposes_service",
                        source_activity_id=activity.id,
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
            action="import.windows.commit",
            object_type="import",
            object_id=import_id,
            engagement_id=engagement_id,
            metadata=summary,
        )
        return summary
