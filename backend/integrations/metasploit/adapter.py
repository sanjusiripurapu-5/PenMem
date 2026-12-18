from __future__ import annotations

from typing import Any

from backend.integrations.base import IntegrationAdapter


class MetasploitMetadataAdapter(IntegrationAdapter):
    """Later-phase stub for selected Metasploit module/session metadata (no autonomous execution)."""

    name = "metasploit"
    parser_version = "0.1-stub"

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("Metasploit metadata payload is empty.")

    def parse(self, source: bytes) -> dict[str, Any]:
        raise NotImplementedError("Metasploit metadata connector is scheduled for a later phase; log manual activities in MVP.")

    def normalize(self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str) -> list[dict[str, Any]]:
        return []

    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return {"status": "not_implemented"}
