from __future__ import annotations

from typing import Any

from backend.integrations.base import IntegrationAdapter


class WiresharkMetadataAdapter(IntegrationAdapter):
    """Later-phase stub for Wireshark packet/capture analysis metadata."""

    name = "wireshark"
    parser_version = "0.1-stub"

    def validate(self, source: bytes) -> None:
        if not source:
            raise ValueError("Wireshark metadata payload is empty.")

    def parse(self, source: bytes) -> dict[str, Any]:
        raise NotImplementedError("Wireshark metadata import is scheduled for a later phase; use Evidence attachments in MVP.")

    def normalize(self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str) -> list[dict[str, Any]]:
        return []

    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        return {"status": "not_implemented"}
