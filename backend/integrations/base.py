from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class IntegrationAdapter(ABC):
    """Base interface for all external tool importers and connectors."""

    name: str = "base"
    parser_version: str = "1.0"

    @abstractmethod
    def validate(self, source: bytes) -> None:
        """Check format, size, and supported structure. Raise ValueError on failure."""

    @abstractmethod
    def parse(self, source: bytes) -> dict[str, Any]:
        """Parse untrusted source data into intermediate records without execution."""

    @abstractmethod
    def normalize(self, parsed_data: dict[str, Any], *, engagement_id: str, source_hash: str) -> list[dict[str, Any]]:
        """Convert intermediate records into normalized event/entity contracts."""

    @abstractmethod
    def import_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Persist through domain services and return an import summary."""
