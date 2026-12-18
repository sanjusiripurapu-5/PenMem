from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EventProvenance(BaseModel):
    model_config = ConfigDict(extra="allow")

    capture_method: str = Field(min_length=1, max_length=100)
    collector_version: str | None = Field(default=None, max_length=50)
    source_file_hash: str | None = Field(default=None, max_length=128)
    parser_version: str | None = Field(default=None, max_length=50)


class EventEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0", pattern=r"^1\.\d+$")
    event_id: str = Field(min_length=1, max_length=128)
    device_id: str | None = Field(default=None, max_length=128)
    engagement_id: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=1, max_length=100)
    occurred_at: datetime
    source: str = Field(min_length=1, max_length=100)
    target: str | None = Field(default=None, max_length=500)
    payload: dict[str, Any] = Field(default_factory=dict)
    provenance: EventProvenance


class CollectorPairRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_name: str = Field(min_length=1, max_length=120)
    platform: str = Field(default="kali-linux", max_length=80)
    collector_version: str = Field(default="0.1.0", max_length=50)
    allowed_engagement_ids: list[str] = Field(min_length=1, max_length=50)


class CollectorPairResponse(BaseModel):
    device_id: str
    device_name: str
    device_token: str
    allowed_engagement_ids: list[str]
    created_at: datetime


class CollectorDevice(BaseModel):
    id: str
    device_name: str
    platform: str
    collector_version: str
    allowed_engagement_ids: list[str] = Field(default_factory=list)
    revoked: bool
    last_seen_at: datetime | None = None
    created_at: datetime


class CollectorIngestAck(BaseModel):
    event_id: str
    activity_id: str
    deduplicated: bool
    scope_decision: str
    redacted_fields: int
