from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class EngagementType(str, Enum):
    WEB_APPLICATION = "web_application"
    NETWORK = "network"
    API = "api"
    ACTIVE_DIRECTORY = "active_directory"
    CLOUD = "cloud"
    MOBILE = "mobile"
    INTERNAL_ASSESSMENT = "internal_assessment"
    LAB = "lab"
    CUSTOM = "custom"


class EngagementStatus(str, Enum):
    PLANNED = "planned"
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    ARCHIVED = "archived"


class ScopeTargetType(str, Enum):
    DOMAIN = "domain"
    URL = "url"
    IP_ADDRESS = "ip_address"
    CIDR = "cidr"
    HOSTNAME = "hostname"
    OTHER = "other"


class ScopePermission(str, Enum):
    ALLOW = "allow"
    EXCLUDE = "exclude"


class ScopeDecision(str, Enum):
    IN_SCOPE = "in_scope"
    EXCLUDED = "excluded"
    OUT_OF_SCOPE = "out_of_scope"
    UNKNOWN = "unknown"


class ActivityType(str, Enum):
    MANUAL_NOTE = "manual_note"
    COMMAND_EXECUTION = "command_execution"
    NETWORK_SCAN = "network_scan"
    WEB_TEST = "web_test"
    DISCOVERY_IMPORT = "discovery_import"
    VALIDATION = "validation"
    RETEST = "retest"
    OTHER = "other"


class RetentionMode(str, Enum):
    FULL = "full"
    REDACTED = "redacted"
    METADATA_ONLY = "metadata_only"


class AssetType(str, Enum):
    HOST = "host"
    IP = "ip"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    SERVICE = "service"
    WEB_APPLICATION = "web_application"
    ENDPOINT = "endpoint"
    PARAMETER = "parameter"
    TECHNOLOGY = "technology"


class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ValidationStatus(str, Enum):
    UNVERIFIED = "unverified"
    NEEDS_VALIDATION = "needs_validation"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


class FindingLifecycleStatus(str, Enum):
    DISCOVERED = "discovered"
    TRIAGE = "triage"
    VALIDATION = "validation"
    DOCUMENTED = "documented"
    REMEDIATION_PENDING = "remediation_pending"
    RETEST = "retest"
    CLOSED = "closed"
    REOPENED = "reopened"


class EvidenceType(str, Enum):
    SCREENSHOT = "screenshot"
    REQUEST_RESPONSE = "request_response"
    TERMINAL_OUTPUT = "terminal_output"
    SCAN_REPORT = "scan_report"
    PACKET_LOG_EXCERPT = "packet_log_excerpt"
    NOTE = "note"
    ATTACHMENT = "attachment"


class RedactionStatus(str, Enum):
    UNREDACTED = "unredacted"
    REDACTED_DERIVATIVE = "redacted_derivative"
    NONE_NEEDED = "none_needed"


class NoteTaskStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    DONE = "done"
    ARCHIVED = "archived"


class SensitivityCategory(str, Enum):
    LOW_SENSITIVITY = "low_sensitivity"
    SENSITIVE = "sensitive"
    HIGHLY_SENSITIVE = "highly_sensitive"


class AiProviderRoute(str, Enum):
    LOCAL_OLLAMA = "local_ollama"
    LOCAL_EXTRACTIVE = "local_extractive"
    CLOUD_OPENAI_COMPAT = "cloud_openai_compat"


class AiCopilotMode(str, Enum):
    ENGAGEMENT_ANALYST = "engagement_analyst"
    GRAPH_ANALYST = "graph_analyst"
    EVIDENCE_ANALYST = "evidence_analyst"
    FINDING_ASSISTANT = "finding_assistant"
    RETEST_ANALYST = "retest_analyst"


class AiUncertaintyLevel(str, Enum):
    CONFIRMED = "confirmed"
    STRONGLY_SUPPORTED = "strongly_supported"
    POSSIBLE_HYPOTHESIS = "possible_hypothesis"
    INSUFFICIENT_INFORMATION = "insufficient_information"


class EngagementCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    engagement_type: EngagementType = EngagementType.NETWORK
    description: str | None = Field(default=None, max_length=5000)
    status: EngagementStatus = EngagementStatus.PLANNED
    authorization_notes: str | None = Field(default=None, max_length=5000)
    client_reference: str | None = Field(default=None, max_length=200)
    approved_window: str | None = Field(default=None, max_length=300)
    rules_of_engagement: str | None = Field(default=None, max_length=5000)
    contact_notes: str | None = Field(default=None, max_length=2000)
    ai_cloud_opt_in: bool = False


class EngagementUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    engagement_type: EngagementType | None = None
    description: str | None = Field(default=None, max_length=5000)
    status: EngagementStatus | None = None
    authorization_notes: str | None = Field(default=None, max_length=5000)
    client_reference: str | None = Field(default=None, max_length=200)
    approved_window: str | None = Field(default=None, max_length=300)
    rules_of_engagement: str | None = Field(default=None, max_length=5000)
    contact_notes: str | None = Field(default=None, max_length=2000)
    ai_cloud_opt_in: bool | None = None


class Engagement(BaseModel):
    id: str
    name: str
    engagement_type: EngagementType
    description: str | None = None
    status: EngagementStatus
    authorization_notes: str | None = None
    client_reference: str | None = None
    approved_window: str | None = None
    rules_of_engagement: str | None = None
    contact_notes: str | None = None
    ai_cloud_opt_in: bool = False
    is_deleted: bool = False
    created_at: datetime
    updated_at: datetime


class ScopeEntryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=500)
    target_type: ScopeTargetType
    exclusion_flag: bool = False
    notes: str | None = Field(default=None, max_length=2000)


class ScopeEntry(BaseModel):
    id: str
    engagement_id: str
    target: str
    target_type: ScopeTargetType
    permission: ScopePermission
    exclusion_flag: bool
    notes: str | None = None
    created_at: datetime


class ScopeValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str = Field(min_length=1, max_length=500)


class ScopeValidationResult(BaseModel):
    target: str
    decision: ScopeDecision
    matched_entry_id: str | None = None
    matched_target: str | None = None
    reason: str
    authorized: bool = False


class ActivityCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    activity_type: ActivityType = ActivityType.MANUAL_NOTE
    title: str = Field(min_length=1, max_length=300)
    source_tool: str | None = Field(default="manual", max_length=100)
    target: str | None = Field(default=None, max_length=500)
    command_raw: str | None = Field(default=None, max_length=10000)
    output_raw: str | None = Field(default=None, max_length=200000)
    retention_mode: RetentionMode = RetentionMode.REDACTED
    exit_code: int | None = None
    started_at: datetime | None = None
    ended_at: datetime | None = None
    exclude_from_ai: bool = False
    notes: str | None = Field(default=None, max_length=20000)


class ActivityUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=300)
    retention_mode: RetentionMode | None = None
    exclude_from_ai: bool | None = None
    notes: str | None = Field(default=None, max_length=20000)


class Activity(BaseModel):
    id: str
    engagement_id: str
    activity_type: ActivityType
    title: str
    source_tool: str | None = None
    target: str | None = None
    command_redacted: str | None = None
    output_redacted: str | None = None
    output_ref: str | None = None
    retention_mode: RetentionMode = RetentionMode.REDACTED
    exit_code: int | None = None
    started_at: datetime | None = None
    ended_at: datetime | None = None
    exclude_from_ai: bool = False
    notes: str | None = None
    scope_decision: ScopeDecision = ScopeDecision.UNKNOWN
    provenance_json: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class AssetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_type: AssetType
    original_value: str = Field(min_length=1, max_length=500)
    canonical_value: str | None = Field(default=None, max_length=500)
    source_activity_id: str | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class Asset(BaseModel):
    id: str
    engagement_id: str
    asset_type: AssetType
    original_value: str
    canonical_value: str
    source_activity_id: str | None = None
    import_id: str | None = None
    confidence: float = 1.0
    metadata: dict[str, Any] = Field(default_factory=dict)
    first_seen_at: datetime
    last_seen_at: datetime


class AssetRelationshipCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_asset_id: str
    target_asset_id: str
    relationship_type: str = Field(min_length=1, max_length=100)
    source_activity_id: str | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class AssetRelationship(BaseModel):
    id: str
    engagement_id: str
    source_asset_id: str
    target_asset_id: str
    relationship_type: str
    source_activity_id: str | None = None
    confidence: float = 1.0
    created_at: datetime


class FindingCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str | None = None
    source_activity_id: str | None = None
    title: str = Field(min_length=1, max_length=300)
    summary: str | None = Field(default=None, max_length=2000)
    severity: FindingSeverity = FindingSeverity.MEDIUM
    validation_status: ValidationStatus = ValidationStatus.UNVERIFIED
    status: FindingLifecycleStatus = FindingLifecycleStatus.DISCOVERED
    description: str | None = Field(default=None, max_length=20000)
    impact: str | None = Field(default=None, max_length=10000)
    remediation: str | None = Field(default=None, max_length=10000)
    references: list[str] = Field(default_factory=list)
    exclude_from_ai: bool = False


class FindingUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str | None = None
    title: str | None = Field(default=None, min_length=1, max_length=300)
    summary: str | None = Field(default=None, max_length=2000)
    severity: FindingSeverity | None = None
    validation_status: ValidationStatus | None = None
    status: FindingLifecycleStatus | None = None
    description: str | None = Field(default=None, max_length=20000)
    impact: str | None = Field(default=None, max_length=10000)
    remediation: str | None = Field(default=None, max_length=10000)
    references: list[str] | None = None
    exclude_from_ai: bool | None = None


class Finding(BaseModel):
    id: str
    engagement_id: str
    asset_id: str | None = None
    source_activity_id: str | None = None
    title: str
    summary: str | None = None
    severity: FindingSeverity
    validation_status: ValidationStatus
    status: FindingLifecycleStatus
    description: str | None = None
    impact: str | None = None
    remediation: str | None = None
    references: list[str] = Field(default_factory=list)
    exclude_from_ai: bool = False
    created_at: datetime
    updated_at: datetime


class Evidence(BaseModel):
    id: str
    engagement_id: str
    finding_id: str | None = None
    activity_id: str | None = None
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    evidence_type: EvidenceType
    redaction_status: RedactionStatus
    redaction_policy: str | None = None
    redacted_by: str | None = None
    redacted_at: datetime | None = None
    has_redacted_derivative: bool = False
    encrypted: bool = True
    exclude_from_ai: bool = False
    created_at: datetime


class EvidenceVerification(BaseModel):
    evidence_id: str
    stored_sha256: str
    computed_sha256: str
    verified: bool
    checked_at: datetime


class NoteTaskCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=300)
    body: str = Field(default="", max_length=20000)
    item_type: Literal["note", "task"] = "note"
    status: NoteTaskStatus = NoteTaskStatus.OPEN
    asset_id: str | None = None
    finding_id: str | None = None
    due_date: datetime | None = None
    exclude_from_ai: bool = False


class NoteTaskUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=300)
    body: str | None = Field(default=None, max_length=20000)
    status: NoteTaskStatus | None = None
    due_date: datetime | None = None
    exclude_from_ai: bool | None = None


class NoteTask(BaseModel):
    id: str
    engagement_id: str
    item_type: Literal["note", "task"]
    title: str
    body: str
    status: NoteTaskStatus
    asset_id: str | None = None
    finding_id: str | None = None
    due_date: datetime | None = None
    exclude_from_ai: bool = False
    created_at: datetime
    updated_at: datetime


class SearchResultItem(BaseModel):
    entity_type: Literal["activity", "asset", "finding", "note_task"]
    entity_id: str
    engagement_id: str
    title: str
    snippet: str
    subtitle: str | None = None
    rank: float = 0.0
    created_at: datetime


class SearchResponse(BaseModel):
    query: str
    total: int
    items: list[SearchResultItem]


class AiAskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    conversation_id: str | None = None
    question: str = Field(min_length=1, max_length=4000)
    mode: AiCopilotMode = AiCopilotMode.ENGAGEMENT_ANALYST
    allow_cloud: bool = False


class AiSourceCitation(BaseModel):
    ref_id: str
    entity_type: Literal["activity", "asset", "finding", "evidence", "note_task"]
    entity_id: str
    title: str
    verified_exists: bool


class AiStructuredResponse(BaseModel):
    conversation_id: str
    message_id: str
    mode: AiCopilotMode = AiCopilotMode.ENGAGEMENT_ANALYST
    uncertainty: AiUncertaintyLevel = AiUncertaintyLevel.INSUFFICIENT_INFORMATION
    provider_route: AiProviderRoute
    model_name: str
    sensitivity: SensitivityCategory
    cloud_used: bool
    answer: str
    recorded_evidence: list[str]
    interpretation: str
    unknowns: list[str]
    suggested_followup: list[str]
    citations: list[AiSourceCitation]
    sanitized_context_preview: str | None = None


class AuditEvent(BaseModel):
    id: str
    engagement_id: str | None = None
    actor: str
    action: str
    object_type: str
    object_id: str | None = None
    outcome: Literal["success", "denied", "error"]
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
