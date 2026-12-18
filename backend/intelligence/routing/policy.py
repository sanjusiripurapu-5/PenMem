from __future__ import annotations

import re
from dataclasses import dataclass

from backend.security.redaction.service import redact_text
from shared.schemas import AiProviderRoute, SensitivityCategory

_PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)


@dataclass(frozen=True)
class RoutingDecision:
    sensitivity: SensitivityCategory
    provider_route: AiProviderRoute
    cloud_allowed: bool
    reason: str


def classify_sensitivity(question: str, bounded_context_text: str, *, has_sensitive_entities: bool = False) -> SensitivityCategory:
    """Classify sensitivity over the exact bounded context string that would be sent to inference."""
    combined = question + "\n" + bounded_context_text
    red_check = redact_text(combined)
    if red_check.redacted_count > 0 or "[REDACTED:" in combined:
        return SensitivityCategory.HIGHLY_SENSITIVE

    if (
        _PRIVATE_IP_RE.search(combined)
        or has_sensitive_entities
        or ".internal" in combined.lower()
        or ".local" in combined.lower()
    ):
        return SensitivityCategory.SENSITIVE

    return SensitivityCategory.LOW_SENSITIVITY


def decide_provider_route(
    *,
    sensitivity: SensitivityCategory,
    global_cloud_enabled: bool,
    engagement_cloud_opt_in: bool,
    request_allow_cloud: bool,
    ollama_available: bool,
    cloud_configured: bool,
    cloud_endpoint_https: bool = True,
) -> RoutingDecision:
    if (
        global_cloud_enabled
        and engagement_cloud_opt_in
        and request_allow_cloud
        and cloud_configured
        and cloud_endpoint_https
        and sensitivity != SensitivityCategory.HIGHLY_SENSITIVE
    ):
        return RoutingDecision(
            sensitivity=sensitivity,
            provider_route=AiProviderRoute.CLOUD_OPENAI_COMPAT,
            cloud_allowed=True,
            reason="Explicit global + engagement + request opt-in enabled over HTTPS; context sanitized.",
        )

    if ollama_available:
        reason = "Local Ollama selected by default."
        if request_allow_cloud and sensitivity == SensitivityCategory.HIGHLY_SENSITIVE:
            reason = "Highly sensitive content blocked from cloud routing; routed locally."
        elif request_allow_cloud and not cloud_endpoint_https:
            reason = "Cloud endpoint is not HTTPS; routed locally."
        elif request_allow_cloud and not (global_cloud_enabled and engagement_cloud_opt_in):
            reason = "Cloud opt-in is disabled globally or for this engagement; routed locally."
        return RoutingDecision(
            sensitivity=sensitivity,
            provider_route=AiProviderRoute.LOCAL_OLLAMA,
            cloud_allowed=False,
            reason=reason,
        )

    reason = "Ollama unavailable; using deterministic grounded local retrieval summary."
    if request_allow_cloud and sensitivity == SensitivityCategory.HIGHLY_SENSITIVE:
        reason = "Highly sensitive content blocked from cloud; using local extractive summary."
    elif request_allow_cloud and not cloud_endpoint_https:
        reason = "Cloud endpoint is not HTTPS; using local extractive summary."
    return RoutingDecision(
        sensitivity=sensitivity,
        provider_route=AiProviderRoute.LOCAL_EXTRACTIVE,
        cloud_allowed=False,
        reason=reason,
    )
