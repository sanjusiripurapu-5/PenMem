from __future__ import annotations

import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.core.engagements.service import get_engagement
from backend.intelligence.cloud_ai.provider import CloudProviderAdapter
from backend.intelligence.local_ai.ollama_client import (
    build_extractive_response,
    check_ollama_health,
    query_ollama,
)
from backend.intelligence.retrieval.service import RetrievedContext, retrieve_engagement_context
from backend.intelligence.routing.policy import classify_sensitivity, decide_provider_route
from backend.security.audit.service import record_audit_event
from backend.security.redaction.service import redact_text
from shared.schemas import (
    AiAskRequest,
    AiProviderRoute,
    AiSourceCitation,
    AiStructuredResponse,
    AiUncertaintyLevel,
)

_TAG_RE = re.compile(r"\[((?:ACT|AST|FND|EVD|NOTE):[A-Za-z0-9\-]+)\]")


def validate_citations(
    raw_response: dict[str, Any], context: RetrievedContext
) -> list[AiSourceCitation]:
    """Ensure every cited tag maps to an actual record in the retrieved engagement context."""
    by_tag = {r.ref_tag: r for r in context.records}
    text_blob = "\n".join(
        [
            str(raw_response.get("answer", "")),
            * [str(x) for x in raw_response.get("recorded_evidence", [])],
            str(raw_response.get("interpretation", "")),
        ]
    )
    found_tags = list(dict.fromkeys(_TAG_RE.findall(text_blob)))
    citations: list[AiSourceCitation] = []
    for tag in found_tags:
        rec = by_tag.get(tag)
        if rec:
            citations.append(
                AiSourceCitation(
                    ref_id=tag,
                    entity_type=rec.entity_type,  # type: ignore[arg-type]
                    entity_id=rec.entity_id,
                    title=rec.title,
                    verified_exists=True,
                )
            )
    if not citations and context.records:
        for rec in context.records[:5]:
            citations.append(
                AiSourceCitation(
                    ref_id=rec.ref_tag,
                    entity_type=rec.entity_type,  # type: ignore[arg-type]
                    entity_id=rec.entity_id,
                    title=rec.title,
                    verified_exists=True,
                )
            )
    return citations


async def ask_assistant(
    conn: sqlite3.Connection,
    request: AiAskRequest,
    *,
    settings_dict: dict[str, Any],
    actor: str = "user",
) -> AiStructuredResponse:
    eng = get_engagement(conn, request.engagement_id)
    if not eng:
        raise ValueError("Engagement not found.")

    mode_val = request.mode.value
    context = retrieve_engagement_context(conn, request.engagement_id, request.question, mode=mode_val)
    bounded_context_text = redact_text(context.render_bounded_prompt_context(max_chars=8000)).text
    has_sensitive = any(r.entity_type in ("finding", "evidence", "asset") for r in context.records)
    sensitivity = classify_sensitivity(
        request.question,
        bounded_context_text,
        has_sensitive_entities=has_sensitive,
    )

    ollama_url = settings_dict.get("ollama_url", "http://127.0.0.1:11434")
    ollama_model = settings_dict.get("ollama_model", "llama3.2:3b")
    ollama_num_ctx = int(settings_dict.get("ollama_num_ctx", 4096) or 4096)
    global_cloud_enabled = bool(settings_dict.get("cloud_ai_enabled", False))
    cloud_endpoint = str(settings_dict.get("cloud_endpoint_url", "") or "").strip()
    cloud_api_key = settings_dict.get("cloud_api_key", "")
    cloud_model = settings_dict.get("cloud_model", "gpt-4o-mini")
    cloud_https = cloud_endpoint.lower().startswith("https://")

    ollama_ok, _models = await check_ollama_health(ollama_url)
    decision = decide_provider_route(
        sensitivity=sensitivity,
        global_cloud_enabled=global_cloud_enabled,
        engagement_cloud_opt_in=eng.ai_cloud_opt_in,
        request_allow_cloud=request.allow_cloud,
        ollama_available=ollama_ok,
        cloud_configured=bool(cloud_endpoint and cloud_api_key),
        cloud_endpoint_https=cloud_https,
    )

    used_route = decision.provider_route
    model_used = ollama_model
    raw_resp: dict[str, Any]

    if used_route == AiProviderRoute.CLOUD_OPENAI_COMPAT:
        model_used = cloud_model
        try:
            adapter = CloudProviderAdapter(cloud_endpoint, cloud_api_key, cloud_model)
            raw_resp = await adapter.ask(request.question, bounded_context_text, mode=mode_val)
        except Exception:
            used_route = AiProviderRoute.LOCAL_EXTRACTIVE
            model_used = "extractive-fallback-v1"
            raw_resp = build_extractive_response(request.question, context, mode=mode_val)
    elif used_route == AiProviderRoute.LOCAL_OLLAMA:
        try:
            raw_resp = await query_ollama(
                base_url=ollama_url,
                model=ollama_model,
                question=request.question,
                context=context,
                mode=mode_val,
                num_ctx=ollama_num_ctx,
            )
        except Exception:
            used_route = AiProviderRoute.LOCAL_EXTRACTIVE
            model_used = "extractive-fallback-v1"
            raw_resp = build_extractive_response(request.question, context, mode=mode_val)
    else:
        model_used = "extractive-fallback-v1"
        raw_resp = build_extractive_response(request.question, context, mode=mode_val)

    citations = validate_citations(raw_resp, context)
    conv_id = request.conversation_id or str(uuid.uuid4())
    now = datetime.now(timezone.utc)

    existing_conv = conn.execute(
        "SELECT id FROM ai_conversations WHERE id = ? AND engagement_id = ?",
        (conv_id, request.engagement_id),
    ).fetchone()
    if not existing_conv:
        conn.execute(
            """
            INSERT INTO ai_conversations (id, engagement_id, title, provider_route, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (conv_id, request.engagement_id, request.question[:80], used_route.value, now.isoformat()),
        )

    user_msg_id = str(uuid.uuid4())
    conn.execute(
        """
        INSERT INTO ai_messages (
            id, conversation_id, role, content, structured_json,
            source_references_json, model_metadata_json, sensitivity_decision, created_at
        )
        VALUES (?, ?, 'user', ?, NULL, '[]', '{}', ?, ?)
        """,
        (user_msg_id, conv_id, redact_text(request.question).text, sensitivity.value, now.isoformat()),
    )

    raw_unc = str(raw_resp.get("uncertainty", "insufficient_information")).strip().lower()
    try:
        uncertainty = AiUncertaintyLevel(raw_unc)
    except ValueError:
        uncertainty = (
            AiUncertaintyLevel.POSSIBLE_HYPOTHESIS
            if citations
            else AiUncertaintyLevel.INSUFFICIENT_INFORMATION
        )

    msg_id = str(uuid.uuid4())
    structured = AiStructuredResponse(
        conversation_id=conv_id,
        message_id=msg_id,
        mode=request.mode,
        uncertainty=uncertainty,
        provider_route=used_route,
        model_name=model_used,
        sensitivity=sensitivity,
        cloud_used=(used_route == AiProviderRoute.CLOUD_OPENAI_COMPAT),
        answer=str(raw_resp.get("answer", "")),
        recorded_evidence=[str(x) for x in raw_resp.get("recorded_evidence", [])],
        interpretation=str(raw_resp.get("interpretation", "")),
        unknowns=[str(x) for x in raw_resp.get("unknowns", [])],
        suggested_followup=[str(x) for x in raw_resp.get("suggested_followup", [])],
        citations=citations,
        sanitized_context_preview=bounded_context_text,
    )

    conn.execute(
        """
        INSERT INTO ai_messages (
            id, conversation_id, role, content, structured_json,
            source_references_json, model_metadata_json, sensitivity_decision, created_at
        )
        VALUES (?, ?, 'assistant', ?, ?, ?, ?, ?, ?)
        """,
        (
            msg_id,
            conv_id,
            structured.answer,
            structured.model_dump_json(),
            json.dumps([c.model_dump(mode="json") for c in citations]),
            json.dumps({"provider_route": used_route.value, "model": model_used, "reason": decision.reason}),
            sensitivity.value,
            now.isoformat(),
        ),
    )

    record_audit_event(
        conn,
        actor=actor,
        action="ai.ask",
        object_type="ai_message",
        object_id=msg_id,
        engagement_id=request.engagement_id,
        metadata={
            "provider_route": used_route.value,
            "sensitivity": sensitivity.value,
            "cloud_used": structured.cloud_used,
            "citations_count": len(citations),
        },
    )
    return structured
