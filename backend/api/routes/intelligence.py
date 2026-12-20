from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel

from backend.api.backup import create_backup_archive, restore_backup_archive
from backend.api.deps import AppContainer, get_container, verify_local_api_access
from backend.core.activities import service as act_svc
from backend.core.engagements import service as eng_svc
from backend.database.migrator import get_applied_migrations
from backend.database.repositories.fts import EntityType, search_fts
from backend.intelligence.local_ai.ollama_client import check_ollama_health
from backend.intelligence.retrieval.service import retrieve_engagement_context
from backend.intelligence.routing.policy import classify_sensitivity, decide_provider_route
from backend.intelligence.validation.service import ask_assistant
from backend.security.audit.service import list_audit_events, record_audit_event
from backend.security.authentication.service import generate_token, hash_token, verify_device_token
from backend.security.redaction.service import redact_arguments, redact_text
from shared.event_contracts import (
    CollectorDevice,
    CollectorIngestAck,
    CollectorPairRequest,
    CollectorPairResponse,
    EventEnvelope,
)
from shared.schemas import (
    ActivityCreate,
    ActivityType,
    AiAskRequest,
    AiStructuredResponse,
    AuditEvent,
    RetentionMode,
    SearchResponse,
)

MAX_COLLECTOR_EVENT_BYTES = 1024 * 1024  # 1 MiB
REPLAY_MAX_PAST = timedelta(hours=24)
REPLAY_MAX_FUTURE = timedelta(minutes=5)

router = APIRouter(prefix="/api/v1", tags=["intelligence-and-system"])


# --- Full-Text Search ---


@router.get("/search", response_model=SearchResponse, dependencies=[Depends(verify_local_api_access)])
def search_endpoint(
    q: str = Query(min_length=1, max_length=300),
    engagement_id: str | None = None,
    entity_type: EntityType | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    container: AppContainer = Depends(get_container),
) -> SearchResponse:
    with container.db.session() as conn:
        return search_fts(
            conn,
            query=q,
            engagement_id=engagement_id,
            entity_type=entity_type,
            limit=limit,
            offset=offset,
        )


# --- AI Assistant ---


@router.post("/ai/preview", dependencies=[Depends(verify_local_api_access)])
async def ai_preview_endpoint(
    payload: AiAskRequest,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    """Show the tester sensitivity classification, routing decision, and sanitized context before sending."""
    with container.db.session() as conn:
        eng = eng_svc.get_engagement(conn, payload.engagement_id)
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        ctx = retrieve_engagement_context(conn, payload.engagement_id, payload.question, mode=payload.mode.value)
        bounded_context_text = redact_text(ctx.render_bounded_prompt_context(max_chars=8000)).text
        has_sensitive = any(r.entity_type in ("finding", "evidence", "asset") for r in ctx.records)
        sensitivity = classify_sensitivity(
            payload.question,
            bounded_context_text,
            has_sensitive_entities=has_sensitive,
        )
        settings_dict = container.get_runtime_settings(conn)
        cloud_endpoint = str(settings_dict.get("cloud_endpoint_url", "") or "").strip()
        ollama_ok, models = await check_ollama_health(settings_dict["ollama_url"])
        decision = decide_provider_route(
            sensitivity=sensitivity,
            global_cloud_enabled=bool(settings_dict.get("cloud_ai_enabled", False)),
            engagement_cloud_opt_in=eng.ai_cloud_opt_in,
            request_allow_cloud=payload.allow_cloud,
            ollama_available=ollama_ok,
            cloud_configured=bool(cloud_endpoint and settings_dict.get("cloud_api_key")),
            cloud_endpoint_https=cloud_endpoint.lower().startswith("https://"),
        )
        return {
            "sensitivity": decision.sensitivity.value,
            "provider_route": decision.provider_route.value,
            "cloud_allowed": decision.cloud_allowed,
            "reason": decision.reason,
            "ollama_available": ollama_ok,
            "ollama_models": models,
            "records_included": len(ctx.records),
            "records_excluded_by_user": ctx.excluded_count,
            "sanitized_preview": bounded_context_text,
        }


@router.post("/ai/ask", response_model=AiStructuredResponse, dependencies=[Depends(verify_local_api_access)])
async def ai_ask_endpoint(
    payload: AiAskRequest,
    container: AppContainer = Depends(get_container),
) -> AiStructuredResponse:
    with container.db.transaction() as conn:
        settings_dict = container.get_runtime_settings(conn)
        try:
            return await ask_assistant(conn, payload, settings_dict=settings_dict)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/ai/conversations", dependencies=[Depends(verify_local_api_access)])
def list_conversations_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        convs = conn.execute(
            "SELECT * FROM ai_conversations WHERE engagement_id = ? ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()
        results: list[dict[str, Any]] = []
        for c in convs:
            msgs = conn.execute(
                "SELECT id, role, content, structured_json, sensitivity_decision, created_at FROM ai_messages WHERE conversation_id = ? ORDER BY created_at ASC",
                (c["id"],),
            ).fetchall()
            results.append(
                {
                    "id": c["id"],
                    "engagement_id": c["engagement_id"],
                    "title": c["title"],
                    "provider_route": c["provider_route"],
                    "created_at": c["created_at"],
                    "messages": [
                        {
                            "id": m["id"],
                            "role": m["role"],
                            "content": m["content"],
                            "structured": json.loads(m["structured_json"]) if m["structured_json"] else None,
                            "sensitivity_decision": m["sensitivity_decision"],
                            "created_at": m["created_at"],
                        }
                        for m in msgs
                    ],
                }
            )
        return results


# --- Collector Pairing & Authenticated Ingestion ---


@router.post("/collector/pair", response_model=CollectorPairResponse, status_code=201, dependencies=[Depends(verify_local_api_access)])
def pair_collector_endpoint(
    payload: CollectorPairRequest,
    container: AppContainer = Depends(get_container),
) -> CollectorPairResponse:
    device_id = str(uuid.uuid4())
    token = generate_token("pmc")
    now = datetime.now(timezone.utc)
    with container.db.transaction() as conn:
        for eng_id in payload.allowed_engagement_ids:
            if eng_id != "*" and not eng_svc.get_engagement(conn, eng_id):
                raise HTTPException(status_code=404, detail=f"Engagement '{eng_id}' not found.")
        conn.execute(
            """
            INSERT INTO paired_devices (
                id, device_name, platform, collector_version, token_hash,
                allowed_engagement_ids_json, revoked, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                device_id,
                payload.device_name,
                payload.platform,
                payload.collector_version,
                hash_token(token),
                json.dumps(payload.allowed_engagement_ids),
                now.isoformat(),
            ),
        )
        record_audit_event(
            conn,
            actor="user",
            action="collector.pair",
            object_type="collector_device",
            object_id=device_id,
            metadata={
                "device_name": payload.device_name,
                "platform": payload.platform,
                "allowed_engagement_ids": payload.allowed_engagement_ids,
            },
        )
    return CollectorPairResponse(
        device_id=device_id,
        device_name=payload.device_name,
        device_token=token,
        allowed_engagement_ids=payload.allowed_engagement_ids,
        created_at=now,
    )


@router.get("/collector/devices", response_model=list[CollectorDevice], dependencies=[Depends(verify_local_api_access)])
def list_devices_endpoint(container: AppContainer = Depends(get_container)) -> list[CollectorDevice]:
    with container.db.session() as conn:
        rows = conn.execute("SELECT * FROM paired_devices ORDER BY created_at DESC").fetchall()
        return [
            CollectorDevice(
                id=r["id"],
                device_name=r["device_name"],
                platform=r["platform"],
                collector_version=r["collector_version"],
                allowed_engagement_ids=json.loads(r["allowed_engagement_ids_json"] or "[]"),
                revoked=bool(r["revoked"]),
                last_seen_at=datetime.fromisoformat(r["last_seen_at"]) if r["last_seen_at"] else None,
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]


@router.post("/collector/devices/{device_id}/revoke", dependencies=[Depends(verify_local_api_access)])
def revoke_device_endpoint(device_id: str, container: AppContainer = Depends(get_container)) -> dict[str, bool]:
    with container.db.transaction() as conn:
        row = conn.execute("SELECT id FROM paired_devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found.")
        conn.execute("UPDATE paired_devices SET revoked = 1 WHERE id = ?", (device_id,))
        record_audit_event(
            conn,
            actor="user",
            action="collector.revoke",
            object_type="collector_device",
            object_id=device_id,
        )
        return {"revoked": True}


@router.delete("/collector/devices/{device_id}", dependencies=[Depends(verify_local_api_access)])
def delete_revoked_device_endpoint(device_id: str, container: AppContainer = Depends(get_container)) -> dict[str, bool]:
    with container.db.transaction() as conn:
        row = conn.execute("SELECT revoked FROM paired_devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found.")
        if int(row["revoked"]) == 0:
            raise HTTPException(status_code=400, detail="Revoke a paired device before removing it.")
        conn.execute("DELETE FROM paired_devices WHERE id = ?", (device_id,))
        record_audit_event(
            conn,
            actor="user",
            action="collector.delete",
            object_type="collector_device",
            object_id=device_id,
        )
        return {"deleted": True}


@router.post("/collector/devices/{device_id}/rotate", response_model=CollectorPairResponse, dependencies=[Depends(verify_local_api_access)])
def rotate_device_token_endpoint(
    device_id: str, container: AppContainer = Depends(get_container)
) -> CollectorPairResponse:
    token = generate_token("pmc")
    now = datetime.now(timezone.utc)
    with container.db.transaction() as conn:
        row = conn.execute("SELECT * FROM paired_devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Device not found.")
        conn.execute(
            "UPDATE paired_devices SET token_hash = ?, revoked = 0 WHERE id = ?",
            (hash_token(token), device_id),
        )
        record_audit_event(
            conn,
            actor="user",
            action="collector.rotate_token",
            object_type="collector_device",
            object_id=device_id,
        )
        return CollectorPairResponse(
            device_id=device_id,
            device_name=row["device_name"],
            device_token=token,
            allowed_engagement_ids=json.loads(row["allowed_engagement_ids_json"] or "[]"),
            created_at=now,
        )


@router.post("/collector/events", response_model=CollectorIngestAck)
async def ingest_collector_event_endpoint(
    request: Request,
    x_device_id: str = Header(...),
    authorization: str = Header(...),
    container: AppContainer = Depends(get_container),
) -> CollectorIngestAck:
    # Unauthenticated bucket keyed by peer IP first so unauthenticated random X-Device-Id headers cannot allocate buckets
    client_ip = request.client.host if request.client else "unknown"
    if not container.unauth_limiter.allow(client_ip):
        raise HTTPException(status_code=429, detail="Too many requests.")

    raw_body = await request.body()
    if len(raw_body) > MAX_COLLECTOR_EVENT_BYTES:
        raise HTTPException(status_code=413, detail="Collector event exceeds size limit.")

    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer device token.")
    token = authorization[len("Bearer ") :].strip()

    try:
        envelope = EventEnvelope.model_validate_json(raw_body)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid event envelope: {exc}") from exc

    if envelope.device_id and envelope.device_id != x_device_id:
        raise HTTPException(status_code=403, detail="Envelope device_id does not match authenticated header.")

    now = datetime.now(timezone.utc)
    occurred = envelope.occurred_at if envelope.occurred_at.tzinfo else envelope.occurred_at.replace(tzinfo=timezone.utc)
    if occurred > now + REPLAY_MAX_FUTURE or occurred < now - REPLAY_MAX_PAST:
        raise HTTPException(status_code=400, detail="Event timestamp outside replay protection window.")

    with container.db.transaction() as conn:
        is_valid, allowed_engagements = verify_device_token(conn, x_device_id, token)
        if not is_valid:
            record_audit_event(
                conn,
                actor=f"collector:{x_device_id}",
                action="collector.ingest",
                object_type="event",
                object_id=envelope.event_id,
                engagement_id=envelope.engagement_id,
                outcome="denied",
                metadata={"reason": "invalid_or_revoked_device_token"},
            )
            raise HTTPException(status_code=401, detail="Invalid or revoked collector credential.")

        # Apply authenticated per-device rate limit ONLY after device verification
        if not container.collector_limiter.allow(x_device_id):
            raise HTTPException(status_code=429, detail="Collector rate limit exceeded.")

        # Enforce engagement binding isolation
        if "*" not in allowed_engagements and envelope.engagement_id not in allowed_engagements:
            record_audit_event(
                conn,
                actor=f"collector:{x_device_id}",
                action="collector.ingest",
                object_type="event",
                object_id=envelope.event_id,
                engagement_id=envelope.engagement_id,
                outcome="denied",
                metadata={"reason": "engagement_not_authorized_for_device"},
            )
            raise HTTPException(status_code=403, detail="Paired collector is not authorized for this engagement.")

        if not eng_svc.get_engagement(conn, envelope.engagement_id):
            raise HTTPException(status_code=404, detail="Target engagement not found.")

        # Idempotency check
        dup = conn.execute(
            "SELECT activity_id FROM collector_idempotency WHERE device_id = ? AND event_id = ?",
            (x_device_id, envelope.event_id),
        ).fetchone()
        if dup:
            act = act_svc.get_activity(conn, envelope.engagement_id, dup["activity_id"])
            return CollectorIngestAck(
                event_id=envelope.event_id,
                activity_id=dup["activity_id"],
                deduplicated=True,
                scope_decision=act.scope_decision.value if act else "unknown",
                redacted_fields=0,
            )

        program = str(envelope.payload.get("program", envelope.source))
        raw_args = envelope.payload.get("arguments_redacted") or envelope.payload.get("arguments") or []
        args_list = [str(a) for a in raw_args] if isinstance(raw_args, list) else [str(raw_args)]
        safe_args, arg_hits = redact_arguments(args_list)
        cmd_line = f"{program} {' '.join(safe_args)}".strip()

        output_excerpt = envelope.payload.get("output_excerpt")
        out_res = redact_text(str(output_excerpt)) if output_excerpt else None

        exit_code_raw = envelope.payload.get("exit_code")
        exit_code = int(exit_code_raw) if isinstance(exit_code_raw, int) else None

        act_type = ActivityType.COMMAND_EXECUTION
        if envelope.event_type == "network_scan":
            act_type = ActivityType.NETWORK_SCAN

        act = act_svc.create_activity(
            conn,
            envelope.engagement_id,
            ActivityCreate(
                activity_type=act_type,
                title=f"{program} ({envelope.event_type})",
                source_tool=program,
                target=envelope.target,
                command_raw=cmd_line,
                output_raw=out_res.text if out_res else None,
                retention_mode=RetentionMode.REDACTED,
                exit_code=exit_code,
                started_at=envelope.occurred_at,
                ended_at=envelope.occurred_at,
                notes=f"Captured by collector device {x_device_id[:8]}",
            ),
            provenance={
                "capture_method": envelope.provenance.capture_method,
                "collector_version": envelope.provenance.collector_version,
                "device_id": x_device_id,
                "event_id": envelope.event_id,
            },
            actor=f"collector:{x_device_id}",
        )

        conn.execute(
            """
            INSERT INTO collector_idempotency (event_id, device_id, engagement_id, activity_id, received_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                envelope.event_id,
                x_device_id,
                envelope.engagement_id,
                act.id,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        return CollectorIngestAck(
            event_id=envelope.event_id,
            activity_id=act.id,
            deduplicated=False,
            scope_decision=act.scope_decision.value,
            redacted_fields=arg_hits + (out_res.redacted_count if out_res else 0),
        )


# --- Settings, Integrations, Audit, Backup/Restore, Diagnostics ---


class SettingsUpdateBody(BaseModel):
    ollama_url: str | None = None
    ollama_model: str | None = None
    cloud_ai_enabled: bool | None = None
    cloud_endpoint_url: str | None = None
    cloud_model: str | None = None
    cloud_api_key: str | None = None
    auto_redact_on_import: bool | None = None


@router.get("/settings", dependencies=[Depends(verify_local_api_access)])
def get_settings_endpoint(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    with container.db.session() as conn:
        cfg = container.get_runtime_settings(conn)
        # Never return raw cloud API key in settings response
        has_key = bool(cfg.get("cloud_api_key"))
        safe_cfg = {k: v for k, v in cfg.items() if k != "cloud_api_key"}
        safe_cfg["cloud_api_key_configured"] = has_key
        return safe_cfg


@router.patch("/settings", dependencies=[Depends(verify_local_api_access)])
def update_settings_endpoint(
    payload: SettingsUpdateBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    updates = payload.model_dump(exclude_unset=True)
    with container.db.transaction() as conn:
        try:
            cfg = container.update_runtime_settings(conn, updates)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        record_audit_event(
            conn,
            actor="user",
            action="settings.update",
            object_type="settings",
            metadata={"updated_keys": sorted(updates.keys())},
        )
        has_key = bool(cfg.get("cloud_api_key"))
        safe_cfg = {k: v for k, v in cfg.items() if k != "cloud_api_key"}
        safe_cfg["cloud_api_key_configured"] = has_key
        return safe_cfg


@router.get("/integrations", dependencies=[Depends(verify_local_api_access)])
def list_integrations_endpoint(container: AppContainer = Depends(get_container)) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        rows = conn.execute("SELECT * FROM integrations ORDER BY connector_type ASC").fetchall()
        return [
            {
                "id": r["id"],
                "connector_type": r["connector_type"],
                "config": json.loads(r["config_json"] or "{}"),
                "enabled": bool(r["enabled"]),
                "last_sync_at": r["last_sync_at"],
                "health_status": r["health_status"],
            }
            for r in rows
        ]


@router.get("/audit", response_model=list[AuditEvent], dependencies=[Depends(verify_local_api_access)])
def list_audit_endpoint(
    engagement_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    container: AppContainer = Depends(get_container),
) -> list[AuditEvent]:
    with container.db.session() as conn:
        return list_audit_events(conn, engagement_id=engagement_id, limit=limit, offset=offset)


@router.get("/backup/export", dependencies=[Depends(verify_local_api_access)])
def export_backup_endpoint(container: AppContainer = Depends(get_container)) -> Response:
    archive_bytes = create_backup_archive(container.db, container.settings.vault_dir)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Response(
        content=archive_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="pentest-memory-backup-{stamp}.zip"'},
    )


@router.post("/backup/restore", dependencies=[Depends(verify_local_api_access)])
async def restore_backup_endpoint(
    file: UploadFile = File(...),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    raw = await file.read()
    try:
        res = restore_backup_archive(container.db, container.settings.vault_dir, raw)
        return {"restored": True, **res}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Backup restore failed: {exc}") from exc


@router.get("/diagnostics", dependencies=[Depends(verify_local_api_access)])
async def diagnostics_endpoint(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    with container.db.session() as conn:
        migrations = get_applied_migrations(conn)
        settings_dict = container.get_runtime_settings(conn)
        eng_count = conn.execute("SELECT COUNT(*) AS c FROM engagements WHERE is_deleted = 0").fetchone()["c"]
        active_devices = conn.execute("SELECT COUNT(*) AS c FROM paired_devices WHERE revoked = 0").fetchone()["c"]
        last_import = conn.execute(
            "SELECT filename, source_tool, created_at FROM imports ORDER BY created_at DESC LIMIT 1"
        ).fetchone()

    ollama_ok, ollama_models = await check_ollama_health(settings_dict["ollama_url"])
    db_bytes = container.settings.db_path.stat().st_size if container.settings.db_path.exists() else 0
    vault_bytes = sum(
        p.stat().st_size for p in container.settings.vault_dir.rglob("*") if p.is_file()
    ) if container.settings.vault_dir.exists() else 0

    return {
        "app_version": container.settings.app_version,
        "database_healthy": True,
        "applied_migrations": migrations,
        "storage": {
            "database_bytes": db_bytes,
            "vault_bytes": vault_bytes,
        },
        "engagements_count": eng_count,
        "active_collectors": active_devices,
        "last_import": dict(last_import) if last_import else None,
        "ai": {
            "ollama_available": ollama_ok,
            "ollama_models": ollama_models,
            "cloud_ai_enabled": bool(settings_dict.get("cloud_ai_enabled", False)),
        },
    }
