from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

from backend.api.deps import AppContainer, get_container, verify_local_api_access
from backend.core.activities import service as act_svc
from backend.core.assets import service as asset_svc
from backend.core.engagements import service as eng_svc
from backend.core.evidence import service as ev_svc
from backend.core.findings import service as find_svc
from backend.integrations.burp.adapter import BurpExportAdapter
from backend.integrations.nmap.adapter import NmapXmlAdapter
from backend.integrations.windows.adapter import WindowsReconAdapter
from shared.schemas import (
    Activity,
    ActivityCreate,
    ActivityUpdate,
    Asset,
    AssetCreate,
    AssetRelationship,
    AssetRelationshipCreate,
    Evidence,
    EvidenceType,
    EvidenceVerification,
    Finding,
    FindingCreate,
    FindingUpdate,
    NoteTask,
    NoteTaskCreate,
    NoteTaskUpdate,
)

router = APIRouter(
    prefix="/api/v1/engagements/{engagement_id}",
    tags=["workspace"],
    dependencies=[Depends(verify_local_api_access)],
)


def _require_engagement(conn: Any, engagement_id: str) -> None:
    if not eng_svc.get_engagement(conn, engagement_id):
        raise HTTPException(status_code=404, detail="Engagement not found.")


# --- Activities & Timeline ---


@router.get("/activities")
def list_activities_endpoint(
    engagement_id: str,
    activity_type: str | None = None,
    source_tool: str | None = None,
    target_contains: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        items, total = act_svc.list_activities(
            conn,
            engagement_id,
            activity_type=activity_type,
            source_tool=source_tool,
            target_contains=target_contains,
            limit=limit,
            offset=offset,
        )
        return {"total": total, "items": [i.model_dump(mode="json") for i in items]}


@router.post("/activities", response_model=Activity, status_code=201)
def create_activity_endpoint(
    engagement_id: str,
    payload: ActivityCreate,
    container: AppContainer = Depends(get_container),
) -> Activity:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        return act_svc.create_activity(conn, engagement_id, payload)


@router.get("/activities/{activity_id}", response_model=Activity)
def get_activity_endpoint(
    engagement_id: str,
    activity_id: str,
    container: AppContainer = Depends(get_container),
) -> Activity:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        act = act_svc.get_activity(conn, engagement_id, activity_id)
        if not act:
            raise HTTPException(status_code=404, detail="Activity not found.")
        return act


@router.patch("/activities/{activity_id}", response_model=Activity)
def update_activity_endpoint(
    engagement_id: str,
    activity_id: str,
    payload: ActivityUpdate,
    container: AppContainer = Depends(get_container),
) -> Activity:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        act = act_svc.update_activity(conn, engagement_id, activity_id, payload)
        if not act:
            raise HTTPException(status_code=404, detail="Activity not found.")
        return act


@router.delete("/activities/{activity_id}")
def delete_activity_endpoint(
    engagement_id: str,
    activity_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, bool]:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        if not act_svc.delete_activity(conn, engagement_id, activity_id):
            raise HTTPException(status_code=404, detail="Activity not found.")
        return {"deleted": True}


@router.get("/timeline")
def timeline_endpoint(
    engagement_id: str,
    limit: int = Query(default=60, ge=1, le=200),
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    """Unified chronological timeline across activities, findings, assets, and notes."""
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        events: list[dict[str, Any]] = []
        for r in conn.execute(
            "SELECT id, activity_type, title, source_tool, target, scope_decision, created_at FROM activities WHERE engagement_id = ? AND is_deleted = 0 ORDER BY created_at DESC LIMIT ?",
            (engagement_id, limit),
        ).fetchall():
            events.append(
                {
                    "kind": "activity",
                    "id": r["id"],
                    "title": r["title"],
                    "subtitle": f"{r['activity_type']} · {r['source_tool'] or 'manual'}",
                    "target": r["target"],
                    "status": r["scope_decision"],
                    "timestamp": r["created_at"],
                }
            )
        for r in conn.execute(
            "SELECT id, title, severity, validation_status, status, created_at FROM findings WHERE engagement_id = ? AND is_deleted = 0 ORDER BY created_at DESC LIMIT ?",
            (engagement_id, limit),
        ).fetchall():
            events.append(
                {
                    "kind": "finding",
                    "id": r["id"],
                    "title": r["title"],
                    "subtitle": f"{r['severity']} · {r['validation_status']}",
                    "target": None,
                    "status": r["status"],
                    "timestamp": r["created_at"],
                }
            )
        for r in conn.execute(
            "SELECT id, item_type, title, status, created_at FROM notes_tasks WHERE engagement_id = ? AND is_deleted = 0 ORDER BY created_at DESC LIMIT ?",
            (engagement_id, limit),
        ).fetchall():
            events.append(
                {
                    "kind": r["item_type"],
                    "id": r["id"],
                    "title": r["title"],
                    "subtitle": r["item_type"],
                    "target": None,
                    "status": r["status"],
                    "timestamp": r["created_at"],
                }
            )
        events.sort(key=lambda x: x["timestamp"], reverse=True)
        return events[:limit]


# --- Notes & Tasks ---


@router.get("/notes", response_model=list[NoteTask])
def list_notes_endpoint(
    engagement_id: str,
    item_type: str | None = None,
    status: str | None = None,
    container: AppContainer = Depends(get_container),
) -> list[NoteTask]:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        return act_svc.list_notes_tasks(conn, engagement_id, item_type=item_type, status=status)


@router.post("/notes", response_model=NoteTask, status_code=201)
def create_note_endpoint(
    engagement_id: str,
    payload: NoteTaskCreate,
    container: AppContainer = Depends(get_container),
) -> NoteTask:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        return act_svc.create_note_task(conn, engagement_id, payload)


@router.patch("/notes/{note_id}", response_model=NoteTask)
def update_note_endpoint(
    engagement_id: str,
    note_id: str,
    payload: NoteTaskUpdate,
    container: AppContainer = Depends(get_container),
) -> NoteTask:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        nt = act_svc.update_note_task(conn, engagement_id, note_id, payload)
        if not nt:
            raise HTTPException(status_code=404, detail="Note or task not found.")
        return nt


# --- Nmap Imports ---


@router.post("/imports/nmap/preview")
async def preview_nmap_endpoint(
    engagement_id: str,
    file: UploadFile = File(...),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    raw = await file.read()
    adapter = NmapXmlAdapter()
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        try:
            return adapter.preview(conn, engagement_id, raw, file.filename or "nmap.xml")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/imports/nmap/commit")
async def commit_nmap_endpoint(
    engagement_id: str,
    file: UploadFile = File(...),
    skip_excluded: bool = Form(default=True),
    retain_raw_evidence: bool = Form(default=True),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    raw = await file.read()
    adapter = NmapXmlAdapter()
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        try:
            return adapter.commit(
                conn,
                container.vault,
                engagement_id,
                raw,
                file.filename or "nmap.xml",
                skip_excluded=skip_excluded,
                retain_raw_evidence=retain_raw_evidence,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/imports/windows/preview")
async def preview_windows_endpoint(
    engagement_id: str,
    file: UploadFile = File(...),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    raw = await file.read()
    adapter = WindowsReconAdapter()
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        try:
            return adapter.preview(conn, engagement_id, raw, file.filename or "windows-recon.json")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/imports/windows/commit")
async def commit_windows_endpoint(
    engagement_id: str,
    file: UploadFile = File(...),
    skip_excluded: bool = Form(default=True),
    retain_raw_evidence: bool = Form(default=True),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    raw = await file.read()
    adapter = WindowsReconAdapter()
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        try:
            return adapter.commit(
                conn,
                container.vault,
                engagement_id,
                raw,
                file.filename or "windows-recon.json",
                skip_excluded=skip_excluded,
                retain_raw_evidence=retain_raw_evidence,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/imports/burp/preview")
async def preview_burp_endpoint(
    engagement_id: str,
    file: UploadFile = File(...),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    raw = await file.read()
    adapter = BurpExportAdapter()
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        try:
            return adapter.preview(conn, engagement_id, raw, file.filename or "burp-export.xml")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/imports/burp/commit")
async def commit_burp_endpoint(
    engagement_id: str,
    file: UploadFile = File(...),
    skip_excluded: bool = Form(default=True),
    import_issues_as_unverified: bool = Form(default=True),
    retain_raw_evidence: bool = Form(default=True),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    raw = await file.read()
    adapter = BurpExportAdapter()
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        try:
            return adapter.commit(
                conn,
                container.vault,
                engagement_id,
                raw,
                file.filename or "burp-export.xml",
                skip_excluded=skip_excluded,
                import_issues_as_unverified=import_issues_as_unverified,
                retain_raw_evidence=retain_raw_evidence,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/imports")
def list_imports_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        rows = conn.execute(
            "SELECT id, source_tool, filename, source_sha256, parser_version, status, summary_json, created_at FROM imports WHERE engagement_id = ? ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "source_tool": r["source_tool"],
                "filename": r["filename"],
                "source_sha256": r["source_sha256"],
                "parser_version": r["parser_version"],
                "status": r["status"],
                "summary": json.loads(r["summary_json"] or "{}"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]


# --- Assets & Relationships ---


@router.get("/assets")
def list_assets_endpoint(
    engagement_id: str,
    asset_type: str | None = None,
    q: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        items, total = asset_svc.list_assets(
            conn, engagement_id, asset_type=asset_type, query=q, limit=limit, offset=offset
        )
        return {"total": total, "items": [a.model_dump(mode="json") for a in items]}


@router.post("/assets", response_model=Asset, status_code=201)
def create_asset_endpoint(
    engagement_id: str,
    payload: AssetCreate,
    container: AppContainer = Depends(get_container),
) -> Asset:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        asset, _ = asset_svc.upsert_asset(conn, engagement_id, payload)
        return asset


@router.get("/assets/relationships")
def list_relationships_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        return asset_svc.list_engagement_relationships(conn, engagement_id)


@router.post("/assets/relationships", response_model=AssetRelationship, status_code=201)
def create_relationship_endpoint(
    engagement_id: str,
    payload: AssetRelationshipCreate,
    container: AppContainer = Depends(get_container),
) -> AssetRelationship:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        return asset_svc.create_relationship(conn, engagement_id, payload)


@router.get("/assets/{asset_id}")
def get_asset_detail_endpoint(
    engagement_id: str,
    asset_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        detail = asset_svc.get_asset_detail(conn, engagement_id, asset_id)
        if not detail:
            raise HTTPException(status_code=404, detail="Asset not found.")
        return detail


# --- Findings ---


@router.get("/findings", response_model=list[Finding])
def list_findings_endpoint(
    engagement_id: str,
    severity: str | None = None,
    validation_status: str | None = None,
    status: str | None = None,
    container: AppContainer = Depends(get_container),
) -> list[Finding]:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        return find_svc.list_findings(
            conn,
            engagement_id,
            severity=severity,
            validation_status=validation_status,
            status=status,
        )


@router.post("/findings", response_model=Finding, status_code=201)
def create_finding_endpoint(
    engagement_id: str,
    payload: FindingCreate,
    container: AppContainer = Depends(get_container),
) -> Finding:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        return find_svc.create_finding(conn, engagement_id, payload)


@router.get("/findings/{finding_id}", response_model=Finding)
def get_finding_endpoint(
    engagement_id: str,
    finding_id: str,
    container: AppContainer = Depends(get_container),
) -> Finding:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        f = find_svc.get_finding(conn, engagement_id, finding_id)
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found.")
        return f


@router.patch("/findings/{finding_id}", response_model=Finding)
def update_finding_endpoint(
    engagement_id: str,
    finding_id: str,
    payload: FindingUpdate,
    container: AppContainer = Depends(get_container),
) -> Finding:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        f = find_svc.update_finding(conn, engagement_id, finding_id, payload)
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found.")
        return f


@router.delete("/findings/{finding_id}")
def delete_finding_endpoint(
    engagement_id: str,
    finding_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, bool]:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        if not find_svc.delete_finding(conn, engagement_id, finding_id):
            raise HTTPException(status_code=404, detail="Finding not found.")
        return {"deleted": True}


# --- Evidence Vault ---


@router.get("/evidence", response_model=list[Evidence])
def list_evidence_endpoint(
    engagement_id: str,
    finding_id: str | None = None,
    activity_id: str | None = None,
    container: AppContainer = Depends(get_container),
) -> list[Evidence]:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        return ev_svc.list_evidence(
            conn, engagement_id, finding_id=finding_id, activity_id=activity_id
        )


@router.post("/evidence", response_model=Evidence, status_code=201)
async def upload_evidence_endpoint(
    engagement_id: str,
    file: UploadFile = File(...),
    evidence_type: EvidenceType = Form(default=EvidenceType.ATTACHMENT),
    finding_id: str | None = Form(default=None),
    activity_id: str | None = Form(default=None),
    exclude_from_ai: bool = Form(default=False),
    auto_redact_derivative: bool = Form(default=True),
    container: AppContainer = Depends(get_container),
) -> Evidence:
    raw = await file.read()
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        try:
            return ev_svc.store_evidence(
                conn,
                container.vault,
                engagement_id=engagement_id,
                filename=file.filename or "evidence.bin",
                content_type=file.content_type or "application/octet-stream",
                data=raw,
                evidence_type=evidence_type,
                finding_id=finding_id or None,
                activity_id=activity_id or None,
                exclude_from_ai=exclude_from_ai,
                auto_redact_derivative=auto_redact_derivative,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/evidence/{evidence_id}/verify", response_model=EvidenceVerification)
def verify_evidence_endpoint(
    engagement_id: str,
    evidence_id: str,
    container: AppContainer = Depends(get_container),
) -> EvidenceVerification:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        res = ev_svc.verify_evidence_integrity(
            conn, container.vault, engagement_id, evidence_id
        )
        if not res:
            raise HTTPException(status_code=404, detail="Evidence not found.")
        return res


@router.get("/evidence/{evidence_id}/preview")
def preview_evidence_endpoint(
    engagement_id: str,
    evidence_id: str,
    prefer_redacted: bool = True,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        try:
            res = ev_svc.get_evidence_content(
                conn,
                container.vault,
                engagement_id,
                evidence_id,
                prefer_redacted=prefer_redacted,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not res:
            raise HTTPException(status_code=404, detail="Evidence not found.")
        ev, data, is_redacted = res
        is_text = b"\x00" not in data[:4096]
        text_preview = (
            data[:32768].decode("utf-8", errors="replace")
            if is_text
            else f"[Binary file: {ev.content_type}, {ev.size_bytes} bytes]"
        )
        return {
            "evidence": ev.model_dump(mode="json"),
            "is_redacted_derivative": is_redacted,
            "is_text": is_text,
            "preview_text": text_preview,
        }


class RedactBody(BaseModel):
    redacted_text: str = Field(min_length=1, max_length=500000)
    policy: str = Field(default="manual-user-redaction", max_length=100)


@router.post("/evidence/{evidence_id}/redact", response_model=Evidence)
def redact_evidence_endpoint(
    engagement_id: str,
    evidence_id: str,
    payload: RedactBody,
    container: AppContainer = Depends(get_container),
) -> Evidence:
    with container.db.transaction() as conn:
        _require_engagement(conn, engagement_id)
        ev = ev_svc.create_manual_redacted_derivative(
            conn,
            container.vault,
            engagement_id,
            evidence_id,
            payload.redacted_text,
            policy=payload.policy,
        )
        if not ev:
            raise HTTPException(status_code=404, detail="Evidence not found.")
        return ev


@router.get("/evidence/{evidence_id}/download")
def download_evidence_endpoint(
    engagement_id: str,
    evidence_id: str,
    redacted: bool = False,
    container: AppContainer = Depends(get_container),
) -> Response:
    with container.db.session() as conn:
        _require_engagement(conn, engagement_id)
        try:
            res = ev_svc.get_evidence_content(
                conn, container.vault, engagement_id, evidence_id, prefer_redacted=redacted
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not res:
            raise HTTPException(status_code=404, detail="Evidence not found.")
        ev, data, is_redacted = res
        dl_name = f"redacted_{ev.filename}" if is_redacted else ev.filename
        return Response(
            content=data,
            media_type="text/plain; charset=utf-8" if is_redacted else ev.content_type,
            headers={
                "Content-Disposition": f'attachment; filename="{dl_name}"',
                "X-Evidence-SHA256": ev.sha256,
            },
        )
