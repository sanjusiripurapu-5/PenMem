from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from backend.api.deps import AppContainer, get_container, verify_local_api_access
from backend.core.checklists import service as chk_svc
from backend.core.credentials import service as cred_svc
from backend.core.engagements import service as eng_svc
from backend.core.evidence import service as ev_svc
from backend.core.graph import service as graph_svc
from backend.core.intelligence_engine import service as intel_svc
from backend.core.reports import service as rep_svc
from backend.core.temporal import service as temp_svc
from backend.core.utilities import service as util_svc
from backend.integrations.nuclei.adapter import NucleiJsonlAdapter
from backend.integrations.owasp_zap.adapter import OwaspZapAdapter
from backend.integrations.projectdiscovery.adapter import ProjectDiscoveryAdapter
from backend.integrations.sarif.adapter import SarifAdapter
from backend.integrations.session_log.adapter import SessionLogAdapter
from backend.integrations.web_fuzz.adapter import WebFuzzJsonAdapter
from shared.schemas import FindingSeverity

router = APIRouter(prefix="/api/v1", tags=["v2-graph-and-intelligence"], dependencies=[Depends(verify_local_api_access)])


def _require_eng(conn: Any, engagement_id: str) -> None:
    if not eng_svc.get_engagement(conn, engagement_id):
        raise HTTPException(status_code=404, detail="Engagement not found.")


# --- Knowledge Graph & Live SSE ---


@router.get("/engagements/{engagement_id}/graph")
def get_graph_endpoint(
    engagement_id: str,
    center_key: str | None = None,
    depth: int = Query(default=2, ge=1, le=5),
    view: str = Query(default="all", pattern="^(all|infrastructure|evidence|attack_path)$"),
    node_types: str | None = None,
    validation_states: str | None = None,
    search: str | None = None,
    as_of: str | None = None,
    limit: int = Query(default=180, ge=10, le=500),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        nt_set = {x.strip() for x in node_types.split(",") if x.strip()} if node_types else None
        vs_set = {x.strip() for x in validation_states.split(",") if x.strip()} if validation_states else None
        return graph_svc.build_engagement_graph(
            conn,
            engagement_id,
            as_of=as_of,
            view=view,
            node_types=nt_set,
            validation_states=vs_set,
            search=search,
            center_key=center_key,
            depth=depth,
            limit=limit,
        )


@router.get("/engagements/{engagement_id}/graph/paths")
def graph_paths_endpoint(
    engagement_id: str,
    source_key: str,
    target_key: str,
    include_hypothetical: bool = True,
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return graph_svc.find_attack_paths(
            conn,
            engagement_id,
            source_key,
            target_key,
            include_hypothetical=include_hypothetical,
        )


class GraphEdgeBody(BaseModel):
    source_type: str
    source_id: str
    target_type: str
    target_id: str
    relationship_type: str
    validation_status: str = "confirmed"
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    rationale: str | None = None


@router.post("/engagements/{engagement_id}/graph/edges", status_code=201)
def add_graph_edge_endpoint(
    engagement_id: str,
    payload: GraphEdgeBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        try:
            return graph_svc.add_manual_edge(conn, engagement_id, **payload.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/engagements/{engagement_id}/events/poll")
def poll_graph_events_endpoint(
    engagement_id: str,
    since_seq: int = Query(default=0, ge=0),
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return graph_svc.list_graph_events_since(conn, engagement_id, since_seq=since_seq)


@router.get("/engagements/{engagement_id}/events/stream")
async def stream_graph_events_endpoint(
    request: Request,
    engagement_id: str,
    since_seq: int = Query(default=0, ge=0),
    last_event_id: str | None = Header(default=None),
    container: AppContainer = Depends(get_container),
) -> StreamingResponse:
    start_cursor = since_seq
    if last_event_id and last_event_id.isdigit():
        start_cursor = max(start_cursor, int(last_event_id))

    async def event_gen():
        cursor = start_cursor
        idle_ticks = 0
        while not await request.is_disconnected():
            with container.db.session() as conn:
                events = graph_svc.list_graph_events_since(conn, engagement_id, since_seq=cursor)
            if events:
                idle_ticks = 0
                for ev in events:
                    cursor = max(cursor, int(ev["seq"]))
                    # Emit standard unnamed SSE data frames so general onmessage handles all updates
                    yield f"id: {ev['seq']}\ndata: {json.dumps(ev)}\n\n"
            else:
                idle_ticks += 1
                if idle_ticks % 10 == 0:
                    yield ": keepalive\n\n"
            await asyncio.sleep(1.5)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --- Temporal Diff & Replay ---


@router.get("/engagements/{engagement_id}/temporal/diff")
def temporal_diff_endpoint(
    engagement_id: str,
    baseline_import_id: str | None = None,
    current_import_id: str | None = None,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        try:
            return temp_svc.diff_imports(
                conn,
                engagement_id,
                baseline_import_id=baseline_import_id,
                current_import_id=current_import_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/engagements/{engagement_id}/temporal/replay")
def temporal_replay_endpoint(
    engagement_id: str,
    as_of: str | None = None,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return temp_svc.get_engagement_replay(conn, engagement_id, as_of=as_of)


# --- Intelligence Engine, Correlations, Hypotheses & Retests ---


@router.get("/engagements/{engagement_id}/intelligence/summary")
def intelligence_summary_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return intel_svc.compute_investigation_intelligence(conn, engagement_id)


@router.post("/engagements/{engagement_id}/intelligence/correlations/generate")
def generate_correlations_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        created = intel_svc.generate_correlation_suggestions(conn, engagement_id)
        return {"generated": len(created), "items": created}


@router.get("/engagements/{engagement_id}/intelligence/correlations")
def list_correlations_endpoint(
    engagement_id: str,
    status: str | None = None,
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return intel_svc.list_correlation_suggestions(conn, engagement_id, status=status)


class CorrelationReviewBody(BaseModel):
    decision: str  # accepted | rejected
    reason: str = ""


@router.post("/engagements/{engagement_id}/intelligence/correlations/{suggestion_id}/review")
def review_correlation_endpoint(
    engagement_id: str,
    suggestion_id: str,
    payload: CorrelationReviewBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        try:
            res = intel_svc.review_correlation_suggestion(
                conn,
                engagement_id,
                suggestion_id,
                decision=payload.decision,
                reason=payload.reason,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not res:
            raise HTTPException(status_code=404, detail="Correlation suggestion not found.")
        return res


class HypothesisCreateBody(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    description: str = ""
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    linked_asset_id: str | None = None


@router.get("/engagements/{engagement_id}/hypotheses")
def list_hypotheses_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return intel_svc.list_hypotheses(conn, engagement_id)


@router.post("/engagements/{engagement_id}/hypotheses", status_code=201)
def create_hypothesis_endpoint(
    engagement_id: str,
    payload: HypothesisCreateBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        return intel_svc.create_hypothesis(conn, engagement_id, **payload.model_dump())


class HypothesisUpdateBody(BaseModel):
    status: str | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    description: str | None = None


@router.patch("/engagements/{engagement_id}/hypotheses/{hypothesis_id}")
def update_hypothesis_endpoint(
    engagement_id: str,
    hypothesis_id: str,
    payload: HypothesisUpdateBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        res = intel_svc.update_hypothesis(conn, engagement_id, hypothesis_id, **payload.model_dump())
        if not res:
            raise HTTPException(status_code=404, detail="Hypothesis not found.")
        return res


class HypothesisEvidenceBody(BaseModel):
    evidence_id: str | None = None
    activity_id: str | None = None
    relation: str = "supports"
    notes: str | None = None


@router.post("/engagements/{engagement_id}/hypotheses/{hypothesis_id}/evidence", status_code=201)
def attach_hypothesis_evidence_endpoint(
    engagement_id: str,
    hypothesis_id: str,
    payload: HypothesisEvidenceBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        try:
            return intel_svc.attach_hypothesis_evidence(conn, engagement_id, hypothesis_id, **payload.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


class PromoteBody(BaseModel):
    severity: FindingSeverity = FindingSeverity.MEDIUM


@router.post("/engagements/{engagement_id}/hypotheses/{hypothesis_id}/promote")
def promote_hypothesis_endpoint(
    engagement_id: str,
    hypothesis_id: str,
    payload: PromoteBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        try:
            return intel_svc.promote_hypothesis_to_finding(
                conn, engagement_id, hypothesis_id, severity=payload.severity
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


class RetestBody(BaseModel):
    result: str
    activity_id: str | None = None
    evidence_id: str | None = None
    notes: str | None = None


@router.get("/engagements/{engagement_id}/findings/{finding_id}/retests")
def list_retests_endpoint(
    engagement_id: str,
    finding_id: str,
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return intel_svc.list_retests(conn, engagement_id, finding_id)


@router.post("/engagements/{engagement_id}/findings/{finding_id}/retests", status_code=201)
def record_retest_endpoint(
    engagement_id: str,
    finding_id: str,
    payload: RetestBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        try:
            return intel_svc.record_retest(conn, engagement_id, finding_id, **payload.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- Encrypted Credentials Vault ---


class CredentialCreateBody(BaseModel):
    label: str = Field(min_length=1, max_length=200)
    username: str = ""
    credential_type: str = "password"
    secret_value: str = Field(min_length=1)
    asset_id: str | None = None
    source_activity_id: str | None = None
    notes: str | None = None
    exclude_from_ai: bool = True


@router.get("/engagements/{engagement_id}/credentials")
def list_credentials_endpoint(
    engagement_id: str, container: AppContainer = Depends(get_container)
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return cred_svc.list_credentials(conn, engagement_id)


@router.post("/engagements/{engagement_id}/credentials", status_code=201)
def create_credential_endpoint(
    engagement_id: str,
    payload: CredentialCreateBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        return cred_svc.create_credential(conn, container.vault, engagement_id, **payload.model_dump())


@router.post("/engagements/{engagement_id}/credentials/{cred_id}/reveal")
def reveal_credential_endpoint(
    engagement_id: str,
    cred_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        res = cred_svc.reveal_credential_secret(conn, container.vault, engagement_id, cred_id)
        if not res:
            raise HTTPException(status_code=404, detail="Credential not found.")
        return res


@router.delete("/engagements/{engagement_id}/credentials/{cred_id}")
def delete_credential_endpoint(
    engagement_id: str,
    cred_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, bool]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        if not cred_svc.delete_credential(conn, container.vault, engagement_id, cred_id):
            raise HTTPException(status_code=404, detail="Credential not found.")
        return {"deleted": True}


# --- Methodology Checklists ---


@router.get("/checklists/frameworks")
def checklist_frameworks_endpoint() -> list[dict[str, Any]]:
    return chk_svc.list_frameworks()


@router.get("/engagements/{engagement_id}/checklists")
def list_checklists_endpoint(
    engagement_id: str,
    framework: str | None = None,
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return chk_svc.list_checklist_items(conn, engagement_id, framework=framework)


@router.post("/engagements/{engagement_id}/checklists/seed/{framework}")
def seed_checklist_endpoint(
    engagement_id: str,
    framework: str,
    container: AppContainer = Depends(get_container),
) -> list[dict[str, Any]]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        try:
            return chk_svc.seed_checklist(conn, engagement_id, framework)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


class ChecklistUpdateBody(BaseModel):
    status: str | None = None
    linked_activity_id: str | None = None
    linked_evidence_id: str | None = None
    notes: str | None = None


@router.patch("/engagements/{engagement_id}/checklists/{item_id}")
def update_checklist_endpoint(
    engagement_id: str,
    item_id: str,
    payload: ChecklistUpdateBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        res = chk_svc.update_checklist_item(conn, engagement_id, item_id, **payload.model_dump())
        if not res:
            raise HTTPException(status_code=404, detail="Checklist item not found.")
        return res


# --- Reports, CVSS, Templates, Micro-Utilities, Bookmarks & KB ---


@router.get("/engagements/{engagement_id}/evidence/correlations")
def evidence_correlations_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return ev_svc.analyze_evidence_correlations(conn, engagement_id)


@router.get("/engagements/{engagement_id}/reports/export")
def export_report_endpoint(
    engagement_id: str,
    format: str = Query(default="markdown", pattern="^(markdown|html)$"),
    report_type: str = Query(default="technical", pattern="^(executive|technical)$"),
    review_status: str = Query(default="draft", pattern="^(draft|reviewer_approved|final)$"),
    reviewer_name: str | None = None,
    include_unconfirmed: bool = False,
    container: AppContainer = Depends(get_container),
) -> Response:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        content, media_type, fname = rep_svc.generate_engagement_report(
            conn,
            engagement_id,
            report_format=format,
            report_type=report_type,
            review_status=review_status,
            reviewer_name=reviewer_name,
            include_unconfirmed=include_unconfirmed,
        )
        return Response(
            content=content,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )


@router.get("/tools/finding-templates")
def finding_templates_endpoint() -> list[dict[str, Any]]:
    return rep_svc.FINDING_TEMPLATES


class CvssRequest(BaseModel):
    av: str = "N"
    ac: str = "L"
    pr: str = "N"
    ui: str = "N"
    s: str = "U"
    c: str = "H"
    i: str = "L"
    a: str = "N"


@router.post("/tools/cvss31")
def cvss31_endpoint(payload: CvssRequest) -> dict[str, Any]:
    try:
        return rep_svc.calculate_cvss31(**payload.model_dump())
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid CVSS metric value: {exc}") from exc


class UtilityRequest(BaseModel):
    operation: str
    payload: str


@router.post("/tools/utility")
def utility_endpoint(payload: UtilityRequest) -> dict[str, Any]:
    try:
        return util_svc.run_micro_utility(payload.operation, payload.payload)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/kb")
def list_kb_endpoint(q: str | None = None, container: AppContainer = Depends(get_container)) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        return util_svc.list_kb_notes(conn, query=q)


class KbCreateBody(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    category: str = "technique"
    tags: str = ""
    content: str = ""


@router.post("/kb", status_code=201)
def create_kb_endpoint(payload: KbCreateBody, container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    with container.db.transaction() as conn:
        return util_svc.create_kb_note(conn, **payload.model_dump())


@router.get("/engagements/{engagement_id}/bookmarks")
def list_bookmarks_endpoint(engagement_id: str, container: AppContainer = Depends(get_container)) -> list[dict[str, Any]]:
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        return util_svc.list_bookmarks(conn, engagement_id)


class BookmarkCreateBody(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    view_type: str = "graph"
    state: dict[str, Any] = Field(default_factory=dict)


@router.post("/engagements/{engagement_id}/bookmarks", status_code=201)
def create_bookmark_endpoint(
    engagement_id: str,
    payload: BookmarkCreateBody,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        return util_svc.create_bookmark(conn, engagement_id, **payload.model_dump())


# --- Additional Plugin Importers (Nuclei, ProjectDiscovery, Web Fuzz, SARIF, OWASP ZAP, Session Log) ---


def _get_adapter(tool: str) -> Any:
    adapters = {
        "nuclei": NucleiJsonlAdapter(),
        "projectdiscovery": ProjectDiscoveryAdapter(),
        "web_fuzz": WebFuzzJsonAdapter(),
        "sarif": SarifAdapter(),
        "owasp_zap": OwaspZapAdapter(),
        "session_log": SessionLogAdapter(),
    }
    adapter = adapters.get(tool)
    if not adapter:
        raise HTTPException(status_code=404, detail=f"Unsupported importer '{tool}'.")
    return adapter


@router.post("/engagements/{engagement_id}/imports/{tool}/preview")
async def preview_plugin_import_endpoint(
    engagement_id: str,
    tool: str,
    file: UploadFile = File(...),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    adapter = _get_adapter(tool)
    raw = await file.read()
    with container.db.session() as conn:
        _require_eng(conn, engagement_id)
        try:
            return adapter.preview(conn, engagement_id, raw, file.filename or f"{tool}.dat")
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/engagements/{engagement_id}/imports/{tool}/commit")
async def commit_plugin_import_endpoint(
    engagement_id: str,
    tool: str,
    file: UploadFile = File(...),
    skip_excluded: bool = Form(default=True),
    retain_raw_evidence: bool = Form(default=True),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    adapter = _get_adapter(tool)
    raw = await file.read()
    with container.db.transaction() as conn:
        _require_eng(conn, engagement_id)
        try:
            kwargs: dict[str, Any] = {"retain_raw_evidence": retain_raw_evidence}
            if tool not in ("sarif", "session_log"):
                kwargs["skip_excluded"] = skip_excluded
            return adapter.commit(
                conn,
                container.vault,
                engagement_id,
                raw,
                file.filename or f"{tool}.dat",
                **kwargs,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
