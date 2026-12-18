from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from backend.api.deps import AppContainer, get_container, verify_local_api_access
from backend.core.engagements import service as eng_svc
from backend.core.scope import service as scope_svc
from shared.schemas import (
    Engagement,
    EngagementCreate,
    EngagementUpdate,
    ScopeEntry,
    ScopeEntryCreate,
    ScopeValidationRequest,
    ScopeValidationResult,
)

router = APIRouter(
    prefix="/api/v1/engagements",
    tags=["engagements"],
    dependencies=[Depends(verify_local_api_access)],
)


@router.get("", response_model=list[Engagement])
def list_engagements_endpoint(
    include_archived: bool = True,
    container: AppContainer = Depends(get_container),
) -> list[Engagement]:
    with container.db.session() as conn:
        return eng_svc.list_engagements(conn, include_archived=include_archived)


@router.post("", response_model=Engagement, status_code=201)
def create_engagement_endpoint(
    payload: EngagementCreate,
    container: AppContainer = Depends(get_container),
) -> Engagement:
    with container.db.transaction() as conn:
        return eng_svc.create_engagement(conn, payload)


@router.get("/{engagement_id}", response_model=Engagement)
def get_engagement_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> Engagement:
    with container.db.session() as conn:
        eng = eng_svc.get_engagement(conn, engagement_id)
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return eng


@router.patch("/{engagement_id}", response_model=Engagement)
def update_engagement_endpoint(
    engagement_id: str,
    payload: EngagementUpdate,
    container: AppContainer = Depends(get_container),
) -> Engagement:
    with container.db.transaction() as conn:
        eng = eng_svc.update_engagement(conn, engagement_id, payload)
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return eng


@router.post("/{engagement_id}/archive", response_model=Engagement)
def archive_engagement_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> Engagement:
    with container.db.transaction() as conn:
        eng = eng_svc.archive_engagement(conn, engagement_id)
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return eng


@router.post("/{engagement_id}/reopen", response_model=Engagement)
def reopen_engagement_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> Engagement:
    with container.db.transaction() as conn:
        eng = eng_svc.reopen_engagement(conn, engagement_id)
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return eng


@router.delete("/{engagement_id}")
def delete_engagement_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, bool]:
    with container.db.transaction() as conn:
        ok = eng_svc.soft_delete_engagement(conn, engagement_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return {"deleted": True}


@router.get("/{engagement_id}/overview")
def overview_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> dict:
    with container.db.session() as conn:
        ov = eng_svc.get_engagement_overview(conn, engagement_id)
        if not ov:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return ov


@router.get("/{engagement_id}/scope", response_model=list[ScopeEntry])
def list_scope_endpoint(
    engagement_id: str,
    container: AppContainer = Depends(get_container),
) -> list[ScopeEntry]:
    with container.db.session() as conn:
        if not eng_svc.get_engagement(conn, engagement_id):
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return scope_svc.list_scope_entries(conn, engagement_id)


@router.post("/{engagement_id}/scope", response_model=ScopeEntry, status_code=201)
def add_scope_endpoint(
    engagement_id: str,
    payload: ScopeEntryCreate,
    container: AppContainer = Depends(get_container),
) -> ScopeEntry:
    with container.db.transaction() as conn:
        if not eng_svc.get_engagement(conn, engagement_id):
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return scope_svc.add_scope_entry(conn, engagement_id, payload)


@router.delete("/{engagement_id}/scope/{entry_id}")
def remove_scope_endpoint(
    engagement_id: str,
    entry_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, bool]:
    with container.db.transaction() as conn:
        ok = scope_svc.remove_scope_entry(conn, engagement_id, entry_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Scope entry not found.")
        return {"deleted": True}


@router.post("/{engagement_id}/scope/validate", response_model=ScopeValidationResult)
def validate_scope_endpoint(
    engagement_id: str,
    payload: ScopeValidationRequest,
    container: AppContainer = Depends(get_container),
) -> ScopeValidationResult:
    with container.db.session() as conn:
        if not eng_svc.get_engagement(conn, engagement_id):
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return scope_svc.validate_target_against_scope(conn, engagement_id, payload.target)
