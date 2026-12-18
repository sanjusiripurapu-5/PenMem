from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.config import AppSettings
from backend.api.deps import AppContainer
from backend.api.routes.engagements import router as engagements_router
from backend.api.routes.intelligence import router as intelligence_router
from backend.api.routes.v2 import router as v2_router
from backend.api.routes.workspace import router as workspace_router


def create_app(settings: AppSettings | None = None) -> FastAPI:
    cfg = settings or AppSettings()
    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.state.container = AppContainer(cfg)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-PM-Local-Token", "X-Device-Id"],
    )

    @app.get("/api/v1/health", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok", "version": cfg.app_version}

    app.include_router(engagements_router)
    app.include_router(workspace_router)
    app.include_router(intelligence_router)
    app.include_router(v2_router)
    return app
