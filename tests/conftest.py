from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient


def make_authed_client(app: FastAPI) -> TestClient:
    token = app.state.container.settings.local_api_token
    return TestClient(app, headers={"X-PM-Local-Token": token})
