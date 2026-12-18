from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.api.config import AppSettings
from backend.core.assets.service import canonicalize_asset_value
from backend.core.engagements.service import create_engagement
from backend.core.scope.service import add_scope_entry, validate_target_against_scope
from backend.security.redaction.service import redact_arguments, redact_text
from shared.schemas import AssetType, EngagementCreate, ScopeDecision, ScopeEntryCreate, ScopeTargetType


def _make_settings(tmp_path: Path) -> AppSettings:
    return AppSettings(data_dir=tmp_path / "data")


def test_scope_matching_exclusions_override_inclusions(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    db = app.state.container.db

    with db.transaction() as conn:
        eng = create_engagement(
            conn,
            EngagementCreate(
                name="Corp Net",
                authorization_notes="Signed SOW-101",
            ),
        )
        add_scope_entry(
            conn,
            eng.id,
            ScopeEntryCreate(target="192.0.2.0/24", target_type=ScopeTargetType.CIDR, exclusion_flag=False),
        )
        add_scope_entry(
            conn,
            eng.id,
            ScopeEntryCreate(target="192.0.2.50", target_type=ScopeTargetType.IP_ADDRESS, exclusion_flag=True),
        )
        add_scope_entry(
            conn,
            eng.id,
            ScopeEntryCreate(target="example.com", target_type=ScopeTargetType.DOMAIN, exclusion_flag=False),
        )
        add_scope_entry(
            conn,
            eng.id,
            ScopeEntryCreate(target="prod.example.com", target_type=ScopeTargetType.DOMAIN, exclusion_flag=True),
        )

        in_res = validate_target_against_scope(conn, eng.id, "192.0.2.10")
        assert in_res.decision == ScopeDecision.IN_SCOPE
        assert in_res.authorized is True

        exc_res = validate_target_against_scope(conn, eng.id, "192.0.2.50")
        assert exc_res.decision == ScopeDecision.EXCLUDED
        assert exc_res.authorized is False

        sub_in = validate_target_against_scope(conn, eng.id, "api.example.com")
        assert sub_in.decision == ScopeDecision.IN_SCOPE

        sub_exc = validate_target_against_scope(conn, eng.id, "prod.example.com")
        assert sub_exc.decision == ScopeDecision.EXCLUDED

        oos = validate_target_against_scope(conn, eng.id, "198.51.100.5")
        assert oos.decision == ScopeDecision.OUT_OF_SCOPE


def test_canonicalization_and_redaction() -> None:
    assert canonicalize_asset_value(AssetType.DOMAIN, "API.Example.COM.") == "api.example.com"
    assert canonicalize_asset_value(AssetType.WEB_APPLICATION, "HTTPS://App.Example.com:443/") == "https://app.example.com"
    assert canonicalize_asset_value(AssetType.IP, "192.0.2.010" if False else "2001:0db8::1") == "2001:db8::1"

    secret_text = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaaaaaa.bbbbbbbb\n"
        "Cookie: session=supersecretcookie\n"
        "curl https://admin:Pass123!@192.0.2.10/login --token mytoken99"
    )
    red = redact_text(secret_text)
    assert "supersecretcookie" not in red.text
    assert "Pass123!" not in red.text
    assert "mytoken99" not in red.text
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in red.text
    assert red.redacted_count >= 3

    args, hits = redact_arguments(["-u", "admin", "--password", "Hunter2!", "https://192.0.2.10"])
    assert "Hunter2!" not in args
    assert hits >= 1


def test_health_endpoint(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    client = TestClient(app)
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
