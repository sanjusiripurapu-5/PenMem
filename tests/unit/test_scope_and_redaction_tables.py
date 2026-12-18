from __future__ import annotations

from pathlib import Path

import pytest

from backend.api.app import create_app
from backend.api.config import AppSettings
from backend.core.engagements.service import create_engagement
from backend.core.scope.service import add_scope_entry, validate_target_against_scope
from backend.integrations.burp.adapter import BurpExportAdapter
from backend.integrations.nmap.adapter import NmapXmlAdapter
from backend.integrations.nuclei.adapter import NucleiJsonlAdapter
from backend.integrations.owasp_zap.adapter import OwaspZapAdapter
from backend.integrations.projectdiscovery.adapter import ProjectDiscoveryAdapter
from backend.integrations.sarif.adapter import SarifAdapter
from backend.integrations.session_log.adapter import SessionLogAdapter
from backend.integrations.web_fuzz.adapter import WebFuzzJsonAdapter
from backend.integrations.windows.adapter import WindowsReconAdapter
from backend.security.redaction.service import redact_arguments, redact_text
from shared.schemas import EngagementCreate, ScopeDecision, ScopeEntryCreate, ScopeTargetType


@pytest.mark.parametrize(
    ("inclusions", "exclusions", "candidate", "expected_decision"),
    [
        # URL path boundary & traversal checks
        ([("http://a.com/app", ScopeTargetType.URL)], [], "http://a.com/app/users", ScopeDecision.IN_SCOPE),
        ([("http://a.com/app", ScopeTargetType.URL)], [], "http://a.com/application", ScopeDecision.OUT_OF_SCOPE),
        ([("http://a.com/app", ScopeTargetType.URL)], [], "http://a.com/app/../admin", ScopeDecision.OUT_OF_SCOPE),
        ([("http://a.com/app", ScopeTargetType.URL)], [], "http://a.com/app/%2e%2e/admin", ScopeDecision.OUT_OF_SCOPE),
        ([("http://a.com/app", ScopeTargetType.URL)], [], "http://a.com/app/%252e%252e/admin", ScopeDecision.OUT_OF_SCOPE),
        # IPv6 with port vs bare IPv6 exclusion
        ([("::1/128", ScopeTargetType.CIDR)], [("::1", ScopeTargetType.IP_ADDRESS)], "[::1]:80", ScopeDecision.EXCLUDED),
        ([("::1/128", ScopeTargetType.CIDR)], [("::1", ScopeTargetType.IP_ADDRESS)], "http://[::1]:8080/api", ScopeDecision.EXCLUDED),
        # CIDR overlap with exclusion
        ([("10.0.0.0/8", ScopeTargetType.CIDR)], [("10.1.0.0/16", ScopeTargetType.CIDR)], "10.0.0.0/8", ScopeDecision.EXCLUDED),
        ([("10.0.0.0/8", ScopeTargetType.CIDR)], [("10.1.2.3", ScopeTargetType.IP_ADDRESS)], "10.1.2.0/24", ScopeDecision.EXCLUDED),
        ([("10.0.0.0/8", ScopeTargetType.CIDR)], [("10.1.0.0/16", ScopeTargetType.CIDR)], "10.2.0.0/24", ScopeDecision.IN_SCOPE),
        # Wildcard subdomain & domain checks
        ([("*.example.com", ScopeTargetType.DOMAIN)], [("prod.example.com", ScopeTargetType.DOMAIN)], "api.example.com", ScopeDecision.IN_SCOPE),
        ([("*.example.com", ScopeTargetType.DOMAIN)], [("prod.example.com", ScopeTargetType.DOMAIN)], "api.prod.example.com", ScopeDecision.EXCLUDED),
    ],
)
def test_scope_matcher_table(
    tmp_path: Path,
    inclusions: list[tuple[str, ScopeTargetType]],
    exclusions: list[tuple[str, ScopeTargetType]],
    candidate: str,
    expected_decision: ScopeDecision,
) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    with app.state.container.db.transaction() as conn:
        eng = create_engagement(conn, EngagementCreate(name="Table Scope", authorization_notes="Signed"))
        for target, ttype in inclusions:
            add_scope_entry(conn, eng.id, ScopeEntryCreate(target=target, target_type=ttype, exclusion_flag=False))
        for target, ttype in exclusions:
            add_scope_entry(conn, eng.id, ScopeEntryCreate(target=target, target_type=ttype, exclusion_flag=True))
        res = validate_target_against_scope(conn, eng.id, candidate)
        assert res.decision == expected_decision


@pytest.mark.parametrize(
    ("raw_text", "secret_fragment"),
    [
        ("Authorization: Bearer super_secret_bearer_token_123", "super_secret_bearer_token_123"),
        ("Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==", "dXNlcjpwYXNzd29yZDEyMw=="),
        ("Cookie: sessionid=xyz987sessioncookie", "xyz987sessioncookie"),
        ("Set-Cookie: sid=abc123; HttpOnly", "abc123"),
        ("https://alice:S3cr3tPass!@192.0.2.10/login", "S3cr3tPass!"),
        ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("ghp_1234567890abcdefghijklmnop", "ghp_1234567890abcdefghijklmnop"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig123456789", "eyJzdWIiOiIxMjM0In0"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQE\n-----END RSA PRIVATE KEY-----", "MIIEowIBAAKCAQE"),
        ("curl --token top_secret_cli_token https://example.com", "top_secret_cli_token"),
        ("api_key=sk_live_987654321", "sk_live_987654321"),
    ],
)
def test_redaction_patterns_table(raw_text: str, secret_fragment: str) -> None:
    res = redact_text(raw_text)
    assert secret_fragment not in res.text
    assert res.redacted_count >= 1


def test_redact_arguments_table() -> None:
    args, hits = redact_arguments(["-p", "MyPass!", "-H", "Cookie: sid=topsecret", "--api-key", "key123", "target.local"])
    assert "MyPass!" not in args
    assert "topsecret" not in " ".join(args)
    assert "key123" not in args
    assert "target.local" in args
    assert hits >= 3


@pytest.mark.parametrize(
    ("adapter_cls", "bad_payload"),
    [
        (NmapXmlAdapter, b""),
        (NmapXmlAdapter, b"<wrongroot/>"),
        (NmapXmlAdapter, b"<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><nmaprun>&xxe;</nmaprun>"),
        (WindowsReconAdapter, b""),
        (WindowsReconAdapter, b"{invalid json"),
        (WindowsReconAdapter, b"just some random unrelated text"),
        (BurpExportAdapter, b""),
        (BurpExportAdapter, b"<nmaprun/>"),
        (NucleiJsonlAdapter, b""),
        (NucleiJsonlAdapter, b'{"unrelated": true}\n'),
        (ProjectDiscoveryAdapter, b""),
        (ProjectDiscoveryAdapter, b"{not valid jsonl"),
        (WebFuzzJsonAdapter, b""),
        (WebFuzzJsonAdapter, b'{"foo": "bar"}'),
        (SarifAdapter, b""),
        (SarifAdapter, b'{"version": "2.1.0"}'),
        (OwaspZapAdapter, b""),
        (OwaspZapAdapter, b"<notzap/>"),
        (SessionLogAdapter, b""),
        (SessionLogAdapter, b"   \n# comment only\n"),
    ],
)
def test_all_importers_reject_malformed_inputs(adapter_cls: type, bad_payload: bytes) -> None:
    adapter = adapter_cls()
    with pytest.raises(ValueError):
        adapter.parse(bad_payload)
