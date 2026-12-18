from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from apps.collector.capture.wrapper import execute_wrapped_command
from apps.collector.transport.client import validate_transport_url
from backend.api.app import create_app
from backend.api.config import AppSettings
from backend.core.evidence.service import get_evidence_content, verify_evidence_integrity
from backend.core.graph.service import build_engagement_graph, find_attack_paths
from backend.security.encryption.vault import VaultKeyManager
from tests.conftest import make_authed_client


def test_local_api_fails_closed_without_valid_token(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    unauth = TestClient(app)
    wrong = TestClient(app, headers={"X-PM-Local-Token": "wrong-token"})

    assert unauth.get("/api/v1/health").status_code == 200
    assert unauth.get("/api/v1/engagements").status_code == 401
    assert wrong.get("/api/v1/engagements").status_code == 401
    assert (
        unauth.post(
            "/api/v1/collector/pair",
            json={"device_name": "attacker", "platform": "kali-linux", "allowed_engagement_ids": ["*"]},
        ).status_code
        == 401
    )

    authed = make_authed_client(app)
    assert authed.get("/api/v1/engagements").status_code == 200


def test_vault_tamper_detection_and_key_loss_recovery(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    app = create_app(AppSettings(data_dir=data_dir))
    client = make_authed_client(app)
    eng_id = client.post("/api/v1/engagements", json={"name": "Vault Test"}).json()["id"]

    ev = client.post(
        f"/api/v1/engagements/{eng_id}/evidence",
        files={"file": ("proof.txt", b"original evidence content", "text/plain")},
        data={"evidence_type": "terminal_output"},
    ).json()

    # Tamper with encrypted blob on disk
    enc_files = list((data_dir / "vault").rglob("*.enc"))
    assert len(enc_files) == 1
    blob = bytearray(enc_files[0].read_bytes())
    blob[-1] ^= 0xFF
    enc_files[0].write_bytes(bytes(blob))

    with app.state.container.db.transaction() as conn:
        ver = verify_evidence_integrity(conn, app.state.container.vault, eng_id, ev["id"])
        assert ver is not None
        assert ver.verified is False
        with pytest.raises((InvalidTag, ValueError)):
            get_evidence_content(conn, app.state.container.vault, eng_id, ev["id"], prefer_redacted=False)

    # Simulate key-loss with wrong/different key file: decryption must fail loudly
    km_new = VaultKeyManager(tmp_path / "other.key")
    km_new._cached_key = b"\x01" * 32
    from backend.security.encryption.vault import EncryptedVault

    wrong_vault = EncryptedVault(data_dir / "vault", km_new)
    with pytest.raises((InvalidTag, ValueError)):
        wrong_vault.read_decrypted(eng_id, ev["id"], f"{eng_id}/{ev['id']}.txt.enc")


def test_cloud_api_key_encrypted_and_https_enforced(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)

    bad_url = client.patch("/api/v1/settings", json={"cloud_endpoint_url": "http://insecure.example.com/v1"})
    assert bad_url.status_code == 400

    ok = client.patch(
        "/api/v1/settings",
        json={
            "cloud_ai_enabled": True,
            "cloud_endpoint_url": "https://api.openai.com/v1",
            "cloud_api_key": "sk-test-secret-999",
        },
    )
    assert ok.status_code == 200
    assert ok.json()["cloud_api_key_configured"] is True

    # Ensure raw SQLite app_settings never holds plaintext secret
    with app.state.container.db.session() as conn:
        rows = conn.execute("SELECT key, value_json FROM app_settings").fetchall()
        raw_dump = json.dumps([dict(r) for r in rows])
        assert "sk-test-secret-999" not in raw_dump


def test_collector_engagement_isolation_replay_window_and_tls_check(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)

    eng1 = client.post("/api/v1/engagements", json={"name": "Eng 1"}).json()["id"]
    eng2 = client.post("/api/v1/engagements", json={"name": "Eng 2"}).json()["id"]

    pair = client.post(
        "/api/v1/collector/pair",
        json={"device_name": "kali", "platform": "kali-linux", "allowed_engagement_ids": [eng1]},
    ).json()
    headers = {"X-Device-Id": pair["device_id"], "Authorization": f"Bearer {pair['device_token']}"}

    now_iso = datetime.now(timezone.utc).isoformat()
    # Allowed engagement succeeds
    r_ok = client.post(
        "/api/v1/collector/events",
        json={
            "schema_version": "1.0",
            "event_id": "e1",
            "device_id": pair["device_id"],
            "engagement_id": eng1,
            "event_type": "command_completed",
            "occurred_at": now_iso,
            "source": "terminal_wrapper",
            "payload": {"program": "nmap", "arguments_redacted": ["-sV"], "exit_code": 0},
            "provenance": {"capture_method": "explicit_wrapper"},
        },
        headers=headers,
    )
    assert r_ok.status_code == 200

    # Unauthorized engagement denied (403)
    r_forbid = client.post(
        "/api/v1/collector/events",
        json={
            "schema_version": "1.0",
            "event_id": "e2",
            "device_id": pair["device_id"],
            "engagement_id": eng2,
            "event_type": "command_completed",
            "occurred_at": now_iso,
            "source": "terminal_wrapper",
            "payload": {"program": "nmap", "arguments_redacted": ["-sV"], "exit_code": 0},
            "provenance": {"capture_method": "explicit_wrapper"},
        },
        headers=headers,
    )
    assert r_forbid.status_code == 403

    # Stale timestamp outside replay window rejected (400)
    stale_iso = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    r_stale = client.post(
        "/api/v1/collector/events",
        json={
            "schema_version": "1.0",
            "event_id": "e3",
            "device_id": pair["device_id"],
            "engagement_id": eng1,
            "event_type": "command_completed",
            "occurred_at": stale_iso,
            "source": "terminal_wrapper",
            "payload": {"program": "nmap", "arguments_redacted": ["-sV"], "exit_code": 0},
            "provenance": {"capture_method": "explicit_wrapper"},
        },
        headers=headers,
    )
    assert r_stale.status_code == 400

    # Non-loopback HTTP refused by collector transport validator
    with pytest.raises(ValueError):
        validate_transport_url("http://192.168.1.50:8742")
    validate_transport_url("https://192.168.1.50:8742")
    validate_transport_url("http://127.0.0.1:8742")


def test_collector_wrapper_timeout() -> None:
    rc, env = execute_wrapped_command(
        engagement_id="eng-t",
        device_id="dev-t",
        command=[sys.executable, "-c", "import time; time.sleep(5)"],
        timeout_seconds=1,
    )
    assert rc == 124
    assert env.payload["timed_out"] is True


def test_directional_attack_paths_and_historical_observation_diff(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)
    eng_id = client.post("/api/v1/engagements", json={"name": "Graph & Diff"}).json()["id"]

    # Import Nmap scan #1 (nginx 1.22)
    xml1 = b"""<?xml version="1.0"?>
    <nmaprun scanner="nmap" version="7.95">
      <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.22"/></port></ports>
      </host>
    </nmaprun>"""
    client.post(f"/api/v1/engagements/{eng_id}/imports/nmap/commit", files={"file": ("s1.xml", xml1, "application/xml")})
    t1 = datetime.now(timezone.utc).isoformat()

    # Import Nmap scan #2 (nginx upgraded to 1.26)
    xml2 = b"""<?xml version="1.0"?>
    <nmaprun scanner="nmap" version="7.95">
      <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.26"/></port></ports>
      </host>
    </nmaprun>"""
    client.post(f"/api/v1/engagements/{eng_id}/imports/nmap/commit", files={"file": ("s2.xml", xml2, "application/xml")})

    # Verify scan-to-scan diff reports changed service version
    diff = client.get(f"/api/v1/engagements/{eng_id}/temporal/diff").json()
    assert diff["summary"]["changed_services_count"] == 1
    assert diff["changed_services"][0]["changes"]["version"] == {"before": "1.22", "after": "1.26"}

    # Verify historical graph at t1 reconstructs version 1.22 (not current 1.26)
    with app.state.container.db.session() as conn:
        g_hist = build_engagement_graph(conn, eng_id, as_of=t1)
        svc_node = next(n for n in g_hist["nodes"] if n["entity_type"] == "service")
        assert svc_node["meta"]["version"] == "1.22"

        # Verify evidence links cannot fabricate attack paths
        host_node = next(n for n in g_hist["nodes"] if n["entity_type"] == "host")
        fnd = client.post(
            f"/api/v1/engagements/{eng_id}/findings",
            json={"title": "TLS Finding", "severity": "medium", "asset_id": svc_node["entity_id"]},
        ).json()
        ev = client.post(
            f"/api/v1/engagements/{eng_id}/evidence",
            files={"file": ("ev.txt", b"evidence", "text/plain")},
            data={"evidence_type": "note", "finding_id": fnd["id"]},
        ).json()
        # Path from host -> finding works directionally; path to evidence node is excluded
        paths_ok = find_attack_paths(conn, eng_id, host_node["id"], f"finding:{fnd['id']}")
        assert len(paths_ok) == 1
        paths_ev = find_attack_paths(conn, eng_id, host_node["id"], f"evidence:{ev['id']}")
        assert paths_ev == []
