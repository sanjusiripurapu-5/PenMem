from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from backend.api.app import create_app
from backend.api.config import AppSettings
from tests.conftest import make_authed_client

SAMPLE_NMAP_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX scan.xml 192.0.2.10 192.0.2.50" version="7.95" startstr="2026-12-18">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames><hostname name="portal.example.com" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.24.0"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.0.2.50" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
    </ports>
  </host>
</nmaprun>
"""


def test_security_malformed_xml_xxe_and_path_traversal(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)

    eng = client.post("/api/v1/engagements", json={"name": "SecTest"}).json()
    eng_id = eng["id"]

    # XXE attempt must be rejected safely by defusedxml
    xxe_payload = b"""<?xml version="1.0"?>
    <!DOCTYPE nmaprun [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <nmaprun><host><address addr="&xxe;" addrtype="ipv4"/></host></nmaprun>
    """
    resp = client.post(
        f"/api/v1/engagements/{eng_id}/imports/nmap/preview",
        files={"file": ("xxe.xml", xxe_payload, "application/xml")},
    )
    assert resp.status_code == 400

    # Wrong root tag rejected
    bad_xml = b"<notnmap><item/></notnmap>"
    resp2 = client.post(
        f"/api/v1/engagements/{eng_id}/imports/nmap/preview",
        files={"file": ("bad.xml", bad_xml, "application/xml")},
    )
    assert resp2.status_code == 400

    # Evidence filename traversal is sanitized & never escapes vault
    ev_resp = client.post(
        f"/api/v1/engagements/{eng_id}/evidence",
        files={"file": ("../../etc/passwd.txt", b"Authorization: Bearer tok123456\nhello", "text/plain")},
        data={"evidence_type": "terminal_output"},
    )
    assert ev_resp.status_code == 201
    ev = ev_resp.json()
    assert ".." not in ev["filename"]
    assert "/" not in ev["filename"]
    assert ev["redaction_status"] == "redacted_derivative"


def test_collector_auth_revocation_and_idempotency(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)

    eng = client.post("/api/v1/engagements", json={"name": "Collector Eng"}).json()
    pair = client.post(
        "/api/v1/collector/pair",
        json={"device_name": "kali-box", "platform": "kali-linux", "allowed_engagement_ids": [eng["id"]]},
    ).json()

    envelope = {
        "schema_version": "1.0",
        "event_id": "evt-001",
        "device_id": pair["device_id"],
        "engagement_id": eng["id"],
        "event_type": "command_completed",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "source": "terminal_wrapper",
        "target": "192.0.2.10",
        "payload": {
            "program": "curl",
            "arguments_redacted": ["-H", "Authorization: Bearer secret-xyz", "https://192.0.2.10"],
            "exit_code": 0,
            "output_excerpt": "HTTP/1.1 200 OK",
        },
        "provenance": {"capture_method": "explicit_wrapper", "collector_version": "0.1.0"},
    }
    headers = {
        "X-Device-Id": pair["device_id"],
        "Authorization": f"Bearer {pair['device_token']}",
    }

    r1 = client.post("/api/v1/collector/events", json=envelope, headers=headers)
    assert r1.status_code == 200
    assert r1.json()["deduplicated"] is False

    # Replay same event_id -> idempotent
    r2 = client.post("/api/v1/collector/events", json=envelope, headers=headers)
    assert r2.status_code == 200
    assert r2.json()["deduplicated"] is True
    assert r2.json()["activity_id"] == r1.json()["activity_id"]

    # Revoke device -> subsequent ingestion denied
    rev = client.post(f"/api/v1/collector/devices/{pair['device_id']}/revoke")
    assert rev.status_code == 200
    envelope["event_id"] = "evt-002"
    r3 = client.post("/api/v1/collector/events", json=envelope, headers=headers)
    assert r3.status_code == 401


def test_ai_routing_blocks_cloud_without_opt_in_and_excludes_marked_records(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)

    eng = client.post(
        "/api/v1/engagements",
        json={"name": "Private Eng", "ai_cloud_opt_in": False},
    ).json()

    # Create one normal activity and one AI-excluded activity
    client.post(
        f"/api/v1/engagements/{eng['id']}/activities",
        json={
            "activity_type": "manual_note",
            "title": "Public Banner Check",
            "output_raw": "nginx 1.24 observed on 192.0.2.10",
            "exclude_from_ai": False,
        },
    )
    client.post(
        f"/api/v1/engagements/{eng['id']}/activities",
        json={
            "activity_type": "manual_note",
            "title": "Confidential TopSecretToken",
            "output_raw": "super_private_marker_999",
            "exclude_from_ai": True,
        },
    )

    ai_resp = client.post(
        "/api/v1/ai/ask",
        json={
            "engagement_id": eng["id"],
            "question": "What was observed?",
            "allow_cloud": True,
        },
    )
    assert ai_resp.status_code == 200
    data = ai_resp.json()
    assert data["cloud_used"] is False
    assert "super_private_marker_999" not in (data["sanitized_context_preview"] or "")
    assert len(data["citations"]) >= 1
    assert all(c["verified_exists"] for c in data["citations"])
