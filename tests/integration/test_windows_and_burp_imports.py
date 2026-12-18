from __future__ import annotations

import json
from pathlib import Path

from backend.api.app import create_app
from backend.api.config import AppSettings
from tests.conftest import make_authed_client

WINDOWS_SYSINFO_NETSTAT = b"""
Host Name:                 CORP-WIN11-WS01
OS Name:                   Microsoft Windows 11 Enterprise
Domain:                    corp.example.local
   IPv4 Address. . . . . . . . . . . : 10.20.30.45

Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    10.20.30.45:5985       0.0.0.0:0              LISTENING       1120
"""

SHARPHOUND_JSON = json.dumps(
    {
        "data": [
            {
                "Properties": {
                    "name": "DC01.CORP.EXAMPLE.LOCAL",
                    "domain": "CORP.EXAMPLE.LOCAL",
                    "operatingsystem": "Windows Server 2022 Standard",
                }
            }
        ]
    }
).encode("utf-8")

BURP_ISSUES_XML = b"""<?xml version="1.0"?>
<issues burpVersion="2026.1">
  <issue>
    <name>Session Cookie Without HttpOnly Flag</name>
    <host>https://portal.example.com</host>
    <path>/login</path>
    <severity>Medium</severity>
    <issueDetail>Cookie: session=abc123secret was observed without HttpOnly.</issueDetail>
    <remediationDetail>Set HttpOnly and Secure attributes.</remediationDetail>
  </issue>
</issues>
"""


def test_windows_recon_text_and_sharphound_import(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)
    eng_id = client.post("/api/v1/engagements", json={"name": "Windows AD"}).json()["id"]

    # 1. Windows CLI text (systeminfo + ipconfig + netstat)
    prev = client.post(
        f"/api/v1/engagements/{eng_id}/imports/windows/preview",
        files={"file": ("recon.txt", WINDOWS_SYSINFO_NETSTAT, "text/plain")},
    )
    assert prev.status_code == 200
    assert prev.json()["counts"]["hosts"] == 1
    assert prev.json()["counts"]["services"] == 2

    commit = client.post(
        f"/api/v1/engagements/{eng_id}/imports/windows/commit",
        files={"file": ("recon.txt", WINDOWS_SYSINFO_NETSTAT, "text/plain")},
    )
    assert commit.status_code == 200
    assert commit.json()["services_recorded"] == 2

    # 2. SharpHound JSON
    sh_prev = client.post(
        f"/api/v1/engagements/{eng_id}/imports/windows/preview",
        files={"file": ("computers.json", SHARPHOUND_JSON, "application/json")},
    )
    assert sh_prev.status_code == 200
    assert sh_prev.json()["hosts"][0]["hostname"] == "DC01.CORP.EXAMPLE.LOCAL"

    sh_commit = client.post(
        f"/api/v1/engagements/{eng_id}/imports/windows/commit",
        files={"file": ("computers.json", SHARPHOUND_JSON, "application/json")},
    )
    assert sh_commit.status_code == 200

    assets = client.get(f"/api/v1/engagements/{eng_id}/assets").json()["items"]
    canon_values = {a["canonical_value"] for a in assets}
    assert "dc01.corp.example.local" in canon_values
    assert "10.20.30.45" in canon_values


def test_burp_xml_import_redacts_and_marks_unverified(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)
    eng_id = client.post("/api/v1/engagements", json={"name": "Web App"}).json()["id"]

    prev = client.post(
        f"/api/v1/engagements/{eng_id}/imports/burp/preview",
        files={"file": ("burp.xml", BURP_ISSUES_XML, "application/xml")},
    )
    assert prev.status_code == 200
    assert prev.json()["counts"]["issues"] == 1

    commit = client.post(
        f"/api/v1/engagements/{eng_id}/imports/burp/commit",
        files={"file": ("burp.xml", BURP_ISSUES_XML, "application/xml")},
    )
    assert commit.status_code == 200
    assert commit.json()["findings_created"] == 1

    findings = client.get(f"/api/v1/engagements/{eng_id}/findings").json()
    assert len(findings) == 1
    assert findings[0]["validation_status"] == "unverified"
    assert "abc123secret" not in (findings[0]["description"] or "")


def test_delete_revoked_collector_device(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)

    pair = client.post(
        "/api/v1/collector/pair",
        json={"device_name": "win-host", "platform": "windows-11", "allowed_engagement_ids": ["*"]},
    ).json()
    dev_id = pair["device_id"]

    # Active device cannot be deleted directly
    r_active = client.delete(f"/api/v1/collector/devices/{dev_id}")
    assert r_active.status_code == 400

    # Revoke then delete
    assert client.post(f"/api/v1/collector/devices/{dev_id}/revoke").status_code == 200
    assert client.delete(f"/api/v1/collector/devices/{dev_id}").status_code == 200
    assert client.get("/api/v1/collector/devices").json() == []
