from __future__ import annotations

import json
from pathlib import Path

from backend.api.app import create_app
from backend.api.config import AppSettings
from backend.mcp_server import ReadOnlyPentestMcpServer
from tests.conftest import make_authed_client


def test_v2_graph_hypotheses_correlations_retests_credentials_reports_and_mcp(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)

    eng = client.post("/api/v1/engagements", json={"name": "V2 Corp", "authorization_notes": "Signed"}).json()
    eng_id = eng["id"]

    # 1. Import ProjectDiscovery JSONL + Nuclei JSONL
    pd_jsonl = (
        json.dumps({"host": "api.example.com", "ip": "192.0.2.20", "port": 443, "url": "https://api.example.com", "tech": ["nginx"]})
        + "\n"
    ).encode("utf-8")
    r_pd = client.post(
        f"/api/v1/engagements/{eng_id}/imports/projectdiscovery/commit",
        files={"file": ("recon.jsonl", pd_jsonl, "application/x-ndjson")},
    )
    assert r_pd.status_code == 200
    assert r_pd.json()["assets_created"] >= 3

    nuclei_jsonl = (
        json.dumps(
            {
                "template-id": "exposed-panel",
                "info": {"name": "Exposed Admin Panel", "severity": "medium"},
                "matched-at": "https://api.example.com/admin",
            }
        )
        + "\n"
    ).encode("utf-8")
    r_nuc = client.post(
        f"/api/v1/engagements/{eng_id}/imports/nuclei/commit",
        files={"file": ("nuclei.jsonl", nuclei_jsonl, "application/x-ndjson")},
    )
    assert r_nuc.status_code == 200
    assert r_nuc.json()["findings_created"] == 1

    # 2. Temporal scan-to-scan diff & replay
    diff = client.get(f"/api/v1/engagements/{eng_id}/temporal/diff").json()
    assert diff["comparable"] is True
    replay = client.get(f"/api/v1/engagements/{eng_id}/temporal/replay").json()
    assert len(replay["frames"]) >= 2

    # 3. Encrypted Credentials Vault (never leaks plaintext into graph!)
    cred = client.post(
        f"/api/v1/engagements/{eng_id}/credentials",
        json={
            "label": "svc_api",
            "username": "svc_api",
            "credential_type": "api_key",
            "secret_value": "TOP_SECRET_KEY_XYZ_987",
        },
    ).json()
    assert "secret_value" not in cred
    assert cred["masked_preview"] == "••••••••••••"
    revealed = client.post(f"/api/v1/engagements/{eng_id}/credentials/{cred['id']}/reveal").json()
    assert revealed["secret"] == "TOP_SECRET_KEY_XYZ_987"

    graph = client.get(f"/api/v1/engagements/{eng_id}/graph").json()
    graph_json_str = json.dumps(graph)
    assert "TOP_SECRET_KEY_XYZ_987" not in graph_json_str
    assert any(n["entity_type"] == "identity_ref" for n in graph["nodes"])

    # 4. Attack Paths
    eng_node = next(n for n in graph["nodes"] if n["entity_type"] == "engagement" or n["entity_type"] == "domain")
    fnd_node = next(n for n in graph["nodes"] if n["entity_type"] == "finding")
    paths = client.get(
        f"/api/v1/engagements/{eng_id}/graph/paths",
        params={"source_key": eng_node["id"], "target_key": fnd_node["id"]},
    ).json()
    assert isinstance(paths, list)

    # 5. Hypotheses + Evidence + Promotion
    hyp = client.post(
        f"/api/v1/engagements/{eng_id}/hypotheses",
        json={"title": "Admin endpoint lacks MFA", "description": "Needs verification", "confidence": 0.6},
    ).json()
    ev = client.post(
        f"/api/v1/engagements/{eng_id}/evidence",
        files={"file": ("panel.txt", b"HTTP/1.1 200 OK", "text/plain")},
        data={"evidence_type": "request_response"},
    ).json()
    assert (
        client.post(
            f"/api/v1/engagements/{eng_id}/hypotheses/{hyp['id']}/evidence",
            json={"evidence_id": ev["id"], "relation": "supports"},
        ).status_code
        == 201
    )
    client.patch(f"/api/v1/engagements/{eng_id}/hypotheses/{hyp['id']}", json={"status": "supported"})
    promoted = client.post(f"/api/v1/engagements/{eng_id}/hypotheses/{hyp['id']}/promote", json={"severity": "high"}).json()
    assert promoted["validation_status"] == "confirmed"

    # 6. Retest & Regression Detection
    r_fixed = client.post(
        f"/api/v1/engagements/{eng_id}/findings/{promoted['id']}/retests",
        json={"result": "fixed", "notes": "Verified MFA added"},
    ).json()
    assert r_fixed["regression_detected"] is False
    r_reg = client.post(
        f"/api/v1/engagements/{eng_id}/findings/{promoted['id']}/retests",
        json={"result": "still_vulnerable", "notes": "Bypassed after deploy"},
    ).json()
    assert r_reg["regression_detected"] is True
    f_after = client.get(f"/api/v1/engagements/{eng_id}/findings/{promoted['id']}").json()
    assert f_after["status"] == "reopened"

    # 7. Correlation Suggestions & Intelligence Summary
    gen = client.post(f"/api/v1/engagements/{eng_id}/intelligence/correlations/generate").json()
    assert "generated" in gen
    intel = client.get(f"/api/v1/engagements/{eng_id}/intelligence/summary").json()
    assert 0 <= intel["coverage_score"] <= 100

    # 8. Checklists, CVSS, Utilities, Reports, and Read-Only MCP
    chk = client.post(f"/api/v1/engagements/{eng_id}/checklists/seed/OWASP_WSTG").json()
    assert len(chk) >= 5
    cvss = client.post("/api/v1/tools/cvss31", json={"av": "N", "ac": "L", "pr": "N", "ui": "N", "s": "U", "c": "H", "i": "H", "a": "H"}).json()
    assert cvss["score"] == 9.8
    util = client.post("/api/v1/tools/utility", json={"operation": "base64_encode", "payload": "pentest"}).json()
    assert util["result"] == "cGVudGVzdA=="
    rep = client.get(f"/api/v1/engagements/{eng_id}/reports/export?format=markdown")
    assert rep.status_code == 200
    assert "Security Assessment Report" in rep.text

    mcp = ReadOnlyPentestMcpServer(app.state.container.db)
    tools_resp = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert tools_resp and len(tools_resp["result"]["tools"]) == 5
    call_resp = mcp.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_engagements", "arguments": {}}}
    )
    assert call_resp and "V2 Corp" in call_resp["result"]["content"][0]["text"]


def test_sarif_webfuzz_zap_and_session_log_importers(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)
    eng_id = client.post("/api/v1/engagements", json={"name": "Plugin Suite"}).json()["id"]

    # SARIF 2.1.0
    sarif_doc = json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Semgrep"}},
                    "results": [
                        {
                            "ruleId": "python.sql.injection",
                            "level": "error",
                            "message": {"text": "Potential SQLi"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"}, "region": {"startLine": 42}}}],
                        }
                    ],
                }
            ],
        }
    ).encode("utf-8")
    assert (
        client.post(
            f"/api/v1/engagements/{eng_id}/imports/sarif/commit",
            files={"file": ("semgrep.sarif", sarif_doc, "application/json")},
        ).status_code
        == 200
    )

    # ffuf JSON
    ffuf_doc = json.dumps({"results": [{"url": "https://app.example.com/api/v1", "status": 200, "length": 512}]}).encode("utf-8")
    assert (
        client.post(
            f"/api/v1/engagements/{eng_id}/imports/web_fuzz/commit",
            files={"file": ("ffuf.json", ffuf_doc, "application/json")},
        ).status_code
        == 200
    )

    # OWASP ZAP JSON
    zap_doc = json.dumps(
        {"site": [{"@name": "https://app.example.com", "alerts": [{"name": "CSP Missing", "riskdesc": "Medium", "desc": "No CSP", "instances": [{"uri": "https://app.example.com/"}]}]}]}
    ).encode("utf-8")
    assert (
        client.post(
            f"/api/v1/engagements/{eng_id}/imports/owasp_zap/commit",
            files={"file": ("zap.json", zap_doc, "application/json")},
        ).status_code
        == 200
    )

    # Session Log with secret redaction
    sess_log = b": 1700000000:0;curl -H 'Authorization: Bearer secret_token_abc' https://app.example.com\n"
    r_sess = client.post(
        f"/api/v1/engagements/{eng_id}/imports/session_log/commit",
        files={"file": ("zsh_history.txt", sess_log, "text/plain")},
    )
    assert r_sess.status_code == 200
    acts = client.get(f"/api/v1/engagements/{eng_id}/activities").json()["items"]
    assert all("secret_token_abc" not in (a.get("command_redacted") or "") for a in acts)
