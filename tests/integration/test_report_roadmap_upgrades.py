from __future__ import annotations

from pathlib import Path

from backend.api.app import create_app
from backend.api.config import AppSettings
from tests.conftest import make_authed_client


def test_cross_engagement_graph_edge_rejected_and_separated_views(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)

    eng1 = client.post("/api/v1/engagements", json={"name": "Eng Alpha"}).json()["id"]
    eng2 = client.post("/api/v1/engagements", json={"name": "Eng Beta"}).json()["id"]

    a1 = client.post(
        f"/api/v1/engagements/{eng1}/assets",
        json={"asset_type": "host", "original_value": "192.0.2.10"},
    ).json()["id"]
    a2 = client.post(
        f"/api/v1/engagements/{eng2}/assets",
        json={"asset_type": "host", "original_value": "192.0.2.99"},
    ).json()["id"]

    # Cross-engagement edge must be rejected with 400
    bad_edge = client.post(
        f"/api/v1/engagements/{eng1}/graph/edges",
        json={
            "source_type": "host",
            "source_id": a1,
            "target_type": "host",
            "target_id": a2,
            "relationship_type": "RELATED_TO",
        },
    )
    assert bad_edge.status_code == 400
    assert "Cross-engagement" in bad_edge.json()["detail"]

    # Add finding + evidence + service in eng1 to verify separated graph views
    svc = client.post(
        f"/api/v1/engagements/{eng1}/assets",
        json={"asset_type": "service", "original_value": "192.0.2.10:22", "metadata": {"port": 22, "service": "ssh"}},
    ).json()["id"]
    fnd = client.post(
        f"/api/v1/engagements/{eng1}/findings",
        json={"title": "Weak SSH KEX", "asset_id": svc, "severity": "medium", "validation_status": "confirmed"},
    ).json()["id"]
    client.post(
        f"/api/v1/engagements/{eng1}/evidence",
        data={"evidence_type": "terminal_output", "finding_id": fnd},
        files={"file": ("ssh-scan.txt", b"ssh-ed25519 confirmed", "text/plain")},
    )

    infra = client.get(f"/api/v1/engagements/{eng1}/graph?view=infrastructure").json()
    assert infra["view_mode"] == "infrastructure"
    assert all(n["entity_type"] in {"domain", "host", "service", "endpoint", "technology"} for n in infra["nodes"])

    ev_view = client.get(f"/api/v1/engagements/{eng1}/graph?view=evidence").json()
    assert ev_view["view_mode"] == "evidence"
    assert all(n["entity_type"] in {"evidence", "activity", "hypothesis", "finding"} for n in ev_view["nodes"])

    atk = client.get(f"/api/v1/engagements/{eng1}/graph?view=attack_path").json()
    assert atk["view_mode"] == "attack_path"
    assert all(n["entity_type"] not in {"evidence", "activity", "engagement"} for n in atk["nodes"])


def test_handover_suggested_tasks_evidence_correlation_ai_modes_and_reports(tmp_path: Path) -> None:
    app = create_app(AppSettings(data_dir=tmp_path / "data"))
    client = make_authed_client(app)

    eng_id = client.post("/api/v1/engagements", json={"name": "Roadmap Eng", "authorization_notes": "Signed SOW"}).json()["id"]

    # Add unassessed SSH service -> triggers service-specific suggested investigation task
    svc_id = client.post(
        f"/api/v1/engagements/{eng_id}/assets",
        json={"asset_type": "service", "original_value": "192.0.2.50:22", "metadata": {"port": 22, "service": "ssh"}},
    ).json()["id"]

    intel = client.get(f"/api/v1/engagements/{eng_id}/intelligence/summary").json()
    leads = intel["suggested_tasks"]
    assert any("SSH" in lead["title"] and lead["source_asset_id"] == svc_id for lead in leads)

    # Approve a suggested lead explicitly as a task (human-in-the-loop)
    lead = leads[0]
    created_task = client.post(
        f"/api/v1/engagements/{eng_id}/notes",
        json={"item_type": "task", "title": lead["title"], "body": lead["rationale"]},
    )
    assert created_task.status_code == 201

    # Handover snapshot in overview
    ov = client.get(f"/api/v1/engagements/{eng_id}/overview").json()
    snap = ov["handover_snapshot"]
    assert snap["next_actions"]
    assert snap["pending_tasks"][0]["title"] == lead["title"]

    # Evidence correlation: exact duplicate + modified version of same filename (originals preserved)
    ev1 = client.post(
        f"/api/v1/engagements/{eng_id}/evidence",
        data={"evidence_type": "terminal_output"},
        files={"file": ("proof.txt", b"output-v1", "text/plain")},
    )
    ev2 = client.post(
        f"/api/v1/engagements/{eng_id}/evidence",
        data={"evidence_type": "terminal_output"},
        files={"file": ("proof-copy.txt", b"output-v1", "text/plain")},
    )
    ev3 = client.post(
        f"/api/v1/engagements/{eng_id}/evidence",
        data={"evidence_type": "terminal_output"},
        files={"file": ("proof.txt", b"output-v2-modified", "text/plain")},
    )
    assert ev1.status_code == 201 and ev2.status_code == 201 and ev3.status_code == 201

    corr = client.get(f"/api/v1/engagements/{eng_id}/evidence/correlations").json()
    assert corr["total_evidence"] == 3
    assert len(corr["exact_duplicates"]) == 1
    assert len(corr["modified_versions"]) == 1
    assert corr["modified_versions"][0]["filename"] == "proof.txt"

    # AI Copilot mode + uncertainty level
    ai_resp = client.post(
        "/api/v1/ai/ask",
        json={
            "engagement_id": eng_id,
            "question": "Summarize graph relationships and evidence status",
            "mode": "graph_analyst",
            "allow_cloud": False,
        },
    ).json()
    assert ai_resp["mode"] == "graph_analyst"
    assert ai_resp["uncertainty"] in {"confirmed", "strongly_supported", "possible_hypothesis", "insufficient_information"}

    # Executive & Technical reports with publication status
    fnd_id = client.post(
        f"/api/v1/engagements/{eng_id}/findings",
        json={
            "title": "Exposed Admin Endpoint",
            "asset_id": svc_id,
            "severity": "high",
            "validation_status": "confirmed",
            "impact": "Unauthorized admin access",
        },
    ).json()["id"]
    assert fnd_id

    exec_md = client.get(
        f"/api/v1/engagements/{eng_id}/reports/export?format=markdown&report_type=executive&review_status=reviewer_approved"
    )
    assert exec_md.status_code == 200
    assert "Executive Summary Report" in exec_md.text
    assert "reviewer_approved" in exec_md.text

    tech_md = client.get(
        f"/api/v1/engagements/{eng_id}/reports/export?format=markdown&report_type=technical&review_status=final"
    )
    assert tech_md.status_code == 200
    assert "Technical Security Assessment Report" in tech_md.text
    assert "Severity Breakdown" in tech_md.text
