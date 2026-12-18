from __future__ import annotations

from pathlib import Path

from backend.api.app import create_app
from backend.api.config import AppSettings
from tests.conftest import make_authed_client
from tests.security.test_security_and_boundaries import SAMPLE_NMAP_XML


def test_full_end_to_end_investigation_and_backup_restore(tmp_path: Path) -> None:
    app1 = create_app(AppSettings(data_dir=tmp_path / "inst1"))
    c1 = make_authed_client(app1)

    # 1. Create engagement + scope with exclusion
    eng = c1.post(
        "/api/v1/engagements",
        json={
            "name": "E2E Assessment",
            "engagement_type": "network",
            "status": "active",
            "authorization_notes": "Approved SOW-2026",
        },
    ).json()
    eng_id = eng["id"]

    c1.post(
        f"/api/v1/engagements/{eng_id}/scope",
        json={"target": "192.0.2.0/24", "target_type": "cidr", "exclusion_flag": False},
    )
    c1.post(
        f"/api/v1/engagements/{eng_id}/scope",
        json={"target": "192.0.2.50", "target_type": "ip_address", "exclusion_flag": True},
    )

    # 2. Preview Nmap XML -> Confirm Commit (excluded host 192.0.2.50 skipped)
    prev = c1.post(
        f"/api/v1/engagements/{eng_id}/imports/nmap/preview",
        files={"file": ("scan.xml", SAMPLE_NMAP_XML, "application/xml")},
    ).json()
    assert prev["counts"]["hosts"] == 2
    assert prev["counts"]["excluded_targets"] == 1

    commit = c1.post(
        f"/api/v1/engagements/{eng_id}/imports/nmap/commit",
        files={"file": ("scan.xml", SAMPLE_NMAP_XML, "application/xml")},
        data={"skip_excluded": "true", "retain_raw_evidence": "true"},
    ).json()
    assert commit["skipped_excluded"] == 1
    assert commit["services_recorded"] == 2

    # 3. Inspect assets & provenance
    assets = c1.get(f"/api/v1/engagements/{eng_id}/assets").json()["items"]
    ip_asset = next(a for a in assets if a["asset_type"] == "ip" and a["canonical_value"] == "192.0.2.10")
    detail = c1.get(f"/api/v1/engagements/{eng_id}/assets/{ip_asset['id']}").json()
    assert len(detail["activities"]) >= 1
    assert len(detail["relationships"]) >= 2

    # 4. Create finding + attach evidence + verify SHA-256 integrity
    finding = c1.post(
        f"/api/v1/engagements/{eng_id}/findings",
        json={
            "title": "Exposed OpenSSH 9.6 on gateway",
            "severity": "low",
            "validation_status": "confirmed",
            "asset_id": ip_asset["id"],
            "description": "Verified port 22 open from external vantage.",
        },
    ).json()
    assert finding["validation_status"] == "confirmed"

    ev = c1.post(
        f"/api/v1/engagements/{eng_id}/evidence",
        files={"file": ("ssh-banner.txt", b"SSH-2.0-OpenSSH_9.6\n", "text/plain")},
        data={"evidence_type": "terminal_output", "finding_id": finding["id"]},
    ).json()
    ver = c1.post(f"/api/v1/engagements/{eng_id}/evidence/{ev['id']}/verify").json()
    assert ver["verified"] is True

    # 5. Full-text search via FTS5
    search_res = c1.get("/api/v1/search", params={"q": "OpenSSH", "engagement_id": eng_id}).json()
    assert search_res["total"] >= 1

    # 6. Ask AI assistant
    ai_res = c1.post(
        "/api/v1/ai/ask",
        json={"engagement_id": eng_id, "question": "Summarize OpenSSH findings"},
    ).json()
    assert ai_res["cloud_used"] is False
    assert len(ai_res["citations"]) >= 1

    # 7. Export backup and restore into a clean installation (inst2)
    backup_bytes = c1.get("/api/v1/backup/export").content
    assert len(backup_bytes) > 100

    # Copy vault.key to inst2 (OS key is required to decrypt encrypted evidence vault)
    inst2_data = tmp_path / "inst2"
    inst2_data.mkdir(parents=True, exist_ok=True)
    (inst2_data / "vault.key").write_bytes((tmp_path / "inst1" / "vault.key").read_bytes())

    app2 = create_app(AppSettings(data_dir=inst2_data))
    c2 = make_authed_client(app2)

    restore_res = c2.post(
        "/api/v1/backup/restore",
        files={"file": ("backup.zip", backup_bytes, "application/zip")},
    )
    assert restore_res.status_code == 200
    assert restore_res.json()["restored"] is True

    restored_engs = c2.get("/api/v1/engagements").json()
    assert len(restored_engs) == 1
    assert restored_engs[0]["name"] == "E2E Assessment"

    ver2 = c2.post(f"/api/v1/engagements/{eng_id}/evidence/{ev['id']}/verify").json()
    assert ver2["verified"] is True
