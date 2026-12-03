"""Integration and security regression tests for FastAPI, SQLite, reports, and AI."""

import json
from pathlib import Path
from typing import Dict, List

from fastapi.testclient import TestClient

from secretguard.api.app import create_app
from secretguard.config.settings import SecretGuardSettings
from secretguard.database.connection import DatabaseManager
from secretguard.intelligence.provider import AIProvider


class FakeAIProvider(AIProvider):
    """Deterministic mock AI provider that verifies no raw secret is ever passed."""

    def __init__(self, forbidden_secrets: List[str]) -> None:
        self.forbidden_secrets = forbidden_secrets

    def chat_completion(self, messages: List[Dict[str, str]]) -> str:
        joined = json.dumps(messages)
        for sec in self.forbidden_secrets:
            assert sec not in joined, "Raw secret leaked into AI prompt!"
        user_msg = messages[-1]["content"]
        if "executive_summary" in user_msg:
            return json.dumps(
                {
                    "executive_summary": "Detected sanitized secret exposures requiring rotation.",
                    "grouped_risks": ["Cloud access keys"],
                    "investigation_priority": ["Critical/High findings first"],
                    "recommended_actions": ["Rotate exposed credentials immediately"],
                }
            )
        if "Developer Question:" in user_msg:
            return json.dumps(
                {
                    "answer": "Prioritize rotating the exposed cloud key first.",
                    "referenced_finding_ids": [],
                }
            )
        return json.dumps(
            {
                "explanation": "Matched a known credential pattern.",
                "security_implications": "Could allow unauthorized API usage if active.",
                "false_positive_likelihood": "low",
                "false_positive_reasoning": "Matches strong credential prefix in app config.",
                "remediation_steps": ["Revoke key", "Use environment variables"],
                "secure_code_alternative": "os.getenv('API_KEY')",
            }
        )


def test_full_api_workflow_and_privacy_guarantees(tmp_path: Path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    raw_aws = "AKIA" + "445566778899AABB"
    raw_gh = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    # Filename with HTML metacharacters test in HTML report via content
    (workspace / "config.py").write_text(
        f'AWS_KEY = "{raw_aws}"\nGH_TOKEN = "{raw_gh}"\n# <script>alert(1)</script>\n',
        encoding="utf-8",
    )

    db_path = tmp_path / "test_sg.db"
    settings = SecretGuardSettings(
        db_url=f"sqlite:///{db_path}",
        workspace_root=str(workspace),
        ai_enabled=True,
        ai_api_key="super-secret-provider-key-never-expose",
        api_token="",
    )
    app = create_app(
        settings=settings,
        ai_provider=FakeAIProvider(forbidden_secrets=[raw_aws, raw_gh]),
    )
    client = TestClient(app)

    # 1. Health & Overview
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"

    # 2. Path traversal protection
    traversal = client.post(
        "/api/scans", json={"target_path": "../outside", "sync": True}
    )
    assert traversal.status_code == 403

    browse_ok = client.get("/api/workspace/browse", params={"path": "."})
    assert browse_ok.status_code == 200

    # 3. Start scan
    scan_resp = client.post(
        "/api/scans", json={"target_path": ".", "scan_mode": "directory", "sync": True}
    )
    assert scan_resp.status_code == 201
    scan_id = scan_resp.json()["scan_id"]

    # 4. Retrieve scan and findings
    scan_detail = client.get(f"/api/scans/{scan_id}")
    assert scan_detail.status_code == 200
    assert scan_detail.json()["summary"]["total_findings"] == 2

    findings_resp = client.get("/api/findings", params={"scan_id": scan_id})
    assert findings_resp.status_code == 200
    items = findings_resp.json()["items"]
    assert len(items) == 2
    finding_id = items[0]["finding_id"]

    # Ensure raw secrets never appear in API responses
    raw_blob = json.dumps(scan_detail.json()) + json.dumps(findings_resp.json())
    assert raw_aws not in raw_blob
    assert raw_gh not in raw_blob

    # 5. AI analysis, summary, and Q&A
    ai_resp = client.post(
        f"/api/findings/{finding_id}/analyze", json={"mode": "explain"}
    )
    assert ai_resp.status_code == 200
    assert ai_resp.json()["analysis"]["false_positive_likelihood"] == "low"

    sum_resp = client.post(f"/api/scans/{scan_id}/summarize")
    assert sum_resp.status_code == 200
    assert "executive_summary" in sum_resp.json()

    ask_resp = client.post(
        f"/api/scans/{scan_id}/ask", json={"question": "What should I rotate first?"}
    )
    assert ask_resp.status_code == 200
    assert "answer" in ask_resp.json()

    # 6. Suppression requires reason
    bad_supp = client.post(f"/api/findings/{finding_id}/suppress", json={"reason": ""})
    assert bad_supp.status_code == 422

    ok_supp = client.post(
        f"/api/findings/{finding_id}/suppress",
        json={"reason": "Synthetic fixture rotated in test environment"},
    )
    assert ok_supp.status_code == 200
    assert ok_supp.json()["is_suppressed"] is True

    # 7. Reports (JSON, HTML, SARIF) contain no raw secrets
    for fmt in ("json", "html", "sarif"):
        rep = client.get(f"/api/reports/{scan_id}", params={"format": fmt})
        assert rep.status_code == 200
        assert raw_aws not in rep.text
        assert raw_gh not in rep.text
        if fmt == "sarif":
            sarif_data = json.loads(rep.text)
            assert sarif_data["version"] == "2.1.0"

    # 8. Settings never expose API keys
    get_set = client.get("/api/settings")
    assert get_set.status_code == 200
    assert "ai_api_key" not in get_set.json()
    assert get_set.json()["ai_api_key_configured"] is True
    assert "super-secret-provider-key-never-expose" not in get_set.text

    put_set = client.put("/api/settings", json={"entropy_threshold": 4.6})
    assert put_set.status_code == 200
    assert put_set.json()["entropy_threshold"] == 4.6
    assert "ai_api_key" not in put_set.json()

    # 9. Cancel endpoint on completed scan returns cleanly
    cancel_resp = client.post(f"/api/scans/{scan_id}/cancel")
    assert cancel_resp.status_code == 200


def test_corrupted_sqlite_file_recovers_gracefully(tmp_path: Path):
    db_file = tmp_path / "corrupt.db"
    db_file.write_bytes(b"not a valid sqlite database file at all")

    mgr = DatabaseManager(db_url=f"sqlite:///{db_file}")
    items, total = mgr.list_scans()
    assert items == []
    assert total == 0


def test_serves_built_frontend_spa(tmp_path: Path):
    dist_index = Path(__file__).resolve().parents[1] / "frontend" / "dist" / "index.html"
    if not dist_index.is_file():
        return
    settings = SecretGuardSettings(db_url=f"sqlite:///{tmp_path / 'spa.db'}")
    app = create_app(settings=settings)
    client = TestClient(app)
    res = client.get("/")
    assert res.status_code == 200
    assert '<div id="root"></div>' in res.text

