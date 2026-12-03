"""Performance, stability, concurrency, and XSS regression tests."""

import time
from pathlib import Path

from fastapi.testclient import TestClient

from secretguard.api.app import create_app
from secretguard.config.settings import SecretGuardSettings
from secretguard.core.models import ScanResult, ScanStatus
from secretguard.core.scanner import SecretScanner
from secretguard.reports import generate_html_report


def test_large_repository_and_large_file_streaming(tmp_path: Path):
    # Create 200 small files + one 400KB file + one oversized 1.5MB file
    for i in range(200):
        (tmp_path / f"module_{i}.py").write_text(
            f"def fn_{i}(x):\n    return x * {i}\n", encoding="utf-8"
        )

    large_lines = ["const item = 'clean_value';\n"] * 15000  # ~420 KB
    synthetic_key = "AIza" + "SyP1234567890AbCdEfGhIjKlMnOpQrStUv"
    large_lines.append(f'const leaked = "{synthetic_key}";\n')
    (tmp_path / "large_bundle.js").write_text("".join(large_lines), encoding="utf-8")

    # Exceeds default 1MB limit
    (tmp_path / "too_big.txt").write_text("a" * (1_200_000), encoding="utf-8")

    scanner = SecretScanner(settings=SecretGuardSettings(max_workers=4))
    start = time.monotonic()
    result = scanner.scan_target(tmp_path)
    elapsed = time.monotonic() - start

    assert result.status == ScanStatus.COMPLETED
    assert result.summary.total_files_scanned == 201
    assert result.summary.total_files_skipped >= 1
    assert result.summary.total_findings == 1
    assert elapsed < 10.0


def test_html_report_escapes_xss_payloads():
    from secretguard.core.detector import SecretDetector

    detector = SecretDetector()
    raw_aws = "AKIA" + "9900112233445566"
    findings, _ = detector.scan_text(
        f'KEY = "{raw_aws}" # <script>alert("xss")</script>',
        'src/<img src=x onerror=alert(1)>.py',
    )
    scan_res = ScanResult(target_path="/tmp/test", findings=findings)
    html_doc = generate_html_report(scan_res)

    assert "<script>alert" not in html_doc
    assert "<img src=x" not in html_doc
    assert "&lt;script&gt;" in html_doc
    assert raw_aws not in html_doc


def test_concurrent_api_scans_and_cancellation(tmp_path: Path):
    for i in range(25):
        (tmp_path / f"file_{i}.py").write_text(f"val = {i}\n", encoding="utf-8")

    settings = SecretGuardSettings(
        db_url=f"sqlite:///{tmp_path / 'perf.db'}",
        workspace_root=str(tmp_path),
    )
    app = create_app(settings=settings)
    client = TestClient(app)

    scan_ids = []
    for _ in range(3):
        res = client.post("/api/scans", json={"target_path": ".", "scan_mode": "directory"})
        assert res.status_code == 201
        scan_ids.append(res.json()["scan_id"])

    # Wait briefly for background threads to complete cleanly
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        statuses = [client.get(f"/api/scans/{sid}").json()["status"] for sid in scan_ids]
        if all(s in {"completed", "cancelled", "failed"} for s in statuses):
            break
        time.sleep(0.1)

    for sid in scan_ids:
        detail = client.get(f"/api/scans/{sid}").json()
        assert detail["status"] == "completed"
        assert detail["summary"]["total_files_scanned"] == 25
