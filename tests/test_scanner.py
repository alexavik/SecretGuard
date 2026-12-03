"""Tests for file discovery, exclusions, binary filtering, and SecretScanner."""

from pathlib import Path
import threading

from secretguard.config.settings import SecretGuardSettings
from secretguard.core.models import ScanStatus
from secretguard.core.scanner import SecretScanner


def test_scanner_respects_exclusions_binary_and_size_limits(tmp_path: Path):
    # Excluded node_modules
    nm = tmp_path / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text('const k = "ghp_' + 'A' * 36 + '";\n', encoding="utf-8")

    # .secretguardignore target
    (tmp_path / ".secretguardignore").write_text("ignored_dir/\n*.secret.txt\n", encoding="utf-8")
    ignored_dir = tmp_path / "ignored_dir"
    ignored_dir.mkdir()
    (ignored_dir / "creds.py").write_text('API_KEY = "AIza' + 'B' * 35 + '"\n', encoding="utf-8")
    (tmp_path / "notes.secret.txt").write_text('API_KEY = "AIza' + 'C' * 35 + '"\n', encoding="utf-8")

    # Binary file containing null bytes
    (tmp_path / "blob.dat").write_bytes(b"\x00\x01\x02AKIA1234567890ABCDEF\x00")

    # Oversized file (> 2KB limit in test settings)
    (tmp_path / "huge.txt").write_text("x = 1\n" * 1000, encoding="utf-8")

    # Genuine scannable file
    src = tmp_path / "src"
    src.mkdir()
    synthetic_key = "AIza" + "SyD1234567890AbCdEfGhIjKlMnOpQrStUv"
    (src / "app.py").write_text(f'MAPS_API_KEY = "{synthetic_key}"\n', encoding="utf-8")

    settings = SecretGuardSettings(max_file_size_bytes=2048)
    scanner = SecretScanner(settings=settings)
    result = scanner.scan_target(tmp_path)

    assert result.status == ScanStatus.COMPLETED
    # Scanned: .secretguardignore + src/app.py; skipped: node_modules, ignored_dir, notes.secret.txt, blob.dat, huge.txt
    assert result.summary.total_files_scanned == 2
    assert result.summary.total_files_skipped >= 4
    assert result.summary.total_findings == 1
    assert result.findings[0].file_path == "src/app.py"
    assert synthetic_key not in result.findings[0].masked_evidence


def test_scanner_supports_cancellation(tmp_path: Path):
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text(f"val = {i}\n", encoding="utf-8")

    scanner = SecretScanner()
    cancel_event = threading.Event()
    cancel_event.set()

    result = scanner.scan_target(tmp_path, cancel_event=cancel_event)
    assert result.status == ScanStatus.CANCELLED
