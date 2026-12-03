"""CLI tests using Typer CliRunner."""

import json
from pathlib import Path

from typer.testing import CliRunner

from secretguard.cli.commands import app

runner = CliRunner()


def test_cli_version_and_rules():
    res_ver = runner.invoke(app, ["version"])
    assert res_ver.exit_code == 0
    assert "SecretGuard v1.0.0" in res_ver.stdout

    res_rules = runner.invoke(app, ["rules", "list"])
    assert res_rules.exit_code == 0
    assert "SG-CLOUD-001" in res_rules.stdout


def test_cli_scan_json_and_exit_codes(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SECRETGUARD_DB_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "main.py").write_text("print('hello world')\n", encoding="utf-8")

    res_clean = runner.invoke(app, ["scan", str(clean_dir), "--format", "json", "--no-save"])
    assert res_clean.exit_code == 0
    payload_clean = json.loads(res_clean.stdout)
    assert payload_clean["scan"]["summary"]["total_findings"] == 0

    dirty_dir = tmp_path / "dirty"
    dirty_dir.mkdir()
    raw_key = "AKIA" + "7766554433221100"
    (dirty_dir / "secrets.py").write_text(f'KEY = "{raw_key}"\n', encoding="utf-8")

    out_report = tmp_path / "report.sarif"
    res_dirty = runner.invoke(
        app,
        [
            "scan",
            str(dirty_dir),
            "--format",
            "sarif",
            "--output",
            str(out_report),
            "--quiet",
        ],
    )
    assert res_dirty.exit_code == 1
    assert out_report.is_file()
    sarif_text = out_report.read_text(encoding="utf-8")
    assert raw_key not in sarif_text
    assert json.loads(sarif_text)["version"] == "2.1.0"

    res_hist = runner.invoke(app, ["history"])
    assert res_hist.exit_code == 0
    assert "dirty" in res_hist.stdout
