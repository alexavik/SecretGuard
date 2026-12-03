"""Tests for Git repository, staged, history, and baseline scanning."""

from pathlib import Path

from git import Repo

from secretguard.core.scanner import SecretScanner
from secretguard.git import (
    compare_scans,
    get_repo_info,
    is_git_repository,
    scan_git_history,
    scan_staged_changes,
    scan_tracked_files,
)


def _init_git_repo(path: Path) -> Repo:
    repo = Repo.init(str(path))
    with repo.config_writer() as cw:
        cw.set_value("user", "name", "SecretGuard Test")
        cw.set_value("user", "email", "test@secretguard.local")
    return repo


def test_non_git_directory(tmp_path: Path):
    assert not is_git_repository(tmp_path)
    info = get_repo_info(tmp_path)
    assert info.is_git_repo is False


def test_unborn_repo_staged_scanning(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    info = get_repo_info(tmp_path)
    assert info.is_git_repo is True
    assert info.has_commits is False

    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (tmp_path / "config.py").write_text(f'TOKEN = "{token}"\n', encoding="utf-8")
    repo.index.add(["config.py"])

    scanner = SecretScanner()
    result = scan_staged_changes(tmp_path, scanner)
    assert result.summary.total_findings == 1
    assert token not in result.findings[0].masked_evidence


def test_git_history_and_tracked_scanning(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    old_aws = "AKIA" + "1111222233334444"
    active_gcp = "AIza" + "SyA9876543210ZyXwVuTsRqPoNmLkJiHgFe"

    # Commit 1: introduces old_aws
    (tmp_path / "env.py").write_text(f'AWS_KEY = "{old_aws}"\n', encoding="utf-8")
    repo.index.add(["env.py"])
    c1 = repo.index.commit("Add initial config")

    # Commit 2: replaces old_aws with active_gcp
    (tmp_path / "env.py").write_text(f'GCP_KEY = "{active_gcp}"\n', encoding="utf-8")
    repo.index.add(["env.py"])
    repo.index.commit("Switch to GCP")

    scanner = SecretScanner()
    tracked_result = scan_tracked_files(tmp_path, scanner)
    assert tracked_result.summary.total_findings == 1
    assert tracked_result.findings[0].rule_id == "SG-CLOUD-003"

    history_result = scan_git_history(tmp_path, scanner, max_commits=50)
    assert history_result.summary.total_findings == 2
    by_rule = {f.rule_id: f for f in history_result.findings}
    assert by_rule["SG-CLOUD-001"].commit_hash == c1.hexsha[:12]
    assert by_rule["SG-CLOUD-001"].still_present is False
    assert by_rule["SG-CLOUD-003"].still_present is True

    # Baseline comparison
    comparison = compare_scans(tracked_result, history_result)
    assert len(comparison.new_findings) == 1
    assert len(comparison.persistent_findings) == 1
