"""Staged Git change scanning and optional pre-commit hook installation."""

from __future__ import annotations

from pathlib import Path
import stat
import threading
from typing import List, Optional, Tuple
import uuid

from git.exc import GitCommandError

from secretguard.core.models import ScanResult
from secretguard.core.scanner import SecretScanner
from .repository import get_repo_info, open_repo


def scan_staged_changes(
    repo_path: Path,
    scanner: SecretScanner,
    scan_id: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
) -> ScanResult:
    """
    Scan only staged changes (index blobs) in a Git repository.

    Handles both normal repositories and newly initialized repositories with
    no commits yet (unborn HEAD).
    """
    info = get_repo_info(repo_path)
    repo = open_repo(repo_path)
    if repo is None or not info.is_git_repo:
        raise ValueError(f"Not a Git repository: {repo_path}")

    staged_files: List[str] = []
    try:
        if info.has_commits:
            out = repo.git.diff("--cached", "--name-only", "--diff-filter=ACMR")
            staged_files = [line.strip() for line in out.splitlines() if line.strip()]
        else:
            # Unborn HEAD: read paths directly from index entries
            staged_files = sorted(
                {str(path) for (path, _stage) in repo.index.entries.keys()}
            )
    except GitCommandError:
        staged_files = []

    blobs: List[Tuple[str, str]] = []
    for rel_path in staged_files:
        if cancel_event and cancel_event.is_set():
            break
        try:
            raw_content = repo.git.show(f":{rel_path}")
        except GitCommandError:
            continue
        if len(raw_content.encode("utf-8", errors="ignore")) > scanner.settings.max_file_size_bytes:
            continue
        blobs.append((rel_path, raw_content))

    result = scanner.scan_text_blobs(
        blobs=blobs,
        target_path=info.root_path,
        scan_id=scan_id or uuid.uuid4().hex[:16],
        scan_mode="git_staged",
        cancel_event=cancel_event,
    )
    result.is_git_repo = True
    result.git_branch = info.branch
    result.git_commit = info.head_commit
    return result


def install_pre_commit_hook(
    repo_path: Path,
    block_on_findings: bool = True,
) -> Path:
    """
    Install an explicit local Git pre-commit hook for SecretGuard.

    Only blocks commits when `block_on_findings` is True.
    """
    repo = open_repo(repo_path)
    if repo is None:
        raise ValueError(f"Not a Git repository: {repo_path}")

    hooks_dir = Path(repo.git_dir) / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    fail_flag = "--fail-on-findings" if block_on_findings else "--no-fail-on-findings"
    script = (
        "#!/usr/bin/env sh\n"
        "# Installed by SecretGuard (local-first secret protection)\n"
        f"secretguard scan --staged {fail_flag}\n"
    )
    hook_path.write_text(script, encoding="utf-8")
    current_mode = hook_path.stat().st_mode
    hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path
