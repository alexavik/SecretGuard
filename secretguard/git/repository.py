"""Git repository metadata, tracked file scanning, and baseline comparison."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import threading
from typing import Dict, List, Optional, Tuple
import uuid

from git import InvalidGitRepositoryError, NoSuchPathError, Repo
from git.exc import GitCommandError

from secretguard.core.models import Finding, ScanResult
from secretguard.core.scanner import ProgressCallback, SecretScanner

_REMOTE_CREDS_RE = re.compile(r"([a-zA-Z0-9+.\-]+://)([^:@/\s]+:[^@/\s]+@)")


@dataclass
class GitRepoInfo:
    """Safe metadata about a Git repository."""

    is_git_repo: bool
    root_path: str
    branch: Optional[str] = None
    head_commit: Optional[str] = None
    has_commits: bool = False
    is_dirty: bool = False
    remote_url: Optional[str] = None


@dataclass
class ScanComparison:
    """Comparison between a baseline scan and a current scan by fingerprint."""

    new_findings: List[Finding] = field(default_factory=list)
    resolved_findings: List[Finding] = field(default_factory=list)
    persistent_findings: List[Finding] = field(default_factory=list)


def _sanitize_remote(url: str) -> str:
    return _REMOTE_CREDS_RE.sub(r"\1***@", url)


def open_repo(path: Path) -> Optional[Repo]:
    """Safely open a Git repository at or above `path`, or return None."""
    try:
        return Repo(str(path.expanduser().resolve()), search_parent_directories=True)
    except (InvalidGitRepositoryError, NoSuchPathError, OSError):
        return None


def is_git_repository(path: Path) -> bool:
    """Return True if `path` resides inside a valid Git repository."""
    return open_repo(path) is not None


def get_repo_info(path: Path) -> GitRepoInfo:
    """Inspect non-sensitive Git repository metadata."""
    resolved = path.expanduser().resolve()
    repo = open_repo(resolved)
    if repo is None:
        return GitRepoInfo(is_git_repo=False, root_path=str(resolved))

    root = str(Path(repo.working_tree_dir).resolve()) if repo.working_tree_dir else str(resolved)
    branch: Optional[str] = None
    head_commit: Optional[str] = None
    has_commits = False

    try:
        if not repo.head.is_detached:
            branch = repo.active_branch.name
    except (TypeError, ValueError, GitCommandError):
        branch = "HEAD"

    try:
        if repo.head.is_valid():
            head_commit = repo.head.commit.hexsha[:12]
            has_commits = True
    except (ValueError, GitCommandError):
        has_commits = False

    remote_url: Optional[str] = None
    try:
        if repo.remotes:
            remote_url = _sanitize_remote(repo.remotes[0].url)
    except (GitCommandError, IndexError, ValueError):
        remote_url = None

    try:
        dirty = repo.is_dirty(untracked_files=True)
    except GitCommandError:
        dirty = False

    return GitRepoInfo(
        is_git_repo=True,
        root_path=root,
        branch=branch,
        head_commit=head_commit,
        has_commits=has_commits,
        is_dirty=dirty,
        remote_url=remote_url,
    )


def scan_tracked_files(
    repo_path: Path,
    scanner: SecretScanner,
    scan_id: Optional[str] = None,
    include_untracked: bool = False,
    cancel_event: Optional[threading.Event] = None,
    progress_cb: Optional[ProgressCallback] = None,
) -> ScanResult:
    """Scan Git-tracked files (and optionally untracked non-ignored files)."""
    info = get_repo_info(repo_path)
    repo = open_repo(repo_path)
    if repo is None or not info.is_git_repo:
        result = scanner.scan_target(
            repo_path,
            scan_id=scan_id,
            scan_mode="directory",
            cancel_event=cancel_event,
            progress_cb=progress_cb,
        )
        return result

    root = Path(info.root_path)
    tracked_paths: List[str] = []
    try:
        tracked_output = repo.git.ls_files()
        tracked_paths.extend(p for p in tracked_output.splitlines() if p.strip())
        if include_untracked:
            untracked_output = repo.git.ls_files("--others", "--exclude-standard")
            tracked_paths.extend(p for p in untracked_output.splitlines() if p.strip())
    except GitCommandError:
        result = scanner.scan_target(
            root,
            scan_id=scan_id,
            scan_mode="git_working_tree",
            cancel_event=cancel_event,
            progress_cb=progress_cb,
        )
        result.is_git_repo = True
        result.git_branch = info.branch
        result.git_commit = info.head_commit
        return result

    blobs: List[Tuple[str, str]] = []
    for rel in dict.fromkeys(tracked_paths):
        full_path = (root / rel).resolve()
        try:
            full_path.relative_to(root)
        except ValueError:
            continue
        if not full_path.is_file() or full_path.is_symlink():
            continue
        if full_path.stat().st_size > scanner.settings.max_file_size_bytes:
            continue
        try:
            content = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        blobs.append((rel, content))

    result = scanner.scan_text_blobs(
        blobs=blobs,
        target_path=str(root),
        scan_id=scan_id or uuid.uuid4().hex[:16],
        scan_mode="git_tracked",
        cancel_event=cancel_event,
    )
    result.is_git_repo = True
    result.git_branch = info.branch
    result.git_commit = info.head_commit
    return result


def compare_scans(baseline: ScanResult, current: ScanResult) -> ScanComparison:
    """Compare findings across two scans using deterministic SHA-256 fingerprints."""
    base_map: Dict[str, Finding] = {f.fingerprint: f for f in baseline.findings}
    curr_map: Dict[str, Finding] = {f.fingerprint: f for f in current.findings}

    new_findings = [f for fp, f in curr_map.items() if fp not in base_map]
    resolved_findings = [f for fp, f in base_map.items() if fp not in curr_map]
    persistent_findings = [f for fp, f in curr_map.items() if fp in base_map]

    return ScanComparison(
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        persistent_findings=persistent_findings,
    )
