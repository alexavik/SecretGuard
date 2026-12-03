"""Optional bounded Git commit history secret scanner."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import threading
from typing import Dict, List, Optional, Set
import uuid

from git.exc import GitCommandError

from secretguard.core.models import Finding, ScanResult, ScanStatus, utc_now_iso
from secretguard.core.scanner import SecretScanner, build_summary
from .repository import get_repo_info, open_repo


def scan_git_history(
    repo_path: Path,
    scanner: SecretScanner,
    max_commits: Optional[int] = None,
    scan_id: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
) -> ScanResult:
    """
    Scan Git commit history (bounded by `max_commits`) to identify historical
    secret introductions, commit references, and whether findings remain present.
    """
    info = get_repo_info(repo_path)
    repo = open_repo(repo_path)
    if repo is None or not info.is_git_repo:
        raise ValueError(f"Not a Git repository: {repo_path}")

    active_scan_id = scan_id or uuid.uuid4().hex[:16]
    commit_limit = max_commits or scanner.settings.max_git_commits

    if not info.has_commits:
        return ScanResult(
            scan_id=active_scan_id,
            target_path=info.root_path,
            scan_mode="git_history",
            status=ScanStatus.COMPLETED,
            completed_at=utc_now_iso(),
            is_git_repo=True,
            git_branch=info.branch,
            git_commit=None,
            ai_enabled=scanner.settings.ai_enabled,
        )

    # First collect current working tree fingerprints so we know which historical
    # secrets are still present vs already removed.
    current_result = scanner.scan_target(
        Path(info.root_path),
        scan_id=active_scan_id,
        cancel_event=cancel_event,
    )
    current_fingerprints: Set[str] = {f.fingerprint for f in current_result.findings}

    findings_by_fp: Dict[str, Finding] = {}
    scanned_commits = 0
    total_lines = 0
    cancelled = False

    try:
        commits = list(repo.iter_commits(max_count=commit_limit))
    except GitCommandError:
        commits = []

    # Traverse oldest -> newest so first_seen records earliest commit
    for commit in reversed(commits):
        if cancel_event and cancel_event.is_set():
            cancelled = True
            break
        scanned_commits += 1
        commit_sha = commit.hexsha[:12]
        author = f"{commit.author.name}" if commit.author else "unknown"
        commit_dt = datetime.fromtimestamp(commit.authored_date, tz=timezone.utc).isoformat()

        added_by_file = _extract_added_lines_by_file(commit)
        for rel_path, added_text in added_by_file.items():
            if not added_text:
                continue
            commit_findings, line_cnt = scanner.detector.scan_text(
                text=added_text,
                file_path=rel_path,
                scan_id=active_scan_id,
            )
            total_lines += line_cnt
            for finding in commit_findings:
                finding.commit_hash = commit_sha
                finding.commit_author = author
                finding.commit_date = commit_dt
                finding.first_seen = commit_dt
                finding.still_present = finding.fingerprint in current_fingerprints
                if finding.fingerprint not in findings_by_fp:
                    findings_by_fp[finding.fingerprint] = finding

    # Include any uncommitted/present findings not seen in commit history
    for finding in current_result.findings:
        if finding.fingerprint not in findings_by_fp:
            finding.still_present = True
            findings_by_fp[finding.fingerprint] = finding

    all_findings = list(findings_by_fp.values())
    summary = build_summary(
        findings=all_findings,
        total_discovered=scanned_commits,
        total_scanned=scanned_commits,
        total_skipped=0,
        total_lines=total_lines + current_result.summary.total_lines_scanned,
        duration_ms=current_result.summary.duration_ms,
    )

    return ScanResult(
        scan_id=active_scan_id,
        target_path=info.root_path,
        scan_mode="git_history",
        status=ScanStatus.CANCELLED if cancelled else ScanStatus.COMPLETED,
        completed_at=utc_now_iso(),
        is_git_repo=True,
        git_branch=info.branch,
        git_commit=info.head_commit,
        ai_enabled=scanner.settings.ai_enabled,
        summary=summary,
        findings=all_findings,
    )


def _extract_added_lines_by_file(commit) -> Dict[str, str]:
    """Extract added lines per file for a commit without executing repo code."""
    added_map: Dict[str, List[str]] = {}
    try:
        if commit.parents:
            diffs = commit.parents[0].diff(commit, create_patch=True)
            for diff in diffs:
                rel_path = diff.b_path or diff.a_path
                if not rel_path:
                    continue
                raw_patch = diff.diff
                if isinstance(raw_patch, bytes):
                    patch_text = raw_patch.decode("utf-8", errors="replace")
                else:
                    patch_text = str(raw_patch or "")
                lines = [
                    ln[1:]
                    for ln in patch_text.splitlines()
                    if ln.startswith("+") and not ln.startswith("+++")
                ]
                if lines:
                    added_map.setdefault(rel_path, []).extend(lines)
        else:
            # Root commit: inspect blobs in tree
            for item in commit.tree.traverse():
                if getattr(item, "type", None) != "blob":
                    continue
                if item.size > 512_000:
                    continue
                raw = item.data_stream.read()
                if b"\x00" in raw[:4096]:
                    continue
                added_map[item.path] = raw.decode("utf-8", errors="replace").splitlines()
    except Exception:
        return {}

    return {path: "\n".join(lines) for path, lines in added_map.items()}
