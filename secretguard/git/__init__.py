"""Git repository intelligence: tracked, staged, history, and baseline comparison."""

from .history import scan_git_history
from .repository import (
    GitRepoInfo,
    ScanComparison,
    compare_scans,
    get_repo_info,
    is_git_repository,
    scan_tracked_files,
)
from .staged import install_pre_commit_hook, scan_staged_changes

__all__ = [
    "GitRepoInfo",
    "ScanComparison",
    "compare_scans",
    "get_repo_info",
    "is_git_repository",
    "scan_tracked_files",
    "scan_staged_changes",
    "install_pre_commit_hook",
    "scan_git_history",
]
