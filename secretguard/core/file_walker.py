"""Safe file discovery, binary filtering, and symlink-restricted traversal."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from secretguard.config.exclusions import (
    DEFAULT_EXCLUDED_DIRS,
    DEFAULT_EXCLUDED_EXTENSIONS,
    DEFAULT_EXCLUDED_FILENAMES,
    IgnoreMatcher,
    load_ignore_patterns,
)

_TEXT_WHITESPACE = {9, 10, 12, 13}


@dataclass
class DiscoveredFiles:
    """Result of safe file discovery under a target root."""

    root: Path
    files: List[Path]
    skipped_count: int = 0
    errors: List[str] = None

    def __post_init__(self) -> None:
        if self.errors is None:
            self.errors = []


def is_binary_file(file_path: Path, sample_size: int = 8192) -> bool:
    """Detect whether a file is binary by inspecting its leading bytes."""
    try:
        with file_path.open("rb") as fh:
            chunk = fh.read(sample_size)
    except OSError:
        return True

    if not chunk:
        return False
    if b"\x00" in chunk:
        return True

    # Count non-printable ASCII control bytes excluding common whitespace
    control_bytes = sum(
        1 for b in chunk if b < 32 and b not in _TEXT_WHITESPACE
    )
    if (control_bytes / len(chunk)) > 0.15:
        return True

    try:
        chunk.decode("utf-8")
        return False
    except UnicodeDecodeError:
        # Allow latin-1 text files if control byte ratio is very low
        return (control_bytes / len(chunk)) > 0.05


def is_within_root(candidate: Path, root: Path) -> bool:
    """Verify that resolved candidate path does not escape the resolved root."""
    try:
        candidate.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def discover_files(
    target: Path,
    max_file_size_bytes: int = 1_048_576,
    custom_exclusions: Iterable[str] = (),
    follow_symlinks: bool = False,
) -> DiscoveredFiles:
    """
    Safely discover scannable text files under `target`.

    Respects .gitignore, .secretguardignore, built-in exclusions, size limits,
    binary detection, and symlink boundaries.
    """
    resolved_target = target.expanduser().resolve()
    if not resolved_target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    if resolved_target.is_file():
        if target.is_symlink() and not follow_symlinks:
            return DiscoveredFiles(root=resolved_target.parent, files=[], skipped_count=1)
        try:
            size = resolved_target.stat().st_size
        except OSError as exc:
            return DiscoveredFiles(
                root=resolved_target.parent, files=[], skipped_count=1, errors=[str(exc)]
            )
        if size > max_file_size_bytes or is_binary_file(resolved_target):
            return DiscoveredFiles(root=resolved_target.parent, files=[], skipped_count=1)
        return DiscoveredFiles(root=resolved_target.parent, files=[resolved_target])

    if not resolved_target.is_dir():
        raise ValueError(f"Scan target is neither file nor directory: {target}")

    ignore_patterns = load_ignore_patterns(resolved_target)
    ignore_patterns.extend(p for p in custom_exclusions if p)
    matcher = IgnoreMatcher(
        root=resolved_target,
        patterns=ignore_patterns,
        excluded_dirs=DEFAULT_EXCLUDED_DIRS,
        excluded_extensions=DEFAULT_EXCLUDED_EXTENSIONS,
        excluded_filenames=DEFAULT_EXCLUDED_FILENAMES,
    )

    discovered: List[Path] = []
    skipped = 0
    errors: List[str] = []

    for dirpath, dirnames, filenames in os.walk(
        resolved_target, topdown=True, followlinks=False
    ):
        current_dir = Path(dirpath)

        # Prune excluded or symlinked subdirectories in-place
        kept_dirs: List[str] = []
        for dname in sorted(dirnames):
            sub_path = current_dir / dname
            if sub_path.is_symlink() and not follow_symlinks:
                skipped += 1
                continue
            if not is_within_root(sub_path, resolved_target):
                skipped += 1
                continue
            if matcher.is_dir_excluded(sub_path):
                skipped += 1
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_dir / fname
            if fpath.is_symlink() and not follow_symlinks:
                skipped += 1
                continue
            if not is_within_root(fpath, resolved_target):
                skipped += 1
                continue
            if matcher.is_file_excluded(fpath):
                skipped += 1
                continue
            try:
                size = fpath.stat().st_size
            except OSError as exc:
                errors.append(f"{fpath}: {exc}")
                skipped += 1
                continue
            if size == 0 or size > max_file_size_bytes:
                skipped += 1
                continue
            if is_binary_file(fpath):
                skipped += 1
                continue
            discovered.append(fpath)

    return DiscoveredFiles(
        root=resolved_target,
        files=discovered,
        skipped_count=skipped,
        errors=errors,
    )
