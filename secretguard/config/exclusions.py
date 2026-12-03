"""Default exclusions and .gitignore / .secretguardignore matching."""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Iterable, List, Set

DEFAULT_EXCLUDED_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    ".env_venv",
    "__pycache__",
    "pycache",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "dist",
    "build",
    "coverage",
    "htmlcov",
    ".next",
    ".nuxt",
    ".vite",
    "target",
    "vendor",
    ".eggs",
    ".idea",
    ".vscode",
    "site-packages",
}

DEFAULT_EXCLUDED_EXTENSIONS: Set[str] = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".bmp",
    ".ico",
    ".tiff",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".mp3",
    ".mp4",
    ".wav",
    ".avi",
    ".mov",
    ".mkv",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".o",
    ".a",
    ".pyc",
    ".pyo",
    ".pyd",
    ".class",
    ".jar",
    ".war",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".wasm",
    ".whl",
}

DEFAULT_EXCLUDED_FILENAMES: Set[str] = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "poetry.lock",
    "Pipfile.lock",
    "composer.lock",
    "Gemfile.lock",
    "requirements.lock",
    ".DS_Store",
    "Thumbs.db",
}


def load_ignore_patterns(root: Path) -> List[str]:
    """Load ignore patterns from .gitignore and .secretguardignore if present."""
    patterns: List[str] = []
    for filename in (".gitignore", ".secretguardignore"):
        ignore_file = root / filename
        if not ignore_file.is_file() or ignore_file.is_symlink():
            continue
        try:
            content = ignore_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("!"):
                continue
            patterns.append(line)
    return patterns


class IgnoreMatcher:
    """Evaluates whether a directory or file path should be skipped during scanning."""

    def __init__(
        self,
        root: Path,
        patterns: Iterable[str] = (),
        excluded_dirs: Iterable[str] = DEFAULT_EXCLUDED_DIRS,
        excluded_extensions: Iterable[str] = DEFAULT_EXCLUDED_EXTENSIONS,
        excluded_filenames: Iterable[str] = DEFAULT_EXCLUDED_FILENAMES,
    ) -> None:
        self.root = root.resolve()
        self.excluded_dirs = {d.strip("/") for d in excluded_dirs}
        self.excluded_extensions = {e.lower() for e in excluded_extensions}
        self.excluded_filenames = set(excluded_filenames)
        self.patterns: List[str] = [p.strip() for p in patterns if p and p.strip()]

    def is_dir_excluded(self, dir_path: Path) -> bool:
        """Check if a directory should be skipped before descending into it."""
        name = dir_path.name
        if name in self.excluded_dirs or name.endswith(".egg-info"):
            return True
        rel = self._relative_posix(dir_path)
        if not rel:
            return False
        return self._matches_any_pattern(rel, is_dir=True)

    def is_file_excluded(self, file_path: Path) -> bool:
        """Check if a file should be excluded by name, extension, or ignore pattern."""
        name = file_path.name
        if name in self.excluded_filenames:
            return True
        if file_path.suffix.lower() in self.excluded_extensions:
            return True
        rel = self._relative_posix(file_path)
        if not rel:
            return False
        for part in file_path.parts:
            if part in self.excluded_dirs:
                return True
        return self._matches_any_pattern(rel, is_dir=False)

    def _relative_posix(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.root).as_posix()
        except ValueError:
            return path.name

    def _matches_any_pattern(self, rel_posix: str, is_dir: bool) -> bool:
        parts = rel_posix.split("/")
        filename = parts[-1]
        for raw_pattern in self.patterns:
            pattern = raw_pattern
            dir_only = pattern.endswith("/")
            if dir_only:
                pattern = pattern.rstrip("/")
                if not is_dir and not any(
                    fnmatch.fnmatch(p, pattern.lstrip("/")) for p in parts[:-1]
                ):
                    continue

            anchored = pattern.startswith("/")
            clean = pattern.lstrip("/")
            if not clean:
                continue

            if anchored:
                if fnmatch.fnmatch(rel_posix, clean) or (
                    is_dir and rel_posix.startswith(clean + "/")
                ):
                    return True
            else:
                if "/" in clean:
                    if fnmatch.fnmatch(rel_posix, clean) or fnmatch.fnmatch(
                        rel_posix, f"*/{clean}"
                    ):
                        return True
                else:
                    if fnmatch.fnmatch(filename, clean) or any(
                        fnmatch.fnmatch(part, clean) for part in parts
                    ):
                        return True
        return False
