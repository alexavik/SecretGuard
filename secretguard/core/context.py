"""Contextual code inspection around suspicious secret matches."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import List, Sequence

_SECRET_KEYWORD_PATTERNS = {
    "API_KEY": re.compile(r"\bapi[_\-]?key\b", re.IGNORECASE),
    "SECRET": re.compile(r"\b(?:client[_\-]?)?secret(?:[_\-]?key)?\b", re.IGNORECASE),
    "TOKEN": re.compile(r"\b(?:access[_\-]?|auth[_\-]?|api[_\-]?|bot[_\-]?)?token\b", re.IGNORECASE),
    "PASSWORD": re.compile(r"\b(?:pass(?:word|wd)?|pwd)\b", re.IGNORECASE),
    "PRIVATE_KEY": re.compile(r"\bprivate[_\-]?key\b|BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY", re.IGNORECASE),
    "DATABASE_URL": re.compile(r"\b(?:database|db|postgres|mysql|mongo|redis)[_\-]?(?:url|uri|dsn|pass)\b", re.IGNORECASE),
    "AUTHORIZATION": re.compile(r"\bauthorization\b|\bbearer\b", re.IGNORECASE),
    "ACCESS_KEY": re.compile(r"\baccess[_\-]?key(?:[_\-]?id)?\b|\baws_secret\b", re.IGNORECASE),
}

_ASSIGNMENT_RE = re.compile(r"""(?:[:=]|->|=>)\s*['"`]?""")
_PLACEHOLDER_HINT_RE = re.compile(
    r"\b(?:example|sample|dummy|placeholder|changeme|fake|mock|redacted|todo|fixme)\b",
    re.IGNORECASE,
)
_NOSEC_COMMENT_RE = re.compile(r"(?:#|//|/\*)\s*(?:nosec|secretguard:ignore|gitleaks:allow)", re.IGNORECASE)
_CONFIG_EXTS = {".env", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml", ".json", ".properties", ".tf"}
_TEST_PATH_PARTS = {"test", "tests", "spec", "specs", "__tests__", "fixtures", "mocks"}


@dataclass
class ContextAnalysis:
    """Contextual signals surrounding a candidate secret match."""

    matched_keywords: List[str] = field(default_factory=list)
    has_assignment: bool = False
    has_secret_keyword: bool = False
    in_env_or_config: bool = False
    in_test_file: bool = False
    has_placeholder_hint: bool = False
    has_ignore_comment: bool = False
    tags: List[str] = field(default_factory=list)


def analyze_context(
    file_path: str,
    lines: Sequence[str],
    line_index: int,
) -> ContextAnalysis:
    """Inspect the target line and +/- 2 surrounding lines along with file metadata."""
    start = max(0, line_index - 2)
    end = min(len(lines), line_index + 3)
    current_line = lines[line_index] if 0 <= line_index < len(lines) else ""
    window_text = "\n".join(lines[start:end])

    matched_keywords: List[str] = []
    for tag, pattern in _SECRET_KEYWORD_PATTERNS.items():
        if pattern.search(window_text):
            matched_keywords.append(tag)

    has_assignment = bool(_ASSIGNMENT_RE.search(current_line))
    has_secret_keyword = len(matched_keywords) > 0

    path_obj = Path(file_path)
    filename_lower = path_obj.name.lower()
    suffix_lower = path_obj.suffix.lower()
    parts_lower = {p.lower() for p in path_obj.parts}

    in_env_or_config = (
        filename_lower.startswith(".env")
        or suffix_lower in _CONFIG_EXTS
        or "config" in filename_lower
        or "secrets" in filename_lower
    )
    in_test_file = (
        bool(parts_lower & _TEST_PATH_PARTS)
        or filename_lower.startswith("test_")
        or filename_lower.endswith("_test.py")
        or ".test." in filename_lower
        or ".spec." in filename_lower
    )

    has_placeholder_hint = bool(_PLACEHOLDER_HINT_RE.search(current_line))
    has_ignore_comment = bool(_NOSEC_COMMENT_RE.search(current_line))

    tags = list(matched_keywords)
    if has_assignment:
        tags.append("ASSIGNMENT")
    if in_env_or_config:
        tags.append("CONFIG_OR_ENV")
    if in_test_file:
        tags.append("TEST_FILE")
    if has_placeholder_hint:
        tags.append("PLACEHOLDER_HINT")
    if has_ignore_comment:
        tags.append("INLINE_IGNORE")

    return ContextAnalysis(
        matched_keywords=matched_keywords,
        has_assignment=has_assignment,
        has_secret_keyword=has_secret_keyword,
        in_env_or_config=in_env_or_config,
        in_test_file=in_test_file,
        has_placeholder_hint=has_placeholder_hint,
        has_ignore_comment=has_ignore_comment,
        tags=tags,
    )
