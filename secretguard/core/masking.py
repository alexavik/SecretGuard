"""Secret masking and deterministic SHA-256 fingerprinting."""

from __future__ import annotations

import hashlib
import re
from typing import Iterable, List, Tuple

_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN\s+[A-Z0-9\s]*PRIVATE KEY-----"
)
_INLINE_CREDENTIAL_PATTERNS = [
    re.compile(r"([a-zA-Z0-9+.\-]+://[^:\s/]+:)([^@\s/]{2,})(@)"),
    re.compile(r"(Bearer\s+)([A-Za-z0-9._\-+/=]{8,})", re.IGNORECASE),
    re.compile(r"\b(sk-[A-Za-z0-9\-_]{10,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{10,})\b"),
    re.compile(r"\b(github_pat_[A-Za-z0-9_]{10,})\b"),
    re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,})\b"),
    re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b"),
]


def mask_secret(value: str, visible_prefix: int = 4, visible_suffix: int = 4) -> str:
    """
    Mask a raw credential so the original secret can never be reconstructed.

    Guarantees at least half the token is masked and caps visible prefix/suffix.
    """
    if not value:
        return "****"

    stripped = value.strip()
    if _PRIVATE_KEY_HEADER_RE.search(stripped) or "\n" in stripped and "PRIVATE KEY" in stripped:
        header_match = _PRIVATE_KEY_HEADER_RE.search(stripped)
        header = header_match.group(0) if header_match else "PRIVATE KEY"
        return f"[{header} — REDACTED]"

    length = len(stripped)
    if length <= 4:
        return "*" * max(4, length)
    if length <= 8:
        return f"{stripped[0]}{'*' * (length - 1)}"
    if length <= 14:
        p = min(2, visible_prefix)
        s = min(2, visible_suffix)
        return f"{stripped[:p]}****{stripped[-s:]}"

    p = min(visible_prefix, max(2, length // 6))
    s = min(visible_suffix, max(2, length // 6))
    # Never expose more than 8 characters total
    if p + s > 8:
        p = 4
        s = 4
    return f"{stripped[:p]}********{stripped[-s:]}"


def mask_line(line: str, spans: Iterable[Tuple[int, int]] = ()) -> str:
    """
    Mask all given (start, end) spans in a source line and perform a defensive
    pass to ensure no other inline credentials remain visible on that line.
    """
    if not line:
        return ""

    merged = _merge_spans(
        [(max(0, s), min(len(line), e)) for s, e in spans if e > s]
    )

    if merged:
        parts: List[str] = []
        cursor = 0
        for start, end in merged:
            if start > cursor:
                parts.append(line[cursor:start])
            parts.append(mask_secret(line[start:end]))
            cursor = end
        if cursor < len(line):
            parts.append(line[cursor:])
        result = "".join(parts)
    else:
        result = line

    result = _defensive_line_scrub(result)
    if len(result) > 240:
        result = result[:237] + "..."
    return result


def _defensive_line_scrub(text: str) -> str:
    cleaned = text
    for pattern in _INLINE_CREDENTIAL_PATTERNS:
        if pattern.groups == 3:
            cleaned = pattern.sub(
                lambda m: f"{m.group(1)}{mask_secret(m.group(2))}{m.group(3)}",
                cleaned,
            )
        elif pattern.groups == 2:
            cleaned = pattern.sub(
                lambda m: f"{m.group(1)}{mask_secret(m.group(2))}",
                cleaned,
            )
        elif pattern.groups == 1:
            cleaned = pattern.sub(
                lambda m: mask_secret(m.group(1)),
                cleaned,
            )
    return cleaned


def _merge_spans(spans: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not spans:
        return []
    ordered = sorted(spans, key=lambda item: (item[0], item[1]))
    merged = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def compute_fingerprint(rule_id: str, secret_value: str, file_path: str = "") -> str:
    """Compute a one-way SHA-256 fingerprint without storing the secret."""
    payload = f"{rule_id}\0{file_path}\0{secret_value}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()
