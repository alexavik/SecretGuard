"""Shannon entropy calculation and false-positive-aware candidate extraction."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import math
import re
from typing import List

_QUOTED_STRING_RE = re.compile(r"""(['"`])([A-Za-z0-9+/=_\-.:!$@%^&*~]{16,})\1""")
_ASSIGNMENT_VALUE_RE = re.compile(
    r"""(?i)(?:key|secret|token|password|passwd|pwd|auth|credential|bearer|dsn|uri|url)\s*[:=]\s*['"]?([A-Za-z0-9+/=_\-.:!$@%^&*~]{16,})['"]?"""
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_SHA_PREFIX_RE = re.compile(r"^(?:sha256|sha512|sha1|md5)[-:/]", re.IGNORECASE)
_PATH_LIKE_RE = re.compile(r"^(?:[A-Za-z0-9_.\-]+/){2,}[A-Za-z0-9_.\-]+$")
_DOMAIN_OR_URL_RE = re.compile(r"^https?://[^:@\s]+(?:/[^\s]*)?$", re.IGNORECASE)
_CAMEL_OR_SNAKE_WORDS_RE = re.compile(r"^[a-z]+(?:_[a-z]+){2,}$")
_REPEATED_CHAR_RE = re.compile(r"^(.)\1+$")
_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "replace_with",
    "your_api_key",
    "your_secret",
    "your_token",
    "dummy",
    "sample_key",
    "test_only_ignore",
    "xxxxxxxx",
    "1234567890",
    "abcdefgh",
)


@dataclass
class EntropyCandidate:
    """High-entropy token candidate extracted from a source line."""

    value: str
    start: int
    end: int
    entropy: float
    charset: str
    is_hex: bool


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def classify_charset(token: str) -> str:
    """Classify the character set of a candidate token."""
    if _HEX_RE.match(token):
        return "hex"
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit = any(c.isdigit() for c in token)
    has_symbol = any(not c.isalnum() for c in token)
    if has_upper and has_lower and has_digit and has_symbol:
        return "base64_or_complex"
    if has_upper and has_lower and has_digit:
        return "alphanumeric_mixed"
    if all(c.isalnum() or c in "-_+/=" for c in token):
        return "token_like"
    return "generic"


def is_likely_non_secret(token: str) -> bool:
    """Filter out common high-entropy non-secret strings to minimize false positives."""
    if len(token) < 16:
        return True

    lower = token.lower()
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    if _REPEATED_CHAR_RE.match(token):
        return True
    if _UUID_RE.match(token):
        return True
    if _SHA_PREFIX_RE.match(token):
        return True
    if _PATH_LIKE_RE.match(token):
        return True
    if _DOMAIN_OR_URL_RE.match(token):
        return True
    if "sqlite:///" in lower:
        return True
    if _CAMEL_OR_SNAKE_WORDS_RE.match(token):
        return True
    # Pure alphabetic strings without digits/symbols are usually identifiers or prose
    if token.isalpha():
        return True
    # Very low unique character diversity
    if len(set(token)) < 8:
        return True
    return False


def extract_high_entropy_candidates(
    line: str,
    min_length: int = 20,
    threshold: float = 4.5,
) -> List[EntropyCandidate]:
    """
    Extract suspicious high-entropy string candidates from a line.

    Applies charset-aware thresholds (e.g., hex tokens have max entropy 4.0 bits/char).
    """
    candidates: List[EntropyCandidate] = []
    seen_spans = set()

    for regex, group_idx in ((_QUOTED_STRING_RE, 2), (_ASSIGNMENT_VALUE_RE, 1)):
        for match in regex.finditer(line):
            value = match.group(group_idx)
            start, end = match.span(group_idx)
            if (start, end) in seen_spans:
                continue
            if len(value) < min_length:
                continue
            if is_likely_non_secret(value):
                continue

            charset = classify_charset(value)
            is_hex = charset == "hex"
            ent = shannon_entropy(value)

            # Hex strings cap at log2(16)=4.0 bits/char, so use a dedicated hex cutoff
            effective_threshold = min(threshold, 3.3) if is_hex else threshold
            if is_hex and len(value) < 32:
                continue

            if ent >= effective_threshold:
                seen_spans.add((start, end))
                candidates.append(
                    EntropyCandidate(
                        value=value,
                        start=start,
                        end=end,
                        entropy=round(ent, 3),
                        charset=charset,
                        is_hex=is_hex,
                    )
                )

    return candidates
