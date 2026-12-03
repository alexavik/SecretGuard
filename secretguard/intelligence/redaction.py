"""Strict input redaction before sending any data to external AI providers."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from secretguard.core.masking import mask_secret
from secretguard.core.models import Finding, ScanResult

_REDACT_PATTERNS = [
    re.compile(r"-----BEGIN\s+[A-Z0-9\s]*PRIVATE KEY-----[\s\S]*?(?:-----END\s+[A-Z0-9\s]*PRIVATE KEY-----|$)"),
    re.compile(r"([a-zA-Z0-9+.\-]+://[^:\s/]+:)([^@\s/'\"]{2,})(@)"),
    re.compile(r"(Bearer\s+)([A-Za-z0-9._\-+/=]{8,})", re.IGNORECASE),
    re.compile(r"\b(sk-(?:or-v1-|proj-|svcacct-)?[A-Za-z0-9_\-]{12,})\b"),
    re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b"),
    re.compile(r"\b(glpat-[A-Za-z0-9_\-]{12,})\b"),
    re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,})\b"),
    re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b"),
    re.compile(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b"),
    re.compile(r"\b([0-9]{8,11}:[A-Za-z0-9_\-]{30,})\b"),
    re.compile(r"""(?i)\b((?:password|passwd|pwd|secret_?key|api_?key|client_?secret|access_?token)\s*[:=]\s*['"]?)([^'"\s]{6,})(['"]?)"""),
]


def scrub_untrusted_text(text: str, max_length: int = 240) -> str:
    """
    Remove any credential-like strings, private key blocks, and excessive length
    from untrusted text before including it in an AI prompt.
    """
    if not text:
        return ""
    cleaned = text.replace("\r", " ").replace("\n", " ")
    for pat in _REDACT_PATTERNS:
        if pat.groups == 3:
            cleaned = pat.sub(
                lambda m: f"{m.group(1)}{mask_secret(m.group(2))}{m.group(3)}",
                cleaned,
            )
        elif pat.groups == 2:
            cleaned = pat.sub(
                lambda m: f"{m.group(1)}{mask_secret(m.group(2))}",
                cleaned,
            )
        elif pat.groups == 1:
            cleaned = pat.sub(lambda m: mask_secret(m.group(1)), cleaned)
        else:
            cleaned = pat.sub("[PRIVATE KEY BLOCK REDACTED]", cleaned)

    if len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 3] + "..."
    return cleaned


def sanitize_finding_for_ai(finding: Finding) -> Dict[str, Any]:
    """
    Construct a minimal, strictly redacted metadata payload for a single finding.

    Never sends raw credentials, full source files, or full .env files.
    """
    return {
        "finding_id": finding.finding_id,
        "rule_id": finding.rule_id,
        "rule_name": finding.rule_name,
        "category": finding.category,
        "file_path": scrub_untrusted_text(finding.file_path, max_length=160),
        "line_number": finding.line_number,
        "masked_evidence": scrub_untrusted_text(finding.masked_evidence, max_length=80),
        "masked_line_snippet": scrub_untrusted_text(finding.masked_line, max_length=180),
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "risk_score": finding.risk_score,
        "confidence_score": finding.confidence_score,
        "entropy": finding.entropy,
        "detection_method": finding.detection_method.value,
        "context_tags": finding.context_tags[:10],
        "is_suppressed": finding.is_suppressed,
    }


def sanitize_scan_for_ai(scan_result: ScanResult, max_findings: int = 25) -> Dict[str, Any]:
    """Build a sanitized scan summary payload with capped finding entries."""
    sorted_findings = sorted(
        scan_result.findings,
        key=lambda f: (f.risk_score, f.confidence_score),
        reverse=True,
    )[:max_findings]
    sanitized_findings: List[Dict[str, Any]] = [
        sanitize_finding_for_ai(f) for f in sorted_findings
    ]
    return {
        "scan_id": scan_result.scan_id,
        "scan_mode": scan_result.scan_mode,
        "is_git_repo": scan_result.is_git_repo,
        "summary": {
            "total_files_scanned": scan_result.summary.total_files_scanned,
            "total_findings": scan_result.summary.total_findings,
            "by_severity": scan_result.summary.by_severity,
            "by_category": scan_result.summary.by_category,
        },
        "top_sanitized_findings": sanitized_findings,
    }
