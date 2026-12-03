"""Multi-layer secret detector combining regex rules, entropy, and context."""

from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from secretguard.rules.base import DetectionRule, RuleRegistry, get_default_registry
from .confidence import evaluate_risk_and_confidence
from .context import analyze_context
from .entropy import (
    extract_high_entropy_candidates,
    is_likely_non_secret,
    shannon_entropy,
)
from .masking import compute_fingerprint, mask_line, mask_secret
from .models import Confidence, DetectionMethod, Finding, Severity

_GENERIC_PLACEHOLDER_WORDS = (
    "example",
    "placeholder",
    "changeme",
    "your_password",
    "your-password",
    "my_secret_password",
    "replace_me",
    "dummy",
    "not_a_secret",
    "test_only_ignore",
)


class SecretDetector:
    """Detects secrets in text streams using rules, entropy, and context."""

    def __init__(
        self,
        registry: Optional[RuleRegistry] = None,
        entropy_threshold: float = 4.5,
        min_entropy_length: int = 20,
        enable_entropy: bool = True,
    ) -> None:
        self.registry = registry or get_default_registry()
        self.entropy_threshold = entropy_threshold
        self.min_entropy_length = min_entropy_length
        self.enable_entropy = enable_entropy

    def scan_file(
        self,
        file_path: Path,
        display_path: Optional[str] = None,
        scan_id: str = "",
    ) -> Tuple[List[Finding], int]:
        """Stream a file line-by-line with a 5-line context window."""
        rel_path = display_path or str(file_path)
        findings: List[Finding] = []
        total_lines = 0

        try:
            with file_path.open("r", encoding="utf-8", errors="replace") as fh:
                window: deque[str] = deque(maxlen=5)
                # Preload up to 2 lookahead lines
                for _ in range(2):
                    line = fh.readline()
                    if not line:
                        break
                    window.append(line.rstrip("\r\n"))

                if not window:
                    return [], 0

                # Track the index in `window` corresponding to the current line
                idx = 0
                line_num = 1
                while idx < len(window):
                    total_lines += 1
                    findings.extend(
                        self._inspect_line(
                            file_path=rel_path,
                            lines=list(window),
                            line_index=idx,
                            line_number=line_num,
                            scan_id=scan_id,
                        )
                    )
                    next_raw = fh.readline()
                    if next_raw:
                        next_line = next_raw.rstrip("\r\n")
                        if len(window) == 5:
                            window.append(next_line)
                            # idx stays at 2
                        elif idx < 2:
                            window.append(next_line)
                            idx += 1
                        else:
                            window.append(next_line)
                    else:
                        idx += 1
                    line_num += 1
        except OSError:
            return [], 0

        return findings, total_lines

    def scan_text(
        self,
        text: str,
        file_path: str,
        scan_id: str = "",
    ) -> Tuple[List[Finding], int]:
        """Scan an in-memory text blob (used for Git diffs, commits, and unit tests)."""
        lines = text.splitlines()
        findings: List[Finding] = []
        for idx in range(len(lines)):
            findings.extend(
                self._inspect_line(
                    file_path=file_path,
                    lines=lines,
                    line_index=idx,
                    line_number=idx + 1,
                    scan_id=scan_id,
                )
            )
        return findings, len(lines)

    def _inspect_line(
        self,
        file_path: str,
        lines: Sequence[str],
        line_index: int,
        line_number: int,
        scan_id: str,
    ) -> List[Finding]:
        line = lines[line_index]
        if not line or len(line) > 8192:
            # Avoid catastrophic regex backtracking on minified multi-KB single lines
            return []

        if "secretguard:ignore" in line.lower():
            return []

        context = analyze_context(file_path=file_path, lines=lines, line_index=line_index)
        raw_matches: List[Dict[str, object]] = []
        matched_spans: List[Tuple[int, int]] = []

        # Layer 1: Rule-based pattern matching
        for rule in self.registry.all_rules():
            for match in rule.compiled().finditer(line):
                group_idx = rule.secret_group if rule.secret_group <= match.re.groups else 0
                secret_value = match.group(group_idx)
                if not secret_value:
                    continue
                start, end = match.span(group_idx)

                # Filter obvious placeholder values on generic rules
                if self._should_skip_rule_match(rule, secret_value):
                    continue

                ent = round(shannon_entropy(secret_value), 3)
                if rule.min_entropy is not None and ent < rule.min_entropy:
                    continue

                matched_spans.append((start, end))
                raw_matches.append(
                    {
                        "rule": rule,
                        "secret": secret_value,
                        "start": start,
                        "end": end,
                        "entropy": ent,
                        "method": DetectionMethod.PATTERN,
                    }
                )

        # Layer 2: Entropy-based detection
        entropy_candidates = (
            extract_high_entropy_candidates(
                line,
                min_length=self.min_entropy_length,
                threshold=self.entropy_threshold,
            )
            if self.enable_entropy
            else []
        )

        for cand in entropy_candidates:
            overlapped = False
            for item in raw_matches:
                s, e = int(item["start"]), int(item["end"])
                if not (cand.end <= s or cand.start >= e):
                    # Merge with existing pattern match -> HYBRID detection
                    item["method"] = DetectionMethod.HYBRID
                    item["entropy"] = cand.entropy
                    overlapped = True
                    break

            if overlapped:
                continue

            # Reduce false positives: standalone entropy matches require either
            # very high entropy (>= 4.7) or supporting secret context.
            if not context.has_secret_keyword and cand.entropy < 4.7:
                continue
            if context.has_placeholder_hint:
                continue

            matched_spans.append((cand.start, cand.end))
            raw_matches.append(
                {
                    "rule": None,
                    "secret": cand.value,
                    "start": cand.start,
                    "end": cand.end,
                    "entropy": cand.entropy,
                    "method": DetectionMethod.ENTROPY,
                    "charset": cand.charset,
                }
            )

        if not raw_matches:
            return []

        sanitized_line = mask_line(line, matched_spans)
        results: List[Finding] = []
        seen_fingerprints = set()

        for item in raw_matches:
            secret_value = str(item["secret"])
            rule: Optional[DetectionRule] = item["rule"]  # type: ignore[assignment]
            method: DetectionMethod = item["method"]  # type: ignore[assignment]
            entropy_val: Optional[float] = item["entropy"]  # type: ignore[assignment]

            if rule is not None:
                rule_id = rule.rule_id
                rule_name = rule.name
                category = rule.category
                remediation = rule.remediation
                doc_ref = rule.doc_ref
                base_severity = rule.severity
                base_confidence = rule.default_confidence
                strong_prefix = rule.has_strong_prefix
            else:
                rule_id = "SG-ENT-001"
                rule_name = "High-Entropy Secret Candidate"
                category = "high_entropy_strings"
                remediation = (
                    "Verify whether this high-entropy string is a secret; if so, "
                    "rotate it and store it in an environment variable or secrets manager."
                )
                doc_ref = "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
                base_severity = (
                    Severity.HIGH if context.has_secret_keyword else Severity.MEDIUM
                )
                base_confidence = (
                    Confidence.HIGH if context.has_secret_keyword else Confidence.MEDIUM
                )
                strong_prefix = False

            severity, confidence, risk_score, conf_score = evaluate_risk_and_confidence(
                base_severity=base_severity,
                base_confidence=base_confidence,
                detection_method=method,
                context=context,
                entropy=entropy_val,
                has_strong_prefix=strong_prefix,
            )

            fingerprint = compute_fingerprint(
                rule_id=rule_id,
                secret_value=secret_value,
                file_path=file_path,
            )
            if fingerprint in seen_fingerprints:
                continue
            seen_fingerprints.add(fingerprint)

            results.append(
                Finding(
                    scan_id=scan_id,
                    rule_id=rule_id,
                    rule_name=rule_name,
                    category=category,
                    file_path=file_path,
                    line_number=line_number,
                    column_start=int(item["start"]),
                    column_end=int(item["end"]),
                    masked_evidence=mask_secret(secret_value),
                    masked_line=sanitized_line,
                    fingerprint=fingerprint,
                    severity=severity,
                    confidence=confidence,
                    risk_score=risk_score,
                    confidence_score=conf_score,
                    entropy=entropy_val,
                    detection_method=method,
                    remediation=remediation,
                    doc_ref=doc_ref,
                    context_tags=list(context.tags),
                )
            )

        return results

    @staticmethod
    def _should_skip_rule_match(rule: DetectionRule, secret_value: str) -> bool:
        lower = secret_value.lower()
        if any(marker in lower for marker in _GENERIC_PLACEHOLDER_WORDS):
            return True
        if rule.rule_id.startswith("SG-GEN-") or rule.rule_id == "SG-DB-002":
            if rule.rule_id != "SG-GEN-003" and is_likely_non_secret(secret_value):
                return True
            if len(set(secret_value)) < 5:
                return True
        return False
