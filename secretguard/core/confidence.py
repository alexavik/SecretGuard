"""Deterministic risk (severity) and confidence scoring engine."""

from __future__ import annotations

from typing import Optional, Tuple

from .context import ContextAnalysis
from .models import Confidence, DetectionMethod, Severity

_SEVERITY_BASE_SCORE = {
    Severity.CRITICAL: 92,
    Severity.HIGH: 76,
    Severity.MEDIUM: 54,
    Severity.LOW: 32,
    Severity.INFORMATIONAL: 15,
}

_CONFIDENCE_BASE_SCORE = {
    Confidence.VERY_HIGH: 90,
    Confidence.HIGH: 75,
    Confidence.MEDIUM: 55,
    Confidence.LOW: 30,
}


def evaluate_risk_and_confidence(
    base_severity: Severity,
    base_confidence: Confidence,
    detection_method: DetectionMethod,
    context: ContextAnalysis,
    entropy: Optional[float] = None,
    has_strong_prefix: bool = False,
) -> Tuple[Severity, Confidence, int, int]:
    """
    Deterministically compute (severity, confidence, risk_score, confidence_score).

    Risk (impact) and confidence (likelihood of being a real credential) remain
    independent dimensions: e.g. a private key in a test file retains high/critical
    impact awareness while lowering confidence if marked as a placeholder/test.
    """
    risk_score = _SEVERITY_BASE_SCORE[base_severity]
    confidence_score = _CONFIDENCE_BASE_SCORE[base_confidence]

    # Risk adjustments
    if context.in_env_or_config:
        risk_score += 5
    if context.in_test_file:
        risk_score -= 10
    if context.has_placeholder_hint:
        risk_score -= 15

    # Confidence adjustments
    if detection_method == DetectionMethod.HYBRID:
        confidence_score += 12
    if has_strong_prefix:
        confidence_score += 10
    if context.has_secret_keyword:
        confidence_score += 12
    if context.has_assignment:
        confidence_score += 8
    if context.in_env_or_config:
        confidence_score += 6
    if entropy is not None:
        if entropy >= 4.8:
            confidence_score += 10
        elif entropy >= 4.3:
            confidence_score += 5
        elif entropy < 3.0 and not has_strong_prefix:
            confidence_score -= 15

    if context.in_test_file:
        confidence_score -= 12
    if context.has_placeholder_hint:
        confidence_score -= 28

    risk_score = max(5, min(100, risk_score))
    confidence_score = max(5, min(100, confidence_score))

    severity = _score_to_severity(risk_score, base_severity, context)
    confidence = _score_to_confidence(confidence_score)

    return severity, confidence, risk_score, confidence_score


def _score_to_severity(
    risk_score: int, base_severity: Severity, context: ContextAnalysis
) -> Severity:
    if context.has_placeholder_hint and base_severity not in {Severity.CRITICAL}:
        return Severity.LOW if risk_score < 45 else Severity.MEDIUM
    if risk_score >= 88:
        return Severity.CRITICAL
    if risk_score >= 70:
        return Severity.HIGH
    if risk_score >= 45:
        return Severity.MEDIUM
    if risk_score >= 22:
        return Severity.LOW
    return Severity.INFORMATIONAL


def _score_to_confidence(score: int) -> Confidence:
    if score >= 85:
        return Confidence.VERY_HIGH
    if score >= 68:
        return Confidence.HIGH
    if score >= 45:
        return Confidence.MEDIUM
    return Confidence.LOW
