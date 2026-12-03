"""High-level AI analyzer with strict output parsing and offline safety."""

from __future__ import annotations

import json
import re
from typing import Optional

from pydantic import ValidationError

from secretguard.config.settings import SecretGuardSettings, get_settings
from secretguard.core.models import Finding, ScanResult
from .prompts import (
    build_finding_prompt,
    build_question_prompt,
    build_scan_summary_prompt,
)
from .provider import (
    AINotConfiguredError,
    AIProvider,
    AIProviderError,
    OpenAICompatibleProvider,
)
from .redaction import sanitize_finding_for_ai, sanitize_scan_for_ai, scrub_untrusted_text
from .schemas import AIFindingAnalysis, AIQuestionAnswer, AIScanSummary

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)


def _extract_json_dict(raw_text: str) -> dict:
    candidate = raw_text.strip()
    fence_match = _JSON_FENCE_RE.search(candidate)
    if fence_match:
        candidate = fence_match.group(1).strip()
    else:
        first = candidate.find("{")
        last = candidate.rfind("}")
        if first != -1 and last != -1 and last > first:
            candidate = candidate[first : last + 1]
    parsed = json.loads(candidate)
    if not isinstance(parsed, dict):
        raise ValueError("AI output JSON must be an object.")
    return parsed


class SecretAIAnalyzer:
    """
    Optional intelligence layer over sanitized SecretGuard findings.

    Never alters deterministic scanner results and never transmits raw secrets.
    """

    def __init__(
        self,
        settings: Optional[SecretGuardSettings] = None,
        provider: Optional[AIProvider] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.provider = provider or OpenAICompatibleProvider(self.settings)

    def analyze_finding(
        self, finding: Finding, mode: str = "explain"
    ) -> AIFindingAnalysis:
        sanitized = sanitize_finding_for_ai(finding)
        messages = build_finding_prompt(sanitized, mode=mode)
        raw = self.provider.chat_completion(messages)
        try:
            data = _extract_json_dict(raw)
            return AIFindingAnalysis(**data)
        except (ValueError, ValidationError) as exc:
            raise AIProviderError(
                f"AI response failed schema validation: {exc}"
            ) from exc

    def summarize_scan(self, scan_result: ScanResult) -> AIScanSummary:
        sanitized = sanitize_scan_for_ai(scan_result)
        messages = build_scan_summary_prompt(sanitized)
        raw = self.provider.chat_completion(messages)
        try:
            data = _extract_json_dict(raw)
            return AIScanSummary(**data)
        except (ValueError, ValidationError) as exc:
            raise AIProviderError(
                f"AI summary failed schema validation: {exc}"
            ) from exc

    def ask_question(
        self, scan_result: ScanResult, question: str
    ) -> AIQuestionAnswer:
        sanitized = sanitize_scan_for_ai(scan_result)
        safe_q = scrub_untrusted_text(question, max_length=500)
        messages = build_question_prompt(sanitized, safe_q)
        raw = self.provider.chat_completion(messages)
        try:
            data = _extract_json_dict(raw)
            return AIQuestionAnswer(**data)
        except (ValueError, ValidationError) as exc:
            raise AIProviderError(
                f"AI answer failed schema validation: {exc}"
            ) from exc
