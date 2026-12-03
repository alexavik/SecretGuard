"""Privacy-preserving optional AI intelligence engine."""

from .analyzer import AINotConfiguredError, AIProviderError, SecretAIAnalyzer
from .provider import AIProvider, OpenAICompatibleProvider
from .redaction import sanitize_finding_for_ai, sanitize_scan_for_ai, scrub_untrusted_text
from .schemas import AIFindingAnalysis, AIQuestionAnswer, AIScanSummary

__all__ = [
    "AINotConfiguredError",
    "AIProviderError",
    "SecretAIAnalyzer",
    "AIProvider",
    "OpenAICompatibleProvider",
    "sanitize_finding_for_ai",
    "sanitize_scan_for_ai",
    "scrub_untrusted_text",
    "AIFindingAnalysis",
    "AIQuestionAnswer",
    "AIScanSummary",
]
