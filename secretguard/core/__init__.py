"""Core secret detection engine components."""

from .confidence import evaluate_risk_and_confidence
from .context import ContextAnalysis, analyze_context
from .detector import SecretDetector
from .entropy import EntropyCandidate, extract_high_entropy_candidates, shannon_entropy
from .file_walker import DiscoveredFiles, discover_files, is_binary_file
from .masking import compute_fingerprint, mask_line, mask_secret
from .models import (
    Confidence,
    DetectionMethod,
    Finding,
    ScanResult,
    ScanStatus,
    ScanSummary,
    Severity,
)
from .scanner import SecretScanner, build_summary

__all__ = [
    "Confidence",
    "DetectionMethod",
    "Finding",
    "ScanResult",
    "ScanStatus",
    "ScanSummary",
    "Severity",
    "compute_fingerprint",
    "mask_line",
    "mask_secret",
    "EntropyCandidate",
    "extract_high_entropy_candidates",
    "shannon_entropy",
    "ContextAnalysis",
    "analyze_context",
    "evaluate_risk_and_confidence",
    "DiscoveredFiles",
    "discover_files",
    "is_binary_file",
    "SecretDetector",
    "SecretScanner",
    "build_summary",
]
