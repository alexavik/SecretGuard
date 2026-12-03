"""Data models for scans, findings, and summaries."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional
import uuid

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    """Security impact severity independent of detection confidence."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Confidence(str, Enum):
    """Detection confidence independent of security impact severity."""

    VERY_HIGH = "very_high"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class DetectionMethod(str, Enum):
    """Mechanism that produced a finding."""

    PATTERN = "pattern"
    ENTROPY = "entropy"
    HYBRID = "hybrid"


class ScanStatus(str, Enum):
    """Lifecycle status of a scan job."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Finding(BaseModel):
    """Sanitized secret finding (never stores raw secret values)."""

    finding_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    scan_id: str = ""
    rule_id: str
    rule_name: str
    category: str
    file_path: str
    line_number: int = 1
    column_start: int = 0
    column_end: int = 0
    masked_evidence: str
    masked_line: str = ""
    fingerprint: str
    severity: Severity
    confidence: Confidence
    risk_score: int = Field(default=50, ge=0, le=100)
    confidence_score: int = Field(default=50, ge=0, le=100)
    entropy: Optional[float] = None
    detection_method: DetectionMethod = DetectionMethod.PATTERN
    remediation: str = ""
    doc_ref: str = ""
    context_tags: List[str] = Field(default_factory=list)
    commit_hash: Optional[str] = None
    commit_author: Optional[str] = None
    commit_date: Optional[str] = None
    first_seen: str = Field(default_factory=utc_now_iso)
    still_present: bool = True
    ai_status: str = "not_analyzed"
    is_suppressed: bool = False
    suppression_reason: Optional[str] = None


class ScanSummary(BaseModel):
    """Aggregated counts and metadata for a scan."""

    total_files_discovered: int = 0
    total_files_scanned: int = 0
    total_files_skipped: int = 0
    total_lines_scanned: int = 0
    total_findings: int = 0
    suppressed_findings: int = 0
    by_severity: Dict[str, int] = Field(
        default_factory=lambda: {
            Severity.CRITICAL.value: 0,
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
            Severity.INFORMATIONAL.value: 0,
        }
    )
    by_category: Dict[str, int] = Field(default_factory=dict)
    by_confidence: Dict[str, int] = Field(
        default_factory=lambda: {
            Confidence.VERY_HIGH.value: 0,
            Confidence.HIGH.value: 0,
            Confidence.MEDIUM.value: 0,
            Confidence.LOW.value: 0,
        }
    )
    duration_ms: int = 0


class ScanResult(BaseModel):
    """Complete result object returned by the scanner."""

    scan_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    target_path: str
    scan_mode: str = "directory"
    status: ScanStatus = ScanStatus.COMPLETED
    started_at: str = Field(default_factory=utc_now_iso)
    completed_at: Optional[str] = None
    is_git_repo: bool = False
    git_branch: Optional[str] = None
    git_commit: Optional[str] = None
    ai_enabled: bool = False
    summary: ScanSummary = Field(default_factory=ScanSummary)
    findings: List[Finding] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)
