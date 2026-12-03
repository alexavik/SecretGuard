"""SQLAlchemy ORM models for SecretGuard (never stores raw secret values)."""

from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class RepositoryRecord(Base):
    __tablename__ = "repositories"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False)
    path = Column(String(1024), unique=True, nullable=False, index=True)
    is_git_repo = Column(Boolean, default=False, nullable=False)
    default_branch = Column(String(128), nullable=True)
    remote_url = Column(String(1024), nullable=True)
    last_scanned_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scans = relationship("ScanRecord", back_populates="repository")


class ScanRecord(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(64), unique=True, nullable=False, index=True)
    repository_id = Column(Integer, ForeignKey("repositories.id"), nullable=True)
    target_path = Column(String(1024), nullable=False)
    scan_mode = Column(String(64), default="directory", nullable=False)
    status = Column(String(32), default="completed", nullable=False, index=True)
    is_git_repo = Column(Boolean, default=False, nullable=False)
    git_branch = Column(String(128), nullable=True)
    git_commit = Column(String(64), nullable=True)
    ai_enabled = Column(Boolean, default=False, nullable=False)
    total_files_discovered = Column(Integer, default=0, nullable=False)
    total_files_scanned = Column(Integer, default=0, nullable=False)
    total_files_skipped = Column(Integer, default=0, nullable=False)
    total_lines_scanned = Column(Integer, default=0, nullable=False)
    total_findings = Column(Integer, default=0, nullable=False)
    critical_count = Column(Integer, default=0, nullable=False)
    high_count = Column(Integer, default=0, nullable=False)
    medium_count = Column(Integer, default=0, nullable=False)
    low_count = Column(Integer, default=0, nullable=False)
    info_count = Column(Integer, default=0, nullable=False)
    duration_ms = Column(Integer, default=0, nullable=False)
    errors_json = Column(Text, default="[]", nullable=False)
    started_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    repository = relationship("RepositoryRecord", back_populates="scans")
    findings = relationship(
        "FindingRecord", back_populates="scan", cascade="all, delete-orphan"
    )


class FindingRecord(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(String(64), unique=True, nullable=False, index=True)
    scan_id = Column(
        String(64), ForeignKey("scans.scan_id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id = Column(String(64), nullable=False, index=True)
    rule_name = Column(String(255), nullable=False)
    category = Column(String(128), nullable=False, index=True)
    file_path = Column(String(1024), nullable=False, index=True)
    line_number = Column(Integer, nullable=False)
    column_start = Column(Integer, default=0, nullable=False)
    column_end = Column(Integer, default=0, nullable=False)
    masked_evidence = Column(String(512), nullable=False)
    masked_line = Column(Text, default="", nullable=False)
    fingerprint = Column(String(128), nullable=False, index=True)
    severity = Column(String(32), nullable=False, index=True)
    confidence = Column(String(32), nullable=False, index=True)
    risk_score = Column(Integer, default=50, nullable=False)
    confidence_score = Column(Integer, default=50, nullable=False)
    entropy = Column(Float, nullable=True)
    detection_method = Column(String(32), default="pattern", nullable=False)
    remediation = Column(Text, default="", nullable=False)
    doc_ref = Column(String(512), default="", nullable=False)
    context_tags_json = Column(Text, default="[]", nullable=False)
    commit_hash = Column(String(64), nullable=True)
    commit_author = Column(String(255), nullable=True)
    commit_date = Column(String(64), nullable=True)
    first_seen = Column(String(64), nullable=False)
    still_present = Column(Boolean, default=True, nullable=False)
    ai_status = Column(String(32), default="not_analyzed", nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scan = relationship("ScanRecord", back_populates="findings")
    ai_analyses = relationship(
        "AIAnalysisRecord", back_populates="finding", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_findings_sev_cat", "severity", "category"),
    )


class DetectionRuleRecord(Base):
    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, default="", nullable=False)
    category = Column(String(128), nullable=False)
    severity = Column(String(32), nullable=False)
    default_confidence = Column(String(32), nullable=False)
    remediation = Column(Text, default="", nullable=False)
    doc_ref = Column(String(512), default="", nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class SuppressionRecord(Base):
    __tablename__ = "suppressions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    fingerprint = Column(String(128), unique=True, nullable=False, index=True)
    finding_id = Column(String(64), nullable=True)
    rule_id = Column(String(64), nullable=False)
    file_path = Column(String(1024), nullable=False)
    reason = Column(Text, nullable=False)
    created_by = Column(String(128), default="local-user", nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AIAnalysisRecord(Base):
    __tablename__ = "ai_analyses"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(
        String(64), ForeignKey("findings.finding_id", ondelete="CASCADE"), nullable=True, index=True
    )
    scan_id = Column(String(64), nullable=True, index=True)
    analysis_type = Column(String(64), nullable=False)
    provider = Column(String(64), nullable=False)
    model = Column(String(128), nullable=False)
    sanitized_prompt_summary = Column(Text, default="", nullable=False)
    response_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)

    finding = relationship("FindingRecord", back_populates="ai_analyses")


class SettingRecord(Base):
    __tablename__ = "settings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    key = Column(String(128), unique=True, nullable=False, index=True)
    value_json = Column(Text, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=_utcnow, nullable=False)
