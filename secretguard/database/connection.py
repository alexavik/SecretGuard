"""Database connection, initialization, recovery, and CRUD helpers."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sqlite3
from typing import Any, Dict, Iterator, List, Optional, Tuple

from sqlalchemy import create_engine, desc, func, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from secretguard.config.settings import SecretGuardSettings
from secretguard.core.models import (
    Confidence,
    DetectionMethod,
    Finding,
    ScanResult,
    ScanStatus,
    ScanSummary,
    Severity,
)
from secretguard.rules.base import get_default_registry
from .models import (
    AIAnalysisRecord,
    Base,
    DetectionRuleRecord,
    FindingRecord,
    RepositoryRecord,
    ScanRecord,
    SettingRecord,
    SuppressionRecord,
)


def _parse_dt(iso_str: Optional[str]) -> Optional[datetime]:
    if not iso_str:
        return None
    try:
        return datetime.fromisoformat(iso_str)
    except ValueError:
        return datetime.now(timezone.utc)


class DatabaseManager:
    """Manages SQLite connections, migrations, recovery, and domain queries."""

    def __init__(self, db_url: str = "sqlite:///./secretguard.db") -> None:
        self.db_url = db_url
        self._ensure_sqlite_dir()
        self.engine = self._create_engine()
        self.SessionLocal = sessionmaker(
            bind=self.engine, autoflush=False, autocommit=False, expire_on_commit=False
        )
        self.init_db()

    def _sqlite_path(self) -> Optional[Path]:
        if self.db_url.startswith("sqlite:///") and ":memory:" not in self.db_url:
            raw = self.db_url.replace("sqlite:///", "", 1)
            return Path(raw)
        return None

    def _ensure_sqlite_dir(self) -> None:
        path = self._sqlite_path()
        if path is not None and path.parent != Path("."):
            path.parent.mkdir(parents=True, exist_ok=True)

    def _create_engine(self):
        connect_args = {"check_same_thread": False} if self.db_url.startswith("sqlite") else {}
        return create_engine(self.db_url, connect_args=connect_args, future=True)

    def init_db(self) -> None:
        """Create tables and recover gracefully if an existing SQLite file is invalid."""
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            Base.metadata.create_all(bind=self.engine)
            self._sync_default_rules()
        except (SQLAlchemyError, sqlite3.DatabaseError):
            db_path = self._sqlite_path()
            if db_path is not None and db_path.exists():
                backup = db_path.with_suffix(".corrupt.bak")
                try:
                    shutil.move(str(db_path), str(backup))
                except OSError:
                    db_path.unlink(missing_ok=True)
            self.engine.dispose()
            self.engine = self._create_engine()
            self.SessionLocal = sessionmaker(
                bind=self.engine, autoflush=False, autocommit=False, expire_on_commit=False
            )
            Base.metadata.create_all(bind=self.engine)
            self._sync_default_rules()

    @contextmanager
    def session(self) -> Iterator[Session]:
        sess = self.SessionLocal()
        try:
            yield sess
            sess.commit()
        except Exception:
            sess.rollback()
            raise
        finally:
            sess.close()

    def _sync_default_rules(self) -> None:
        registry = get_default_registry()
        with self.session() as db:
            existing = {
                r.rule_id: r for r in db.query(DetectionRuleRecord).all()
            }
            for rule in registry.all_rules(include_disabled=True):
                if rule.rule_id not in existing:
                    db.add(
                        DetectionRuleRecord(
                            rule_id=rule.rule_id,
                            name=rule.name,
                            description=rule.description,
                            category=rule.category,
                            severity=rule.severity.value,
                            default_confidence=rule.default_confidence.value,
                            remediation=rule.remediation,
                            doc_ref=rule.doc_ref,
                            enabled=rule.enabled,
                        )
                    )

    def save_scan_result(self, result: ScanResult, repo_name: Optional[str] = None) -> None:
        """Persist a ScanResult and its sanitized findings into SQLite."""
        with self.session() as db:
            repo_id: Optional[int] = None
            target = result.target_path
            repo_rec = (
                db.query(RepositoryRecord)
                .filter(RepositoryRecord.path == target)
                .first()
            )
            now_dt = datetime.now(timezone.utc)
            if repo_rec is None:
                repo_rec = RepositoryRecord(
                    name=repo_name or Path(target).name or target,
                    path=target,
                    is_git_repo=result.is_git_repo,
                    default_branch=result.git_branch,
                    last_scanned_at=now_dt,
                )
                db.add(repo_rec)
                db.flush()
            else:
                repo_rec.is_git_repo = result.is_git_repo
                if result.git_branch:
                    repo_rec.default_branch = result.git_branch
                repo_rec.last_scanned_at = now_dt
            repo_id = repo_rec.id

            suppressed_fps = {
                s.fingerprint: s.reason for s in db.query(SuppressionRecord).all()
            }

            existing_scan = (
                db.query(ScanRecord).filter(ScanRecord.scan_id == result.scan_id).first()
            )
            sev_counts = result.summary.by_severity
            if existing_scan is None:
                scan_rec = ScanRecord(
                    scan_id=result.scan_id,
                    repository_id=repo_id,
                    target_path=result.target_path,
                    scan_mode=result.scan_mode,
                    status=result.status.value,
                    is_git_repo=result.is_git_repo,
                    git_branch=result.git_branch,
                    git_commit=result.git_commit,
                    ai_enabled=result.ai_enabled,
                    total_files_discovered=result.summary.total_files_discovered,
                    total_files_scanned=result.summary.total_files_scanned,
                    total_files_skipped=result.summary.total_files_skipped,
                    total_lines_scanned=result.summary.total_lines_scanned,
                    total_findings=result.summary.total_findings,
                    critical_count=sev_counts.get("critical", 0),
                    high_count=sev_counts.get("high", 0),
                    medium_count=sev_counts.get("medium", 0),
                    low_count=sev_counts.get("low", 0),
                    info_count=sev_counts.get("informational", 0),
                    duration_ms=result.summary.duration_ms,
                    errors_json=json.dumps(result.errors),
                    started_at=_parse_dt(result.started_at) or now_dt,
                    completed_at=_parse_dt(result.completed_at),
                )
                db.add(scan_rec)
            else:
                existing_scan.status = result.status.value
                existing_scan.total_files_discovered = result.summary.total_files_discovered
                existing_scan.total_files_scanned = result.summary.total_files_scanned
                existing_scan.total_files_skipped = result.summary.total_files_skipped
                existing_scan.total_lines_scanned = result.summary.total_lines_scanned
                existing_scan.total_findings = result.summary.total_findings
                existing_scan.critical_count = sev_counts.get("critical", 0)
                existing_scan.high_count = sev_counts.get("high", 0)
                existing_scan.medium_count = sev_counts.get("medium", 0)
                existing_scan.low_count = sev_counts.get("low", 0)
                existing_scan.info_count = sev_counts.get("informational", 0)
                existing_scan.duration_ms = result.summary.duration_ms
                existing_scan.errors_json = json.dumps(result.errors)
                existing_scan.completed_at = _parse_dt(result.completed_at)
                db.query(FindingRecord).filter(
                    FindingRecord.scan_id == result.scan_id
                ).delete()

            for f in result.findings:
                if f.fingerprint in suppressed_fps:
                    f.is_suppressed = True
                    f.suppression_reason = suppressed_fps[f.fingerprint]
                db.add(
                    FindingRecord(
                        finding_id=f.finding_id,
                        scan_id=result.scan_id,
                        rule_id=f.rule_id,
                        rule_name=f.rule_name,
                        category=f.category,
                        file_path=f.file_path,
                        line_number=f.line_number,
                        column_start=f.column_start,
                        column_end=f.column_end,
                        masked_evidence=f.masked_evidence,
                        masked_line=f.masked_line,
                        fingerprint=f.fingerprint,
                        severity=f.severity.value,
                        confidence=f.confidence.value,
                        risk_score=f.risk_score,
                        confidence_score=f.confidence_score,
                        entropy=f.entropy,
                        detection_method=f.detection_method.value,
                        remediation=f.remediation,
                        doc_ref=f.doc_ref,
                        context_tags_json=json.dumps(f.context_tags),
                        commit_hash=f.commit_hash,
                        commit_author=f.commit_author,
                        commit_date=f.commit_date,
                        first_seen=f.first_seen,
                        still_present=f.still_present,
                        ai_status=f.ai_status,
                    )
                )

    def list_scans(self, limit: int = 50, offset: int = 0) -> Tuple[List[ScanRecord], int]:
        with self.session() as db:
            total = db.query(func.count(ScanRecord.id)).scalar() or 0
            items = (
                db.query(ScanRecord)
                .order_by(desc(ScanRecord.started_at), desc(ScanRecord.id))
                .offset(offset)
                .limit(limit)
                .all()
            )
            return items, total

    def get_scan(self, scan_id: str) -> Optional[ScanResult]:
        with self.session() as db:
            rec = db.query(ScanRecord).filter(ScanRecord.scan_id == scan_id).first()
            if rec is None:
                return None
            suppressed = {
                s.fingerprint: s.reason for s in db.query(SuppressionRecord).all()
            }
            finding_recs = (
                db.query(FindingRecord)
                .filter(FindingRecord.scan_id == scan_id)
                .order_by(FindingRecord.id)
                .all()
            )
            findings = [self._to_finding_model(fr, suppressed) for fr in finding_recs]
            by_category: Dict[str, int] = {}
            by_confidence = {c.value: 0 for c in Confidence}
            for f in findings:
                by_category[f.category] = by_category.get(f.category, 0) + 1
                by_confidence[f.confidence.value] = (
                    by_confidence.get(f.confidence.value, 0) + 1
                )

            summary = ScanSummary(
                total_files_discovered=rec.total_files_discovered,
                total_files_scanned=rec.total_files_scanned,
                total_files_skipped=rec.total_files_skipped,
                total_lines_scanned=rec.total_lines_scanned,
                total_findings=rec.total_findings,
                suppressed_findings=sum(1 for f in findings if f.is_suppressed),
                by_severity={
                    "critical": rec.critical_count,
                    "high": rec.high_count,
                    "medium": rec.medium_count,
                    "low": rec.low_count,
                    "informational": rec.info_count,
                },
                by_category=by_category,
                by_confidence=by_confidence,
                duration_ms=rec.duration_ms,
            )
            return ScanResult(
                scan_id=rec.scan_id,
                target_path=rec.target_path,
                scan_mode=rec.scan_mode,
                status=ScanStatus(rec.status),
                started_at=rec.started_at.isoformat(),
                completed_at=rec.completed_at.isoformat() if rec.completed_at else None,
                is_git_repo=rec.is_git_repo,
                git_branch=rec.git_branch,
                git_commit=rec.git_commit,
                ai_enabled=rec.ai_enabled,
                summary=summary,
                findings=findings,
                errors=json.loads(rec.errors_json or "[]"),
            )

    def list_findings(
        self,
        scan_id: Optional[str] = None,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        confidence: Optional[str] = None,
        file_ext: Optional[str] = None,
        search: Optional[str] = None,
        include_suppressed: bool = True,
        sort_by: str = "risk_score",
        sort_dir: str = "desc",
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Finding], int]:
        with self.session() as db:
            suppressed = {
                s.fingerprint: s.reason for s in db.query(SuppressionRecord).all()
            }
            q = db.query(FindingRecord)
            if scan_id:
                q = q.filter(FindingRecord.scan_id == scan_id)
            if severity:
                q = q.filter(FindingRecord.severity == severity.lower())
            if category:
                q = q.filter(FindingRecord.category == category)
            if confidence:
                q = q.filter(FindingRecord.confidence == confidence.lower())
            if file_ext:
                ext = file_ext if file_ext.startswith(".") else f".{file_ext}"
                q = q.filter(FindingRecord.file_path.ilike(f"%{ext}"))
            if search:
                term = f"%{search}%"
                q = q.filter(
                    (FindingRecord.file_path.ilike(term))
                    | (FindingRecord.rule_name.ilike(term))
                    | (FindingRecord.rule_id.ilike(term))
                    | (FindingRecord.category.ilike(term))
                )
            if not include_suppressed and suppressed:
                q = q.filter(~FindingRecord.fingerprint.in_(list(suppressed.keys())))

            sort_col = {
                "risk_score": FindingRecord.risk_score,
                "confidence_score": FindingRecord.confidence_score,
                "line_number": FindingRecord.line_number,
                "file_path": FindingRecord.file_path,
                "created_at": FindingRecord.created_at,
            }.get(sort_by, FindingRecord.risk_score)
            q = q.order_by(desc(sort_col) if sort_dir == "desc" else sort_col, desc(FindingRecord.id))

            total = q.count()
            rows = q.offset(offset).limit(limit).all()
            return [self._to_finding_model(r, suppressed) for r in rows], total

    def get_finding(self, finding_id: str) -> Optional[Finding]:
        with self.session() as db:
            rec = (
                db.query(FindingRecord)
                .filter(FindingRecord.finding_id == finding_id)
                .first()
            )
            if rec is None:
                return None
            suppressed = {
                s.fingerprint: s.reason for s in db.query(SuppressionRecord).all()
            }
            return self._to_finding_model(rec, suppressed)

    def suppress_finding(self, finding_id: str, reason: str, created_by: str = "dashboard-user") -> Optional[Finding]:
        with self.session() as db:
            rec = (
                db.query(FindingRecord)
                .filter(FindingRecord.finding_id == finding_id)
                .first()
            )
            if rec is None:
                return None
            existing = (
                db.query(SuppressionRecord)
                .filter(SuppressionRecord.fingerprint == rec.fingerprint)
                .first()
            )
            if existing is None:
                db.add(
                    SuppressionRecord(
                        fingerprint=rec.fingerprint,
                        finding_id=rec.finding_id,
                        rule_id=rec.rule_id,
                        file_path=rec.file_path,
                        reason=reason.strip(),
                        created_by=created_by,
                    )
                )
            else:
                existing.reason = reason.strip()
            db.flush()
            return self._to_finding_model(rec, {rec.fingerprint: reason.strip()})

    def save_ai_analysis(
        self,
        finding_id: Optional[str],
        scan_id: Optional[str],
        analysis_type: str,
        provider: str,
        model: str,
        sanitized_prompt_summary: str,
        response_payload: Dict[str, Any],
    ) -> None:
        with self.session() as db:
            db.add(
                AIAnalysisRecord(
                    finding_id=finding_id,
                    scan_id=scan_id,
                    analysis_type=analysis_type,
                    provider=provider,
                    model=model,
                    sanitized_prompt_summary=sanitized_prompt_summary,
                    response_json=json.dumps(response_payload),
                )
            )
            if finding_id:
                rec = (
                    db.query(FindingRecord)
                    .filter(FindingRecord.finding_id == finding_id)
                    .first()
                )
                if rec is not None:
                    rec.ai_status = "analyzed"

    def get_latest_ai_analysis(
        self, finding_id: str, analysis_type: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        with self.session() as db:
            q = db.query(AIAnalysisRecord).filter(
                AIAnalysisRecord.finding_id == finding_id
            )
            if analysis_type:
                q = q.filter(AIAnalysisRecord.analysis_type == analysis_type)
            rec = q.order_by(desc(AIAnalysisRecord.id)).first()
            if rec is None:
                return None
            return {
                "analysis_type": rec.analysis_type,
                "provider": rec.provider,
                "model": rec.model,
                "created_at": rec.created_at.isoformat(),
                "result": json.loads(rec.response_json),
            }

    def list_repositories(self) -> List[Dict[str, Any]]:
        with self.session() as db:
            repos = db.query(RepositoryRecord).order_by(desc(RepositoryRecord.last_scanned_at)).all()
            items = []
            for r in repos:
                scan_count = db.query(func.count(ScanRecord.id)).filter(
                    ScanRecord.repository_id == r.id
                ).scalar() or 0
                latest_scan = (
                    db.query(ScanRecord)
                    .filter(ScanRecord.repository_id == r.id)
                    .order_by(desc(ScanRecord.id))
                    .first()
                )
                items.append(
                    {
                        "id": r.id,
                        "name": r.name,
                        "path": r.path,
                        "is_git_repo": r.is_git_repo,
                        "default_branch": r.default_branch,
                        "scan_count": scan_count,
                        "latest_findings": latest_scan.total_findings if latest_scan else 0,
                        "latest_critical": latest_scan.critical_count if latest_scan else 0,
                        "last_scanned_at": r.last_scanned_at.isoformat()
                        if r.last_scanned_at
                        else None,
                    }
                )
            return items

    def get_overview_metrics(self) -> Dict[str, Any]:
        with self.session() as db:
            total_scans = db.query(func.count(ScanRecord.id)).scalar() or 0
            total_findings = db.query(func.count(FindingRecord.id)).scalar() or 0
            critical_findings = (
                db.query(func.count(FindingRecord.id))
                .filter(FindingRecord.severity == "critical")
                .scalar()
                or 0
            )
            high_findings = (
                db.query(func.count(FindingRecord.id))
                .filter(FindingRecord.severity == "high")
                .scalar()
                or 0
            )
            medium_findings = (
                db.query(func.count(FindingRecord.id))
                .filter(FindingRecord.severity == "medium")
                .scalar()
                or 0
            )
            low_findings = (
                db.query(func.count(FindingRecord.id))
                .filter(FindingRecord.severity == "low")
                .scalar()
                or 0
            )
            info_findings = (
                db.query(func.count(FindingRecord.id))
                .filter(FindingRecord.severity == "informational")
                .scalar()
                or 0
            )
            monitored_repos = db.query(func.count(RepositoryRecord.id)).scalar() or 0
            recent_scans = (
                db.query(ScanRecord)
                .order_by(desc(ScanRecord.started_at), desc(ScanRecord.id))
                .limit(10)
                .all()
            )
            return {
                "total_scans": total_scans,
                "total_findings": total_findings,
                "critical_findings": critical_findings,
                "high_findings": high_findings,
                "monitored_repositories": monitored_repos,
                "severity_distribution": [
                    {"name": "Critical", "value": critical_findings},
                    {"name": "High", "value": high_findings},
                    {"name": "Medium", "value": medium_findings},
                    {"name": "Low", "value": low_findings},
                    {"name": "Info", "value": info_findings},
                ],
                "recent_scans": [
                    {
                        "scan_id": s.scan_id,
                        "target_path": s.target_path,
                        "scan_mode": s.scan_mode,
                        "status": s.status,
                        "total_findings": s.total_findings,
                        "critical_count": s.critical_count,
                        "high_count": s.high_count,
                        "duration_ms": s.duration_ms,
                        "started_at": s.started_at.isoformat(),
                    }
                    for s in recent_scans
                ],
            }

    def save_safe_settings(self, settings: SecretGuardSettings) -> None:
        """Persist non-secret configuration values to the settings table (never stores AI_API_KEY)."""
        safe = settings.to_safe_dict()
        with self.session() as db:
            for k, v in safe.items():
                if k in {"ai_api_key_configured", "api_token_configured"}:
                    continue
                rec = db.query(SettingRecord).filter(SettingRecord.key == k).first()
                serialized = json.dumps(v)
                if rec is None:
                    db.add(SettingRecord(key=k, value_json=serialized))
                else:
                    rec.value_json = serialized
                    rec.updated_at = datetime.now(timezone.utc)

    def load_stored_settings_overrides(self) -> Dict[str, Any]:
        with self.session() as db:
            overrides: Dict[str, Any] = {}
            for rec in db.query(SettingRecord).all():
                try:
                    overrides[rec.key] = json.loads(rec.value_json)
                except json.JSONDecodeError:
                    continue
            # Defensive guard: never allow secrets from DB overrides
            overrides.pop("ai_api_key", None)
            overrides.pop("api_token", None)
            return overrides

    @staticmethod
    def _to_finding_model(
        rec: FindingRecord, suppressed_map: Dict[str, str]
    ) -> Finding:
        is_supp = rec.fingerprint in suppressed_map
        return Finding(
            finding_id=rec.finding_id,
            scan_id=rec.scan_id,
            rule_id=rec.rule_id,
            rule_name=rec.rule_name,
            category=rec.category,
            file_path=rec.file_path,
            line_number=rec.line_number,
            column_start=rec.column_start,
            column_end=rec.column_end,
            masked_evidence=rec.masked_evidence,
            masked_line=rec.masked_line,
            fingerprint=rec.fingerprint,
            severity=Severity(rec.severity),
            confidence=Confidence(rec.confidence),
            risk_score=rec.risk_score,
            confidence_score=rec.confidence_score,
            entropy=rec.entropy,
            detection_method=DetectionMethod(rec.detection_method),
            remediation=rec.remediation,
            doc_ref=rec.doc_ref,
            context_tags=json.loads(rec.context_tags_json or "[]"),
            commit_hash=rec.commit_hash,
            commit_author=rec.commit_author,
            commit_date=rec.commit_date,
            first_seen=rec.first_seen,
            still_present=rec.still_present,
            ai_status=rec.ai_status,
            is_suppressed=is_supp,
            suppression_reason=suppressed_map.get(rec.fingerprint),
        )


_DB_CACHE: Dict[str, DatabaseManager] = {}


def get_db_manager(db_url: str = "sqlite:///./secretguard.db") -> DatabaseManager:
    """Return cached DatabaseManager for a given database URL."""
    if db_url not in _DB_CACHE:
        _DB_CACHE[db_url] = DatabaseManager(db_url=db_url)
    return _DB_CACHE[db_url]
