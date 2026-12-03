"""Background scan task registry supporting progress tracking and cancellation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import threading
from typing import Dict, Optional
import uuid

from secretguard.config.settings import SecretGuardSettings
from secretguard.core.models import ScanResult, ScanStatus, utc_now_iso
from secretguard.core.scanner import SecretScanner
from secretguard.database.connection import DatabaseManager
from secretguard.git import (
    get_repo_info,
    scan_git_history,
    scan_staged_changes,
    scan_tracked_files,
)


@dataclass
class ActiveScanJob:
    scan_id: str
    target_path: str
    scan_mode: str
    status: ScanStatus = ScanStatus.RUNNING
    files_scanned: int = 0
    files_total: int = 0
    current_file: str = ""
    cancel_event: threading.Event = field(default_factory=threading.Event)
    error: Optional[str] = None


class ScanTaskManager:
    """Coordinates asynchronous scan jobs and clean cancellation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, ActiveScanJob] = {}

    def start_scan(
        self,
        target: Path,
        scan_mode: str,
        settings: SecretGuardSettings,
        db: DatabaseManager,
        ai_enabled: Optional[bool] = None,
        max_commits: Optional[int] = None,
        sync: bool = False,
    ) -> ActiveScanJob:
        scan_id = uuid.uuid4().hex[:16]
        job = ActiveScanJob(
            scan_id=scan_id,
            target_path=str(target),
            scan_mode=scan_mode,
        )
        with self._lock:
            self._jobs[scan_id] = job

        # Persist initial running record so GET /api/scans/{scan_id} works immediately
        initial = ScanResult(
            scan_id=scan_id,
            target_path=str(target),
            scan_mode=scan_mode,
            status=ScanStatus.RUNNING,
            ai_enabled=settings.ai_enabled if ai_enabled is None else ai_enabled,
        )
        db.save_scan_result(initial)

        def _runner() -> None:
            run_settings = settings.copy(deep=True)
            if ai_enabled is not None:
                run_settings.ai_enabled = ai_enabled
            scanner = SecretScanner(settings=run_settings)

            def _progress(done: int, total: int, cur: str) -> None:
                with self._lock:
                    job.files_scanned = done
                    job.files_total = total
                    job.current_file = cur

            try:
                if scan_mode == "git_staged":
                    result = scan_staged_changes(
                        target, scanner, scan_id=scan_id, cancel_event=job.cancel_event
                    )
                elif scan_mode == "git_history":
                    result = scan_git_history(
                        target,
                        scanner,
                        max_commits=max_commits,
                        scan_id=scan_id,
                        cancel_event=job.cancel_event,
                    )
                elif scan_mode == "git_tracked":
                    result = scan_tracked_files(
                        target,
                        scanner,
                        scan_id=scan_id,
                        cancel_event=job.cancel_event,
                        progress_cb=_progress,
                    )
                else:
                    result = scanner.scan_target(
                        target,
                        scan_id=scan_id,
                        scan_mode="directory",
                        cancel_event=job.cancel_event,
                        progress_cb=_progress,
                    )
                    info = get_repo_info(target)
                    if info.is_git_repo:
                        result.is_git_repo = True
                        result.git_branch = info.branch
                        result.git_commit = info.head_commit

                db.save_scan_result(result)
                with self._lock:
                    job.status = result.status
            except Exception as exc:
                failed = ScanResult(
                    scan_id=scan_id,
                    target_path=str(target),
                    scan_mode=scan_mode,
                    status=ScanStatus.FAILED,
                    completed_at=utc_now_iso(),
                    errors=[str(exc)],
                )
                db.save_scan_result(failed)
                with self._lock:
                    job.status = ScanStatus.FAILED
                    job.error = str(exc)

        if sync:
            _runner()
        else:
            thread = threading.Thread(target=_runner, daemon=True)
            thread.start()

        return job

    def get_job(self, scan_id: str) -> Optional[ActiveScanJob]:
        with self._lock:
            return self._jobs.get(scan_id)

    def cancel_scan(self, scan_id: str, db: DatabaseManager) -> bool:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return False
            job.cancel_event.set()
            job.status = ScanStatus.CANCELLED

        existing = db.get_scan(scan_id)
        if existing and existing.status in {ScanStatus.PENDING, ScanStatus.RUNNING}:
            existing.status = ScanStatus.CANCELLED
            existing.completed_at = utc_now_iso()
            db.save_scan_result(existing)
        return True
