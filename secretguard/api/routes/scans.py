"""Scan execution, progress, cancellation, and AI scan-level routes."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from secretguard.api.dependencies import get_app_settings, get_db, require_auth
from secretguard.api.scan_manager import ScanTaskManager
from secretguard.api.security import resolve_safe_target
from secretguard.config.settings import SecretGuardSettings
from secretguard.database.connection import DatabaseManager
from secretguard.intelligence import (
    AINotConfiguredError,
    AIProviderError,
    SecretAIAnalyzer,
)

router = APIRouter(prefix="/api/scans", tags=["scans"], dependencies=[Depends(require_auth)])


class StartScanRequest(BaseModel):
    target_path: str = Field(default=".", max_length=512)
    scan_mode: str = Field(
        default="directory",
        pattern="^(directory|git_tracked|git_staged|git_history)$",
    )
    ai_enabled: Optional[bool] = None
    max_commits: Optional[int] = Field(default=None, ge=1, le=5000)
    sync: bool = False


class AskScanRequest(BaseModel):
    question: str = Field(..., min_length=3, max_length=500)


def _get_manager(request: Request) -> ScanTaskManager:
    mgr: Optional[ScanTaskManager] = getattr(request.app.state, "scan_manager", None)
    if mgr is None:
        mgr = ScanTaskManager()
        request.app.state.scan_manager = mgr
    return mgr


@router.post("", status_code=status.HTTP_201_CREATED)
def start_scan(
    payload: StartScanRequest,
    request: Request,
    settings: SecretGuardSettings = Depends(get_app_settings),
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    target = resolve_safe_target(payload.target_path, settings.resolved_workspace_root())
    manager = _get_manager(request)
    job = manager.start_scan(
        target=target,
        scan_mode=payload.scan_mode,
        settings=settings,
        db=db,
        ai_enabled=payload.ai_enabled,
        max_commits=payload.max_commits,
        sync=payload.sync,
    )
    return {
        "scan_id": job.scan_id,
        "target_path": job.target_path,
        "scan_mode": job.scan_mode,
        "status": job.status.value,
    }


@router.get("")
def list_scans(
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    records, total = db.list_scans(limit=limit, offset=offset)
    items = [
        {
            "scan_id": r.scan_id,
            "target_path": r.target_path,
            "scan_mode": r.scan_mode,
            "status": r.status,
            "is_git_repo": r.is_git_repo,
            "git_branch": r.git_branch,
            "git_commit": r.git_commit,
            "ai_enabled": r.ai_enabled,
            "total_files_scanned": r.total_files_scanned,
            "total_findings": r.total_findings,
            "critical_count": r.critical_count,
            "high_count": r.high_count,
            "medium_count": r.medium_count,
            "low_count": r.low_count,
            "info_count": r.info_count,
            "duration_ms": r.duration_ms,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "completed_at": r.completed_at.isoformat() if r.completed_at else None,
        }
        for r in records
    ]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/{scan_id}")
def get_scan(
    scan_id: str,
    request: Request,
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    result = db.get_scan(scan_id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    data = result.dict()
    job = _get_manager(request).get_job(scan_id)
    if job is not None:
        data["progress"] = {
            "files_scanned": job.files_scanned,
            "files_total": job.files_total,
            "current_file": job.current_file,
        }
    return data


@router.post("/{scan_id}/cancel")
def cancel_scan(
    scan_id: str,
    request: Request,
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    cancelled = _get_manager(request).cancel_scan(scan_id, db)
    if not cancelled:
        existing = db.get_scan(scan_id)
        if existing is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
        return {"scan_id": scan_id, "status": existing.status.value, "cancelled": False}
    return {"scan_id": scan_id, "status": "cancelled", "cancelled": True}


@router.post("/{scan_id}/summarize")
def summarize_scan_ai(
    scan_id: str,
    request: Request,
    settings: SecretGuardSettings = Depends(get_app_settings),
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    scan_result = db.get_scan(scan_id)
    if scan_result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    provider = getattr(request.app.state, "ai_provider", None)
    analyzer = SecretAIAnalyzer(settings=settings, provider=provider)
    try:
        summary = analyzer.summarize_scan(scan_result)
    except AINotConfiguredError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except AIProviderError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))

    payload = summary.dict()
    db.save_ai_analysis(
        finding_id=None,
        scan_id=scan_id,
        analysis_type="scan_summary",
        provider=settings.ai_provider,
        model=settings.ai_model,
        sanitized_prompt_summary=f"Sanitized scan summary for {scan_id}",
        response_payload=payload,
    )
    return payload


@router.post("/{scan_id}/ask")
def ask_scan_ai(
    scan_id: str,
    body: AskScanRequest,
    request: Request,
    settings: SecretGuardSettings = Depends(get_app_settings),
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    scan_result = db.get_scan(scan_id)
    if scan_result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    provider = getattr(request.app.state, "ai_provider", None)
    analyzer = SecretAIAnalyzer(settings=settings, provider=provider)
    try:
        answer = analyzer.ask_question(scan_result, body.question)
    except AINotConfiguredError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except AIProviderError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))

    return answer.dict()
