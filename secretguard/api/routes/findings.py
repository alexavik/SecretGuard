"""Finding explorer, details, AI analysis, and suppression routes."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from secretguard.api.dependencies import get_app_settings, get_db, require_auth
from secretguard.config.settings import SecretGuardSettings
from secretguard.database.connection import DatabaseManager
from secretguard.intelligence import (
    AINotConfiguredError,
    AIProviderError,
    SecretAIAnalyzer,
)

router = APIRouter(
    prefix="/api/findings", tags=["findings"], dependencies=[Depends(require_auth)]
)


class AnalyzeFindingRequest(BaseModel):
    mode: str = Field(
        default="explain",
        pattern="^(explain|false_positive|remediate)$",
    )


class SuppressFindingRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=500)


@router.get("")
def list_findings(
    scan_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    confidence: Optional[str] = Query(default=None),
    file_ext: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    include_suppressed: bool = Query(default=True),
    sort_by: str = Query(default="risk_score"),
    sort_dir: str = Query(default="desc", pattern="^(asc|desc)$"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    items, total = db.list_findings(
        scan_id=scan_id,
        severity=severity,
        category=category,
        confidence=confidence,
        file_ext=file_ext,
        search=search,
        include_suppressed=include_suppressed,
        sort_by=sort_by,
        sort_dir=sort_dir,
        limit=limit,
        offset=offset,
    )
    return {
        "items": [f.dict() for f in items],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/{finding_id}")
def get_finding(
    finding_id: str,
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    finding = db.get_finding(finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
        )
    data = finding.dict()
    latest_ai = db.get_latest_ai_analysis(finding_id)
    data["ai_analysis"] = latest_ai
    return data


@router.post("/{finding_id}/analyze")
def analyze_finding(
    finding_id: str,
    payload: AnalyzeFindingRequest,
    request: Request,
    settings: SecretGuardSettings = Depends(get_app_settings),
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    finding = db.get_finding(finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
        )

    provider = getattr(request.app.state, "ai_provider", None)
    analyzer = SecretAIAnalyzer(settings=settings, provider=provider)
    try:
        analysis = analyzer.analyze_finding(finding, mode=payload.mode)
    except AINotConfiguredError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except AIProviderError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))

    result_dict = analysis.dict()
    db.save_ai_analysis(
        finding_id=finding.finding_id,
        scan_id=finding.scan_id,
        analysis_type=payload.mode,
        provider=settings.ai_provider,
        model=settings.ai_model,
        sanitized_prompt_summary=f"Sanitized {payload.mode} analysis for {finding.rule_id}",
        response_payload=result_dict,
    )
    return {
        "finding_id": finding.finding_id,
        "mode": payload.mode,
        "analysis": result_dict,
    }


@router.post("/{finding_id}/suppress")
def suppress_finding(
    finding_id: str,
    payload: SuppressFindingRequest,
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    updated = db.suppress_finding(finding_id=finding_id, reason=payload.reason)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found."
        )
    return updated.dict()
