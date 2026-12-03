"""Settings and detection rule management routes (never exposes API keys)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from secretguard.api.dependencies import get_app_settings, get_db, require_auth
from secretguard.config.settings import SecretGuardSettings
from secretguard.database.connection import DatabaseManager
from secretguard.database.models import DetectionRuleRecord
from secretguard.rules.base import get_default_registry

router = APIRouter(tags=["settings-rules"], dependencies=[Depends(require_auth)])


class UpdateSettingsRequest(BaseModel):
    ai_enabled: Optional[bool] = None
    ai_provider: Optional[str] = Field(default=None, max_length=64)
    ai_base_url: Optional[str] = Field(default=None, max_length=512)
    ai_model: Optional[str] = Field(default=None, max_length=128)
    ai_timeout: Optional[int] = Field(default=None, ge=5, le=180)
    ai_max_tokens: Optional[int] = Field(default=None, ge=100, le=8000)
    max_file_size_bytes: Optional[int] = Field(default=None, ge=1024, le=52_428_800)
    entropy_threshold: Optional[float] = Field(default=None, ge=2.0, le=7.0)
    min_entropy_length: Optional[int] = Field(default=None, ge=8, le=128)
    default_report_format: Optional[str] = Field(
        default=None, pattern="^(json|html|sarif)$"
    )
    custom_exclusions: Optional[List[str]] = None
    disabled_rules: Optional[List[str]] = None
    privacy_redact_lines: Optional[bool] = None
    privacy_disclose_ai: Optional[bool] = None


class UpdateRuleRequest(BaseModel):
    enabled: bool


@router.get("/api/settings")
def get_settings_endpoint(
    settings: SecretGuardSettings = Depends(get_app_settings),
) -> Dict[str, Any]:
    return settings.to_safe_dict()


@router.put("/api/settings")
def update_settings_endpoint(
    payload: UpdateSettingsRequest,
    request: Request,
    settings: SecretGuardSettings = Depends(get_app_settings),
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    updates = payload.dict(exclude_none=True)
    for key, value in updates.items():
        if hasattr(settings, key):
            setattr(settings, key, value)
    request.app.state.settings = settings
    db.save_safe_settings(settings)
    return settings.to_safe_dict()


@router.get("/api/rules")
def list_rules(
    settings: SecretGuardSettings = Depends(get_app_settings),
) -> Dict[str, Any]:
    registry = get_default_registry(disabled_rules=settings.disabled_rules)
    items = [r.to_metadata_dict() for r in registry.all_rules(include_disabled=True)]
    return {"items": items, "total": len(items)}


@router.put("/api/rules/{rule_id}")
def toggle_rule(
    rule_id: str,
    payload: UpdateRuleRequest,
    request: Request,
    settings: SecretGuardSettings = Depends(get_app_settings),
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    registry = get_default_registry(disabled_rules=settings.disabled_rules)
    rule = registry.get(rule_id)
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Rule not found."
        )

    disabled = set(settings.disabled_rules)
    if payload.enabled:
        disabled.discard(rule_id)
    else:
        disabled.add(rule_id)
    settings.disabled_rules = sorted(disabled)
    request.app.state.settings = settings
    db.save_safe_settings(settings)

    with db.session() as sess:
        rec = (
            sess.query(DetectionRuleRecord)
            .filter(DetectionRuleRecord.rule_id == rule_id)
            .first()
        )
        if rec is not None:
            rec.enabled = payload.enabled

    meta = rule.to_metadata_dict()
    meta["enabled"] = payload.enabled
    return meta
