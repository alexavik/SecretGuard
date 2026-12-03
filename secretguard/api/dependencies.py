"""FastAPI dependency providers for settings, database, and auth."""

from __future__ import annotations

from typing import Optional
from fastapi import Depends, Header, Request

from secretguard.config.settings import SecretGuardSettings, get_settings
from secretguard.database.connection import DatabaseManager, get_db_manager
from .security import verify_api_token


def get_app_settings(request: Request) -> SecretGuardSettings:
    """Return active settings stored on app.state (with DB non-secret overrides applied)."""
    settings: Optional[SecretGuardSettings] = getattr(request.app.state, "settings", None)
    if settings is None:
        settings = get_settings()
        request.app.state.settings = settings
    return settings


def get_db(
    request: Request,
    settings: SecretGuardSettings = Depends(get_app_settings),
) -> DatabaseManager:
    """Return active DatabaseManager stored on app.state."""
    db: Optional[DatabaseManager] = getattr(request.app.state, "db", None)
    if db is None:
        db = get_db_manager(settings.db_url)
        request.app.state.db = db
    return db


def require_auth(
    settings: SecretGuardSettings = Depends(get_app_settings),
    authorization: Optional[str] = Header(default=None),
) -> None:
    """Validate API token if configured."""
    verify_api_token(settings=settings, authorization=authorization)
