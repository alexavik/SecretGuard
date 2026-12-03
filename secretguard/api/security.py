"""API security helpers: safe directory resolution and optional token auth."""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Optional

from fastapi import Header, HTTPException, status

from secretguard.config.settings import SecretGuardSettings


def resolve_safe_target(requested_path: str, workspace_root: Path) -> Path:
    """
    Resolve a requested directory/file path and verify it stays strictly within
    the configured `workspace_root`. Prevents arbitrary server filesystem traversal.
    """
    root = workspace_root.resolve()
    raw = (requested_path or ".").strip()
    candidate = Path(raw)
    resolved = (
        candidate.resolve()
        if candidate.is_absolute()
        else (root / candidate).resolve()
    )

    try:
        resolved.relative_to(root)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requested path is outside the allowed workspace root.",
        )

    if not resolved.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target directory or file does not exist.",
        )
    return resolved


def verify_api_token(
    settings: SecretGuardSettings,
    authorization: Optional[str] = Header(default=None),
) -> None:
    """
    Enforce Bearer token authentication when `SECRETGUARD_API_TOKEN` is configured.
    """
    expected = settings.api_token.strip()
    if not expected:
        return
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authorization token.",
        )
    provided = authorization.split(" ", 1)[1].strip()
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization token.",
        )
