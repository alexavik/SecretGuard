"""Health, overview metrics, repositories, and safe workspace browsing routes."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, Query

from secretguard import __app_name__, __version__
from secretguard.api.dependencies import get_app_settings, get_db, require_auth
from secretguard.api.security import resolve_safe_target
from secretguard.config.exclusions import DEFAULT_EXCLUDED_DIRS
from secretguard.config.settings import SecretGuardSettings
from secretguard.core.platform import detect_platform
from secretguard.database.connection import DatabaseManager

router = APIRouter(tags=["health-overview"])


@router.get("/api/health")
def health_check(
    settings: SecretGuardSettings = Depends(get_app_settings),
    db: DatabaseManager = Depends(get_db),
) -> Dict[str, Any]:
    _, total_scans = db.list_scans(limit=1)
    plat = detect_platform()
    return {
        "status": "healthy",
        "service": __app_name__,
        "version": __version__,
        "platform": {
            "os_family": plat.os_family,
            "system": plat.system,
            "machine": plat.machine,
            "python_version": plat.python_version,
        },
        "ai_enabled": settings.ai_enabled,
        "ai_configured": bool(settings.ai_api_key.strip()),
        "total_scans": total_scans,
        "workspace_root": str(settings.resolved_workspace_root()),
    }


@router.get("/api/overview", dependencies=[Depends(require_auth)])
def get_overview(db: DatabaseManager = Depends(get_db)) -> Dict[str, Any]:
    return db.get_overview_metrics()


@router.get("/api/repositories", dependencies=[Depends(require_auth)])
def list_repositories(db: DatabaseManager = Depends(get_db)) -> Dict[str, Any]:
    items = db.list_repositories()
    return {"items": items, "total": len(items)}


@router.get("/api/workspace/browse", dependencies=[Depends(require_auth)])
def browse_workspace(
    path: str = Query(default=".", description="Relative or workspace-scoped path"),
    settings: SecretGuardSettings = Depends(get_app_settings),
) -> Dict[str, Any]:
    """Safely list subdirectories inside the configured workspace root."""
    root = settings.resolved_workspace_root()
    target = resolve_safe_target(path, root)
    if target.is_file():
        target = target.parent

    entries: List[Dict[str, Any]] = []
    try:
        for child in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if child.is_symlink():
                continue
            if child.is_dir() and child.name in DEFAULT_EXCLUDED_DIRS:
                continue
            if child.is_dir():
                rel = child.relative_to(root).as_posix()
                entries.append(
                    {
                        "name": child.name,
                        "path": rel or ".",
                        "is_git_repo": (child / ".git").exists(),
                    }
                )
    except OSError:
        entries = []

    current_rel = target.relative_to(root).as_posix() if target != root else "."
    parent_rel = (
        target.parent.relative_to(root).as_posix()
        if target != root and target.parent != root
        else "."
    )
    return {
        "workspace_root": str(root),
        "current_path": current_rel,
        "parent_path": parent_rel,
        "directories": entries[:100],
    }
