"""FastAPI application factory with CORS, safe SPA serving, and lifecycle wiring."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from secretguard import __app_name__, __version__
from secretguard.config.settings import (
    SecretGuardSettings,
    configure_logging,
    get_settings,
)
from secretguard.database.connection import get_db_manager
from secretguard.intelligence.provider import AIProvider
from .routes import findings, health, reports, scans, settings as settings_routes
from .scan_manager import ScanTaskManager


def create_app(
    settings: Optional[SecretGuardSettings] = None,
    ai_provider: Optional[AIProvider] = None,
) -> FastAPI:
    """Create and configure the SecretGuard FastAPI application."""
    active_settings = settings or get_settings()
    configure_logging(active_settings.log_level)

    db = get_db_manager(active_settings.db_url)
    # Apply persisted non-secret settings overrides if present
    overrides = db.load_stored_settings_overrides()
    for key, val in overrides.items():
        if hasattr(active_settings, key) and key not in {
            "db_url",
            "workspace_root",
            "host",
            "port",
            "ai_api_key",
            "api_token",
        }:
            try:
                setattr(active_settings, key, val)
            except Exception:
                pass

    app = FastAPI(
        title=__app_name__,
        version=__version__,
        description="AI-Powered Secret Detection & Repository Security API",
    )

    app.state.settings = active_settings
    app.state.db = db
    app.state.scan_manager = ScanTaskManager()
    app.state.ai_provider = ai_provider

    # Local development Vite CORS support (restricted to localhost origins)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    app.include_router(health.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(reports.router)
    app.include_router(settings_routes.router)

    # Serve built React dashboard if frontend/dist exists
    frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    assets_dir = frontend_dist / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    index_html = frontend_dist / "index.html"

    @app.get("/", include_in_schema=False)
    def serve_root():
        if index_html.is_file():
            return FileResponse(str(index_html))
        return JSONResponse(
            {
                "service": __app_name__,
                "version": __version__,
                "docs": "/docs",
                "message": "Frontend bundle not built yet. Run `pnpm build` in frontend/.",
            }
        )

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa_fallback(full_path: str):
        if full_path.startswith("api/"):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        if index_html.is_file():
            return FileResponse(str(index_html))
        return JSONResponse({"detail": "Not Found"}, status_code=404)

    return app
