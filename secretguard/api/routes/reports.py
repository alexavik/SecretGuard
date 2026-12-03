"""Sanitized report export routes (JSON, HTML, SARIF)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from secretguard.api.dependencies import get_db, require_auth
from secretguard.database.connection import DatabaseManager
from secretguard.reports import render_report

router = APIRouter(
    prefix="/api/reports", tags=["reports"], dependencies=[Depends(require_auth)]
)

_MEDIA_TYPES = {
    "json": "application/json",
    "html": "text/html; charset=utf-8",
    "sarif": "application/sarif+json",
}


@router.get("/{scan_id}")
def get_report(
    scan_id: str,
    format: str = Query(default="json", pattern="^(json|html|sarif)$"),
    download: bool = Query(default=False),
    db: DatabaseManager = Depends(get_db),
) -> Response:
    scan_result = db.get_scan(scan_id)
    if scan_result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found."
        )

    rendered = render_report(scan_result, format)
    headers = {}
    if download:
        ext = "sarif.json" if format == "sarif" else format
        headers["Content-Disposition"] = (
            f'attachment; filename="secretguard-report-{scan_id}.{ext}"'
        )
    return Response(
        content=rendered,
        media_type=_MEDIA_TYPES[format],
        headers=headers,
    )
