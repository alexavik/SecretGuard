"""Machine-readable sanitized JSON report generator."""

from __future__ import annotations

import json

from secretguard import __app_name__, __version__
from secretguard.core.models import ScanResult


def generate_json_report(scan_result: ScanResult) -> str:
    """Serialize a ScanResult containing only masked evidence to JSON."""
    payload = {
        "tool": {
            "name": __app_name__,
            "version": __version__,
        },
        "scan": scan_result.dict(),
    }
    return json.dumps(payload, indent=2)
