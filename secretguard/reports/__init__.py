"""Sanitized JSON, standalone HTML, and SARIF 2.1.0 report generators."""

from pathlib import Path
from typing import Union

from secretguard.core.models import ScanResult
from .html_report import generate_html_report
from .json_report import generate_json_report
from .sarif_report import generate_sarif_report


def render_report(scan_result: ScanResult, fmt: str) -> str:
    """Render a ScanResult into json, html, or sarif string format."""
    normalized = fmt.strip().lower()
    if normalized == "json":
        return generate_json_report(scan_result)
    if normalized == "html":
        return generate_html_report(scan_result)
    if normalized == "sarif":
        return generate_sarif_report(scan_result)
    raise ValueError(f"Unsupported report format: {fmt}")


def write_report(
    scan_result: ScanResult,
    output_path: Union[str, Path],
    fmt: str,
) -> Path:
    """Write a rendered report safely to disk."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    content = render_report(scan_result, fmt)
    target.write_text(content, encoding="utf-8")
    return target


__all__ = [
    "generate_json_report",
    "generate_html_report",
    "generate_sarif_report",
    "render_report",
    "write_report",
]
