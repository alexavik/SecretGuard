"""Shared CLI option enums and validation helpers."""

from __future__ import annotations

from enum import Enum


class OutputFormat(str, Enum):
    TABLE = "table"
    JSON = "json"
    HTML = "html"
    SARIF = "sarif"


class ReportFormat(str, Enum):
    JSON = "json"
    HTML = "html"
    SARIF = "sarif"
