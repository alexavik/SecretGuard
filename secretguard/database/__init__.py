"""SQLite / SQLAlchemy persistence layer for SecretGuard."""

from .connection import DatabaseManager, get_db_manager
from .models import (
    AIAnalysisRecord,
    Base,
    DetectionRuleRecord,
    FindingRecord,
    RepositoryRecord,
    ScanRecord,
    SettingRecord,
    SuppressionRecord,
)

__all__ = [
    "DatabaseManager",
    "get_db_manager",
    "Base",
    "ScanRecord",
    "FindingRecord",
    "RepositoryRecord",
    "DetectionRuleRecord",
    "SuppressionRecord",
    "AIAnalysisRecord",
    "SettingRecord",
]
