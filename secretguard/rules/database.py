"""Database connection strings and credential detection rules."""

from secretguard.core.models import Confidence, Severity
from .base import DetectionRule

DATABASE_RULES = [
    DetectionRule(
        rule_id="SG-DB-001",
        name="Database Connection String with Password",
        description="Detects PostgreSQL, MySQL, MongoDB, Redis, or AMQP URLs containing embedded passwords.",
        pattern=r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://[^:\s/'\"]+:([^@\s/'\"]{4,})@[^\s'\"<>]+",
        secret_group=1,
        severity=Severity.CRITICAL,
        default_confidence=Confidence.VERY_HIGH,
        category="database_credentials",
        has_strong_prefix=True,
        remediation="Rotate the database password and inject the DSN via environment variables or a secret store.",
        doc_ref="https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        tags=["database", "dsn"],
    ),
    DetectionRule(
        rule_id="SG-DB-002",
        name="Hardcoded Database Password Assignment",
        description="Detects hardcoded database password assignments in code or configuration files.",
        pattern=r"""(?i)\b(?:db_pass(?:word)?|database_password|postgres_password|mysql_password|mongo_password|redis_password)\s*[:=]\s*['"]([^'"]{6,})['"]""",
        secret_group=1,
        severity=Severity.HIGH,
        default_confidence=Confidence.HIGH,
        category="database_credentials",
        remediation="Remove hardcoded database passwords from source files and load them from runtime environment secrets.",
        doc_ref="https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        tags=["database", "password"],
    ),
    DetectionRule(
        rule_id="SG-DB-003",
        name="JDBC Connection Password",
        description="Detects JDBC connection strings or properties with embedded passwords.",
        pattern=r"""(?i)jdbc:[a-z0-9:]+://[^\s'"]*[?&;]password=([^&\s'";]{4,})""",
        secret_group=1,
        severity=Severity.HIGH,
        default_confidence=Confidence.HIGH,
        category="database_credentials",
        remediation="Use externalized JNDI/secrets configuration instead of embedding passwords in JDBC URLs.",
        doc_ref="https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        tags=["database", "jdbc"],
    ),
]
