"""Application configuration and secret-safe settings management."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

_SECRET_LOG_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", re.IGNORECASE),
    re.compile(r"\b(sk-[A-Za-z0-9\-_]{12,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{12,})\b"),
    re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,})\b"),
    re.compile(r"([a-zA-Z0-9+.\-]+://[^:\s/]+:)([^@\s/]+)(@)"),
]


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips credential-like patterns from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_log_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_log_text(a) if isinstance(a, str) else a
                    for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_log_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


def redact_log_text(text: str) -> str:
    """Redact common credential shapes from log messages."""
    cleaned = text
    for pattern in _SECRET_LOG_PATTERNS:
        if pattern.groups == 3:
            cleaned = pattern.sub(r"\1***\3", cleaned)
        elif pattern.groups == 1:
            cleaned = pattern.sub(lambda m: m.group(1)[:4] + "****", cleaned)
        else:
            cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def configure_logging(level: str = "INFO") -> None:
    """Configure root SecretGuard logging with credential redaction."""
    logger = logging.getLogger("secretguard")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        handler.addFilter(SecretRedactingFilter())
        logger.addHandler(handler)


def _parse_bool(value: Optional[str], default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_dotenv(dotenv_path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not dotenv_path.is_file() or dotenv_path.is_symlink():
        return values
    try:
        for line in dotenv_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, val = stripped.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                values[key] = val
    except OSError:
        pass
    return values


class SecretGuardSettings(BaseModel):
    """Runtime settings for SecretGuard scanner, API, and optional AI layer."""

    env: str = "development"
    log_level: str = "INFO"
    db_url: str = "sqlite:///./secretguard.db"

    host: str = "127.0.0.1"
    port: int = 8000
    api_token: str = ""
    workspace_root: str = ""

    max_file_size_bytes: int = Field(default=1_048_576, ge=1024, le=52_428_800)
    entropy_threshold: float = Field(default=4.5, ge=2.0, le=7.0)
    min_entropy_length: int = Field(default=20, ge=8, le=128)
    max_workers: int = Field(default=4, ge=1, le=32)
    max_git_commits: int = Field(default=200, ge=1, le=5000)
    default_report_format: str = "json"
    custom_exclusions: List[str] = Field(default_factory=list)
    disabled_rules: List[str] = Field(default_factory=list)
    pre_commit_enabled: bool = False

    # AI Intelligence Layer
    ai_enabled: bool = False
    ai_provider: str = "openai_compatible"
    ai_base_url: str = "https://openrouter.ai/api/v1"
    ai_model: str = "openai/gpt-4o-mini"
    ai_api_key: str = ""
    ai_timeout: int = Field(default=30, ge=5, le=180)
    ai_max_tokens: int = Field(default=1200, ge=100, le=8000)

    # Privacy controls
    privacy_redact_lines: bool = True
    privacy_disclose_ai: bool = True

    def to_safe_dict(self) -> Dict[str, Any]:
        """Return settings dictionary with sensitive credentials removed."""
        data = self.dict()
        has_api_key = bool(self.ai_api_key.strip())
        has_api_token = bool(self.api_token.strip())
        data.pop("ai_api_key", None)
        data.pop("api_token", None)
        data["ai_api_key_configured"] = has_api_key
        data["api_token_configured"] = has_api_token
        return data

    def resolved_workspace_root(self) -> Path:
        """Return validated root directory for dashboard filesystem operations."""
        base = Path(self.workspace_root).expanduser() if self.workspace_root else Path.cwd()
        return base.resolve()


def get_settings(dotenv_path: Optional[Path] = None) -> SecretGuardSettings:
    """Load SecretGuardSettings from environment variables and optional .env file."""
    env_file = dotenv_path or (Path.cwd() / ".env")
    dotenv_vals = _parse_dotenv(env_file)

    def _get(key: str, default: Optional[str] = None) -> Optional[str]:
        if key in os.environ:
            return os.environ[key]
        return dotenv_vals.get(key, default)

    exclusions_raw = _get("SECRETGUARD_CUSTOM_EXCLUSIONS", "") or ""
    custom_exclusions = [e.strip() for e in exclusions_raw.split(",") if e.strip()]

    disabled_raw = _get("SECRETGUARD_DISABLED_RULES", "") or ""
    disabled_rules = [r.strip() for r in disabled_raw.split(",") if r.strip()]

    return SecretGuardSettings(
        env=_get("SECRETGUARD_ENV", "development") or "development",
        log_level=_get("SECRETGUARD_LOG_LEVEL", "INFO") or "INFO",
        db_url=_get("SECRETGUARD_DB_URL", "sqlite:///./secretguard.db")
        or "sqlite:///./secretguard.db",
        host=_get("SECRETGUARD_HOST", "127.0.0.1") or "127.0.0.1",
        port=int(_get("SECRETGUARD_PORT", "8000") or "8000"),
        api_token=_get("SECRETGUARD_API_TOKEN", "") or "",
        workspace_root=_get("SECRETGUARD_WORKSPACE_ROOT", "") or "",
        max_file_size_bytes=int(
            _get("SECRETGUARD_MAX_FILE_SIZE_BYTES", "1048576") or "1048576"
        ),
        entropy_threshold=float(
            _get("SECRETGUARD_ENTROPY_THRESHOLD", "4.5") or "4.5"
        ),
        min_entropy_length=int(
            _get("SECRETGUARD_MIN_ENTROPY_LENGTH", "20") or "20"
        ),
        max_workers=int(_get("SECRETGUARD_MAX_WORKERS", "4") or "4"),
        max_git_commits=int(_get("SECRETGUARD_MAX_GIT_COMMITS", "200") or "200"),
        default_report_format=_get("SECRETGUARD_DEFAULT_REPORT_FORMAT", "json")
        or "json",
        custom_exclusions=custom_exclusions,
        disabled_rules=disabled_rules,
        pre_commit_enabled=_parse_bool(
            _get("SECRETGUARD_PRE_COMMIT_ENABLED"), False
        ),
        ai_enabled=_parse_bool(_get("SECRETGUARD_AI_ENABLED"), False),
        ai_provider=_get("AI_PROVIDER", "openai_compatible") or "openai_compatible",
        ai_base_url=_get("AI_BASE_URL", "https://openrouter.ai/api/v1")
        or "https://openrouter.ai/api/v1",
        ai_model=_get("AI_MODEL", "openai/gpt-4o-mini") or "openai/gpt-4o-mini",
        ai_api_key=_get("AI_API_KEY", "") or "",
        ai_timeout=int(_get("AI_TIMEOUT", "30") or "30"),
        ai_max_tokens=int(_get("AI_MAX_TOKENS", "1200") or "1200"),
        privacy_redact_lines=_parse_bool(
            _get("SECRETGUARD_PRIVACY_REDACT_LINES"), True
        ),
        privacy_disclose_ai=_parse_bool(
            _get("SECRETGUARD_PRIVACY_DISCLOSE_AI"), True
        ),
    )


def save_env_settings(settings: SecretGuardSettings, env_path: Optional[Path] = None) -> None:
    """Persist non-secret environment defaults cleanly if needed (never writes empty keys unnecessarily)."""
    target = env_path or (Path.cwd() / ".env")
    existing = _parse_dotenv(target)
    existing.update(
        {
            "SECRETGUARD_AI_ENABLED": "true" if settings.ai_enabled else "false",
            "AI_PROVIDER": settings.ai_provider,
            "AI_BASE_URL": settings.ai_base_url,
            "AI_MODEL": settings.ai_model,
            "AI_TIMEOUT": str(settings.ai_timeout),
            "AI_MAX_TOKENS": str(settings.ai_max_tokens),
            "SECRETGUARD_MAX_FILE_SIZE_BYTES": str(settings.max_file_size_bytes),
            "SECRETGUARD_ENTROPY_THRESHOLD": str(settings.entropy_threshold),
            "SECRETGUARD_MIN_ENTROPY_LENGTH": str(settings.min_entropy_length),
            "SECRETGUARD_DEFAULT_REPORT_FORMAT": settings.default_report_format,
        }
    )
    lines = [f"{k}={v}" for k, v in existing.items()]
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
