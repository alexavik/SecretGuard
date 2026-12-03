"""Configuration and exclusion rules for SecretGuard."""

from .exclusions import (
    DEFAULT_EXCLUDED_DIRS,
    DEFAULT_EXCLUDED_EXTENSIONS,
    DEFAULT_EXCLUDED_FILENAMES,
    IgnoreMatcher,
    load_ignore_patterns,
)
from .settings import SecretGuardSettings, get_settings, save_env_settings

__all__ = [
    "DEFAULT_EXCLUDED_DIRS",
    "DEFAULT_EXCLUDED_EXTENSIONS",
    "DEFAULT_EXCLUDED_FILENAMES",
    "IgnoreMatcher",
    "load_ignore_patterns",
    "SecretGuardSettings",
    "get_settings",
    "save_env_settings",
]
