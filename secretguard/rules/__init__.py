"""Modular secret detection rules and custom rule loader."""

from .base import DetectionRule, RuleRegistry, get_default_registry

__all__ = ["DetectionRule", "RuleRegistry", "get_default_registry"]
