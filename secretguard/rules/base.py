"""Rule model, registry, and custom YAML rule loader."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Dict, Iterable, List, Optional, Pattern
import yaml

from secretguard.core.models import Confidence, Severity


@dataclass
class DetectionRule:
    """Declarative definition for a secret detection rule."""

    rule_id: str
    name: str
    description: str
    pattern: str
    severity: Severity
    default_confidence: Confidence
    category: str
    remediation: str
    doc_ref: str = ""
    secret_group: int = 0
    min_entropy: Optional[float] = None
    has_strong_prefix: bool = False
    multiline: bool = False
    enabled: bool = True
    tags: List[str] = field(default_factory=list)

    _compiled: Optional[Pattern[str]] = field(default=None, init=False, repr=False)

    def compiled(self) -> Pattern[str]:
        """Compile and cache the rule regex."""
        if self._compiled is None:
            flags = re.MULTILINE | re.DOTALL if self.multiline else 0
            self._compiled = re.compile(self.pattern, flags)
        return self._compiled

    def to_metadata_dict(self) -> Dict[str, object]:
        """Return safe metadata dictionary for CLI/API display."""
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity.value,
            "default_confidence": self.default_confidence.value,
            "category": self.category,
            "remediation": self.remediation,
            "doc_ref": self.doc_ref,
            "enabled": self.enabled,
            "has_strong_prefix": self.has_strong_prefix,
            "tags": self.tags,
        }


class RuleRegistry:
    """Manages built-in and custom YAML detection rules."""

    def __init__(self, disabled_rules: Iterable[str] = ()) -> None:
        self._rules: Dict[str, DetectionRule] = {}
        self._disabled = {r.strip() for r in disabled_rules if r.strip()}

    def register(self, rule: DetectionRule) -> None:
        if rule.rule_id in self._disabled:
            rule.enabled = False
        # Pre-compile to catch invalid regexes early
        rule.compiled()
        self._rules[rule.rule_id] = rule

    def register_many(self, rules: Iterable[DetectionRule]) -> None:
        for rule in rules:
            self.register(rule)

    def get(self, rule_id: str) -> Optional[DetectionRule]:
        return self._rules.get(rule_id)

    def all_rules(self, include_disabled: bool = False) -> List[DetectionRule]:
        rules = list(self._rules.values())
        if include_disabled:
            return rules
        return [r for r in rules if r.enabled]

    def load_yaml_file(self, yaml_path: Path) -> int:
        """Load custom rules from a YAML file; returns number of rules loaded."""
        if not yaml_path.is_file() or yaml_path.is_symlink():
            return 0
        try:
            data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            return 0

        if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
            return 0

        count = 0
        for item in data["rules"]:
            if not isinstance(item, dict):
                continue
            if item.get("enabled", True) is False:
                continue
            try:
                rule = DetectionRule(
                    rule_id=str(item["rule_id"]),
                    name=str(item["name"]),
                    description=str(item.get("description", "")),
                    pattern=str(item["pattern"]),
                    severity=Severity(str(item.get("severity", "medium")).lower()),
                    default_confidence=Confidence(
                        str(item.get("default_confidence", "medium")).lower()
                    ),
                    category=str(item.get("category", "custom")),
                    remediation=str(
                        item.get(
                            "remediation",
                            "Rotate the exposed credential and move it to a secure secrets manager.",
                        )
                    ),
                    doc_ref=str(item.get("doc_ref", "")),
                    secret_group=int(item.get("secret_group", 0)),
                    min_entropy=(
                        float(item["min_entropy"])
                        if item.get("min_entropy") is not None
                        else None
                    ),
                    has_strong_prefix=bool(item.get("has_strong_prefix", False)),
                    tags=[str(t) for t in item.get("tags", ["custom"])],
                )
                self.register(rule)
                count += 1
            except (KeyError, ValueError, re.error):
                continue
        return count


def get_default_registry(
    disabled_rules: Iterable[str] = (),
    custom_rule_paths: Iterable[Path] = (),
) -> RuleRegistry:
    """Create a RuleRegistry populated with all built-in and custom rules."""
    from .cloud import CLOUD_RULES
    from .database import DATABASE_RULES
    from .generic import GENERIC_RULES
    from .private_keys import PRIVATE_KEY_RULES
    from .tokens import TOKEN_RULES

    registry = RuleRegistry(disabled_rules=disabled_rules)
    registry.register_many(PRIVATE_KEY_RULES)
    registry.register_many(CLOUD_RULES)
    registry.register_many(DATABASE_RULES)
    registry.register_many(TOKEN_RULES)
    registry.register_many(GENERIC_RULES)

    builtin_custom_dir = Path(__file__).parent / "custom"
    if builtin_custom_dir.is_dir():
        for yaml_file in sorted(builtin_custom_dir.glob("*.y*ml")):
            registry.load_yaml_file(yaml_file)

    for custom_path in custom_rule_paths:
        registry.load_yaml_file(custom_path)

    return registry
