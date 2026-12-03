"""SARIF 2.1.0 report generator for GitHub Code Scanning and CI integrations."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from secretguard import __app_name__, __version__
from secretguard.core.models import ScanResult, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFORMATIONAL: "note",
}


def generate_sarif_report(scan_result: ScanResult) -> str:
    """Generate a SARIF v2.1.0 document containing only masked evidence."""
    rules_index: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for finding in scan_result.findings:
        if finding.rule_id not in rules_index:
            rules_index[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_name,
                "shortDescription": {"text": finding.rule_name},
                "fullDescription": {"text": finding.remediation or finding.rule_name},
                "help": {"text": finding.remediation},
                "properties": {
                    "category": finding.category,
                    "security-severity": str(round(finding.risk_score / 10.0, 1)),
                },
            }

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {
                    "text": (
                        f"{finding.rule_name} detected ({finding.masked_evidence}). "
                        f"{finding.remediation}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.file_path.replace("\\", "/"),
                            },
                            "region": {
                                "startLine": max(1, finding.line_number),
                                "startColumn": max(1, finding.column_start + 1),
                                "endColumn": max(1, finding.column_end + 1),
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": finding.fingerprint,
                },
                "properties": {
                    "severity": finding.severity.value,
                    "confidence": finding.confidence.value,
                    "detectionMethod": finding.detection_method.value,
                    "suppressed": finding.is_suppressed,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": __app_name__,
                        "version": __version__,
                        "informationUri": "https://github.com/Avik911/SecretGuard",
                        "rules": list(rules_index.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
