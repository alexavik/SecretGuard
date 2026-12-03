"""Tests for multi-layer pattern, entropy, and contextual detection."""

from secretguard.core.detector import SecretDetector
from secretguard.core.models import Confidence, DetectionMethod, Severity


def test_detects_synthetic_cloud_and_token_credentials():
    detector = SecretDetector()
    aws_key = "AKIA" + "9876543210ABCDEF"
    gh_token = "ghp_" + "9x8y7z6w5v4u3t2s1r0q9p8o7n6m5l4k3j2i"
    db_url = "postgresql://appuser:Str0ngDbP@ss99@db.example.internal:5432/appdb"
    tg_token = "123456789:ABCdefGHIjklMNOpqrsTUVwxyz123456789"
    pem_line = "-----BEGIN RSA " + "PRIVATE KEY-----"

    sample = "\n".join(
        [
            f'AWS_ACCESS_KEY_ID = "{aws_key}"',
            f'GITHUB_TOKEN = "{gh_token}"',
            f'DATABASE_URL = "{db_url}"',
            f'TELEGRAM_BOT_TOKEN = "{tg_token}"',
            pem_line,
        ]
    )

    findings, line_count = detector.scan_text(sample, "config/settings.py")
    assert line_count == 5
    rule_ids = {f.rule_id for f in findings}
    assert "SG-CLOUD-001" in rule_ids
    assert "SG-TOK-001" in rule_ids
    assert "SG-DB-001" in rule_ids
    assert "SG-TOK-004" in rule_ids
    assert "SG-KEY-001" in rule_ids

    # Ensure no raw secrets leak into findings
    for f in findings:
        assert aws_key not in f.masked_evidence
        assert gh_token not in f.masked_evidence
        assert "Str0ngDbP@ss99" not in f.masked_evidence
        assert tg_token not in f.masked_evidence
        assert aws_key not in f.masked_line
        assert gh_token not in f.masked_line
        assert "Str0ngDbP@ss99" not in f.masked_line
        assert tg_token not in f.masked_line


def test_ignores_ordinary_source_code_and_placeholders():
    detector = SecretDetector()
    clean_code = """
import math

def calculate_total(items):
    endpoint = "https://api.example.com/v1/orders/summary"
    placeholder_key = "your_api_key_placeholder_here_12345"
    request_uuid = "550e8400-e29b-41d4-a716-446655440000"
    return sum(item["price"] for item in items)
"""
    findings, _ = detector.scan_text(clean_code, "app/billing.py")
    assert findings == []


def test_risk_and_confidence_separation_and_hybrid_merge():
    detector = SecretDetector()
    stripe_test = "sk_test_" + "51NxK9AbCdEfGhIjKlMnOpQrStUvWxYz12"
    code = f'STRIPE_KEY = "{stripe_test}"'
    findings, _ = detector.scan_text(code, ".env")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "SG-TOK-006"
    # Stripe test key is low severity even with high/very_high confidence
    assert finding.severity in {Severity.LOW, Severity.MEDIUM}
    assert finding.confidence in {Confidence.HIGH, Confidence.VERY_HIGH}
    assert finding.detection_method in {DetectionMethod.PATTERN, DetectionMethod.HYBRID}
