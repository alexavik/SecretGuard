"""Tests for AI redaction, mocked provider integration, and schema validation."""

import json

import httpx
import pytest

from secretguard.config.settings import SecretGuardSettings
from secretguard.core.detector import SecretDetector
from secretguard.core.models import ScanResult, ScanSummary
from secretguard.intelligence import (
    AINotConfiguredError,
    AIProviderError,
    OpenAICompatibleProvider,
    SecretAIAnalyzer,
    sanitize_finding_for_ai,
)


def test_ai_request_contains_zero_raw_credentials():
    raw_aws = "AKIA" + "9988776655443322"
    raw_gh = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    detector = SecretDetector()
    findings, _ = detector.scan_text(
        f'AWS="{raw_aws}"\nGH="{raw_gh}"\n', "deploy/secrets.env"
    )
    assert len(findings) == 2

    captured_payloads = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        captured_payloads.append(body)
        # Verify Authorization header never leaks into payload
        assert "sk-test-ai-key" not in body
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "explanation": "Detected a masked AWS access key identifier.",
                                    "security_implications": "May grant cloud resource access if active.",
                                    "false_positive_likelihood": "low",
                                    "false_positive_reasoning": "Matches AKIA prefix in an env file.",
                                    "remediation_steps": [
                                        "Revoke and rotate the IAM access key.",
                                        "Use IAM roles or environment secrets.",
                                    ],
                                    "secure_code_alternative": "os.environ['AWS_ACCESS_KEY_ID']",
                                }
                            )
                        }
                    }
                ]
            },
        )

    settings = SecretGuardSettings(
        ai_enabled=True,
        ai_base_url="https://mock.ai.local/v1",
        ai_model="mock-model",
        ai_api_key="sk-test-ai-key-synthetic",
    )
    provider = OpenAICompatibleProvider(
        settings=settings, transport=httpx.MockTransport(mock_handler)
    )
    analyzer = SecretAIAnalyzer(settings=settings, provider=provider)
    analysis = analyzer.analyze_finding(findings[0])

    assert len(captured_payloads) == 1
    sent_text = captured_payloads[0]
    assert raw_aws not in sent_text
    assert raw_gh not in sent_text
    assert analysis.false_positive_likelihood == "low"
    assert len(analysis.remediation_steps) == 2


def test_ai_disabled_raises_clean_error():
    detector = SecretDetector()
    findings, _ = detector.scan_text(
        'API_KEY = "AIza' + 'X' * 35 + '"\n', "app.py"
    )
    analyzer = SecretAIAnalyzer(settings=SecretGuardSettings(ai_enabled=False))
    with pytest.raises(AINotConfiguredError):
        analyzer.analyze_finding(findings[0])


def test_ai_invalid_json_output_rejected():
    detector = SecretDetector()
    findings, _ = detector.scan_text(
        'API_KEY = "AIza' + 'Y' * 35 + '"\n', "app.py"
    )

    def bad_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "not valid json"}}]}
        )

    settings = SecretGuardSettings(ai_enabled=True, ai_api_key="synthetic-key")
    provider = OpenAICompatibleProvider(
        settings=settings, transport=httpx.MockTransport(bad_handler)
    )
    analyzer = SecretAIAnalyzer(settings=settings, provider=provider)
    with pytest.raises(AIProviderError):
        analyzer.analyze_finding(findings[0])


def test_sanitize_finding_strips_extra_inline_secrets():
    detector = SecretDetector()
    raw_pw = "SuperSecretDb99!"
    findings, _ = detector.scan_text(
        f'DSN="postgresql://admin:{raw_pw}@db.internal:5432/app"\n', "cfg.py"
    )
    payload = sanitize_finding_for_ai(findings[0])
    serialized = json.dumps(payload)
    assert raw_pw not in serialized
