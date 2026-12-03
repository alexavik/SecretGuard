"""Tests for Shannon entropy analysis and false-positive filtering."""

from secretguard.core.entropy import (
    extract_high_entropy_candidates,
    is_likely_non_secret,
    shannon_entropy,
)


def test_shannon_entropy_basics():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    high = shannon_entropy("aB3$kL9!mN2@pQ7#zX5&wR8*")
    assert high > 4.2


def test_filters_non_secret_patterns():
    assert is_likely_non_secret("550e8400-e29b-41d4-a716-446655440000")
    assert is_likely_non_secret("https://example.com/api/v1/projects/overview")
    assert is_likely_non_secret("src/components/dashboard/OverviewPanel.tsx")
    assert is_likely_non_secret("your_api_key_placeholder_here_12345")
    assert is_likely_non_secret("aaaaaaaaaaaaaaaaaaaa")


def test_extracts_genuine_high_entropy_candidate():
    synthetic = "Zx9Km2Qp7Vw4Rn8Yt1Bc6Df3Gh5Hj0Lm"
    line = f'SERVICE_SIGNING_SECRET = "{synthetic}"'
    cands = extract_high_entropy_candidates(line, min_length=20, threshold=4.3)
    assert len(cands) == 1
    assert cands[0].value == synthetic
    assert cands[0].entropy >= 4.3
