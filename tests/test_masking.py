"""Tests for secret masking and SHA-256 fingerprinting."""

from secretguard.core.masking import compute_fingerprint, mask_line, mask_secret


def test_mask_secret_never_exposes_full_value():
    samples = [
        "abc",
        "12345678",
        "sk_" + "live_" + "9876543210abcdefABCDEF12",
        "AKIA" + "IOSFODNN7EXAMPLE",
        "postgres://admin:S3cur3P@ssw0rd!@db.internal:5432/prod",
    ]
    for raw in samples:
        masked = mask_secret(raw)
        assert raw not in masked
        assert "*" in masked


def test_mask_private_key_header():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."
    masked = mask_secret(pem)
    assert "REDACTED" in masked
    assert "MIIEpAIBAAKCAQEA" not in masked


def test_mask_line_redacts_multiple_secrets():
    token1 = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    token2 = "AKIA" + "Z1X2C3V4B5N6M7L8"
    line = f'PRIMARY="{token1}" SECONDARY="{token2}"'
    s1 = line.index(token1)
    s2 = line.index(token2)
    masked = mask_line(line, [(s1, s1 + len(token1)), (s2, s2 + len(token2))])
    assert token1 not in masked
    assert token2 not in masked
    assert "PRIMARY=" in masked
    assert "SECONDARY=" in masked


def test_compute_fingerprint_is_deterministic_and_one_way():
    secret = "synthetic_secret_value_1234567890"
    fp1 = compute_fingerprint("SG-GEN-001", secret, "app/config.py")
    fp2 = compute_fingerprint("SG-GEN-001", secret, "app/config.py")
    fp3 = compute_fingerprint("SG-GEN-002", secret, "app/config.py")
    assert fp1 == fp2
    assert fp1 != fp3
    assert len(fp1) == 64
    assert secret not in fp1
