"""Private key and cryptographic material detection rules."""

from secretguard.core.models import Confidence, Severity
from .base import DetectionRule

PRIVATE_KEY_RULES = [
    DetectionRule(
        rule_id="SG-KEY-001",
        name="PEM / SSH Private Key Header",
        description="Detects RSA, EC, DSA, OpenSSH, PGP, or PKCS8 private key blocks.",
        pattern=r"(-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----)",
        secret_group=1,
        severity=Severity.CRITICAL,
        default_confidence=Confidence.VERY_HIGH,
        category="private_keys",
        has_strong_prefix=True,
        remediation="Revoke the compromised key pair, generate a new key, and store private keys outside the repository.",
        doc_ref="https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
        tags=["private_key", "pem", "ssh"],
    ),
    DetectionRule(
        rule_id="SG-KEY-002",
        name="GCP Service Account Private Key JSON",
        description="Detects Google Cloud service account credential JSON private_key_id or private_key fields.",
        pattern=r"""(?i)"private_key"\s*:\s*"(-----BEGIN[^"]{16,})""",
        secret_group=1,
        severity=Severity.CRITICAL,
        default_confidence=Confidence.VERY_HIGH,
        category="private_keys",
        has_strong_prefix=True,
        remediation="Delete the service account key in GCP IAM and use Workload Identity Federation instead.",
        doc_ref="https://cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys",
        tags=["gcp", "private_key"],
    ),
]
