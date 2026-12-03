# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Security & Privacy Architecture

SecretGuard is designed as a **local-first** security tool:

- **No Raw Secret Persistence**: Detected credentials are masked before being stored in SQLite, written to JSON/HTML/SARIF reports, printed to terminal logs, or returned over the API.
- **Strict AI Redaction**: When the optional AI layer is enabled, raw credential values, private keys, and full source/.env files are never transmitted. Only sanitized metadata and minimal masked context snippets are sent.
- **Untrusted Repository Input**: Scanned files are never executed or evaluated. HTML reports escape all untrusted content.
- **Localhost Binding by Default**: The web dashboard and REST API bind to `127.0.0.1` by default and restrict scan targets to validated paths.
- **No Credential Validation**: SecretGuard v1.0 does not make outbound requests to test whether detected tokens are live.

## Reporting a Vulnerability

If you discover a security vulnerability in SecretGuard (for example, a secret-masking bypass, path traversal issue, XSS in HTML reports, or unintended secret disclosure):

1. **Do not** open a public GitHub issue with exploit details.
2. Report the issue privately via GitHub Security Advisories or direct maintainer contact.
3. Include a clear description, reproduction steps using synthetic data, and suggested remediation if available.

We aim to acknowledge reports within 48 hours and release a fix promptly.
