# Privacy & Security Model

SecretGuard is built around a strict **local-first, zero-secret-leakage** architecture.

## Core Guarantees

1. **No Raw Secret Persistence**: Matched credentials are masked (`mask_secret` / `mask_line`) before being returned by the detector, written to SQLite, exported to JSON/HTML/SARIF, or printed to the terminal.
2. **One-Way SHA-256 Fingerprints**: Findings are deduplicated and tracked across scans using one-way SHA-256 digests.
3. **Offline Core**: Scanning, Git history inspection, CLI commands, SQLite storage, and report exports require zero internet connectivity.
4. **Strict AI Input Redaction**: When optional AI analysis is enabled:
   - `secretguard/intelligence/redaction.py` strips raw credentials, private key blocks, database passwords, and inline tokens before any prompt is assembled.
   - Complete source files and `.env` files are never transmitted.
   - `AI_API_KEY` is never logged, stored in SQLite, or returned by `/api/settings`.
   - AI outputs are validated against strict Pydantic schemas and treated as untrusted text (never executed).
   - SecretGuard v1.0 never performs live credential verification against third-party services.
5. **Filesystem & API Hardening**:
   - Symlinks are skipped by default and directory traversal is confined inside the configured `workspace_root`.
   - Binary files and oversized files are skipped safely.
   - Standalone HTML reports escape all untrusted strings with `html.escape()`.
   - Dashboard binds to `127.0.0.1` by default, with optional `SECRETGUARD_API_TOKEN` authentication if exposed remotely behind HTTPS.
