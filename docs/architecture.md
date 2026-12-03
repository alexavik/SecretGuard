# SecretGuard Architecture

SecretGuard follows a modular, layered local-first architecture with strict separation between deterministic detection, Git intelligence, SQLite persistence, web API, and optional AI analysis.

```
┌─────────────────────────────────────────────────────────────┐
│                 Interfaces (CLI & Web UI)                   │
│   Typer + Rich CLI (`secretguard/cli`)                      │
│   React + TypeScript + Recharts Dashboard (`frontend/`)     │
└──────────────┬───────────────────────────────┬──────────────┘
               │                               │
               ▼                               ▼
┌──────────────────────────────┐  ┌───────────────────────────┐
│   Core Detection Engine      │  │   FastAPI REST Backend    │
│   - file_walker (safe walk)  │  │   - localhost-only default│
│   - rules (regex + YAML)     │  │   - path boundary guard   │
│   - entropy + context        │  │   - background scan jobs  │
│   - risk/confidence scorer   │  └────────────┬──────────────┘
│   - masking + SHA-256 hash   │               │
└──────────────┬───────────────┘               │
               │                               ▼
               ▼                  ┌───────────────────────────┐
┌──────────────────────────────┐  │   SQLite + SQLAlchemy     │
│   Git Intelligence           │  │   scans, findings, repos, │
│   - tracked, staged, history │  │   rules, suppressions,    │
│   - baseline comparison      │  │   ai_analyses, settings   │
└──────────────────────────────┘  └────────────┬──────────────┘
                                               │
                                               ▼
                                  ┌───────────────────────────┐
                                  │   Optional AI Layer       │
                                  │   - redaction.py boundary │
                                  │   - OpenAI/OpenRouter API │
                                  │   - Pydantic validation   │
                                  └───────────────────────────┘
```

## Module Boundaries

- **`secretguard/core/`**: File discovery, regex/entropy/context detector, deterministic risk & confidence separation, secret masking, and threaded scanner. Never imports `fastapi` or `cli`.
- **`secretguard/rules/`**: Modular rule definitions (`cloud.py`, `database.py`, `tokens.py`, `private_keys.py`, `generic.py`) and custom YAML loader (`custom/`).
- **`secretguard/git/`**: Read-only Git inspection via GitPython (`repository.py`, `staged.py`, `history.py`). Never pushes, rewrites history, or modifies commits.
- **`secretguard/database/`**: 7-table SQLite schema with automatic corruption recovery (`DatabaseManager`).
- **`secretguard/reports/`**: Pure-Python JSON, standalone escaped HTML, and SARIF 2.1.0 generators.
- **`secretguard/intelligence/`**: Dedicated redaction layer (`redaction.py`), prompt-injection-resistant templates (`prompts.py`), OpenAI-compatible HTTPX client (`provider.py`), and strict Pydantic response validation (`schemas.py`).
- **`secretguard/api/`**: FastAPI routes serving API endpoints and built `frontend/dist` static assets.
