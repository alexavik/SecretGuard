<p align="center">
  <img src="assets/banner.svg" alt="SecretGuard — AI-Powered Secret Detection & Repository Security" width="100%" />
</p>

<p align="center">
  <img src="assets/logo.svg" alt="SecretGuard Logo" width="76" />
</p>

<h1 align="center">SecretGuard</h1>

<p align="center">
  <strong>AI-Powered Secret Detection &amp; Repository Security Platform</strong><br />
  Local-first credential detection, Git history auditing, sanitized reporting, and optional AI triage.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Version-1.0.0-6366f1.svg" alt="Version 1.0.0" />
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB.svg" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/FastAPI-0.115-009688.svg" alt="FastAPI 0.115" />
  <img src="https://img.shields.io/badge/React-18%20%2B%20TypeScript-61DAFB.svg" alt="React 18 + TypeScript" />
  <img src="https://img.shields.io/badge/Platforms-Termux%20%7C%20Windows%20%7C%20Linux-1e293b.svg" alt="Platforms" />
</p>

---

## Table of Contents

- [Project Overview](#project-overview)
- [Why SecretGuard Exists](#why-secretguard-exists)
- [Key Features](#key-features)
- [Capabilities Matrix](#capabilities-matrix)
- [Technology Stack](#technology-stack)
- [Architecture Diagram](#architecture-diagram)
- [Dashboard Preview & Views](#dashboard-preview--views)
- [CLI Terminal Demonstrations](#cli-terminal-demonstrations)
- [Supported Operating Systems](#supported-operating-systems)
- [Installation Guide](#installation-guide)
- [Configuration Guide](#configuration-guide)
- [AI Integration Guide](#ai-integration-guide)
- [CLI Command Reference](#cli-command-reference)
- [Web Dashboard Guide](#web-dashboard-guide)
- [Detection Capabilities](#detection-capabilities)
- [Git Scanning Guide](#git-scanning-guide)
- [Report Formats](#report-formats)
- [Privacy and Security Architecture](#privacy-and-security-architecture)
- [Troubleshooting](#troubleshooting)
- [Frequently Asked Questions](#frequently-asked-questions)
- [Roadmap](#roadmap)
- [Contribution Guidelines](#contribution-guidelines)
- [License & Security Reporting](#license--security-reporting)

---

## Project Overview

**SecretGuard** is an open-source, privacy-first cybersecurity platform designed to detect exposed credentials, API keys, database passwords, private cryptographic keys, and authentication tokens across local codebases and Git repositories.

The entire core engine—file discovery, 26 pattern rules, custom YAML rules, Shannon entropy analysis, contextual scoring, secret masking, Git staged/history scanning, SQLite storage, CLI output, and JSON/HTML/SARIF reports—runs **100% locally and offline**. An optional AI intelligence layer assists with triage and remediation using **strictly redacted metadata only**.

---

## Why SecretGuard Exists

Developers frequently commit `.env` values, cloud keys, database URIs, or test tokens by accident, and existing tools are often either heavyweight enterprise SaaS agents or CLI-only regex scripts with high false-positive rates and no local triage UI. SecretGuard bridges that gap with:

- **Zero mandatory cloud dependency**: Your source code never leaves your machine unless you opt into AI summaries on masked metadata.
- **Signal over noise**: Combines regex matching, charset-aware entropy thresholds, and surrounding code context while separating **Risk (Severity)** from **Confidence**.
- **Low-resource footprint**: Runs smoothly on standard laptops and Android Termux ARM64 devices without microservices, Redis, or Kubernetes.

---

## Key Features

- **Multi-Layer Secret Detection**: Pattern rules + Shannon entropy + 5-line surrounding context inspection.
- **Automatic Masking & Fingerprinting**: Credentials are masked immediately (`mask_secret` / `mask_line`) and hashed via one-way SHA-256 fingerprints before hitting logs, SQLite, reports, or API payloads.
- **Git-Aware Auditing**: Scans tracked files, staged index changes (including unborn repositories with zero commits), and bounded commit history with `still_present` tracking.
- **Modern Dark Security Dashboard**: Responsive React + TypeScript + Recharts web UI served by FastAPI on `http://127.0.0.1:8000`.
- **Sanitized Export Formats**: Machine-readable **JSON**, standalone XSS-escaped **HTML**, and **SARIF 2.1.0** for code-scanning pipelines.
- **Optional Privacy-Hardened AI**: OpenAI / OpenRouter / self-hosted compatible client with dedicated input redaction and Pydantic output validation.

---

## Capabilities Matrix

| Capability | SecretGuard v1.0.0 | Notes |
| --- | --- | --- |
| Offline Regex + Entropy Scanning | Yes | Works without internet or AI keys |
| Risk vs. Confidence Separation | Yes | Independent deterministic scoring (`0-100`) |
| Custom YAML Detection Rules | Yes | `.secretguard-rules.yaml` & `secretguard/rules/custom/` |
| Git Staged & Commit History Scan | Yes | Bounded commit depth, handles unborn repos |
| Optional Pre-Commit Hook | Yes | Explicit opt-in via `secretguard hook install` |
| SQLite Local Persistence | Yes | 7 tables with automatic corruption recovery |
| Sanitized JSON / HTML / SARIF | Yes | Masked evidence only; HTML escapes untrusted text |
| Optional AI Triage & Q&A | Yes | Redacted metadata only; Pydantic-validated |
| Live Credential Testing | No | Intentionally omitted in v1.0.0 |

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Core & Git** | Python 3.11+, GitPython, PyYAML, SHA-256, Shannon Entropy |
| **CLI** | Typer, Rich, Colorama |
| **Backend & Database** | FastAPI, Uvicorn, Pydantic, SQLAlchemy, SQLite, HTTPX |
| **Frontend Dashboard** | React 18, TypeScript, Vite, Tailwind CSS v3, Lucide Icons, Recharts |
| **Testing & CI** | Pytest, FastAPI TestClient, Vitest, Testing Library, GitHub Actions |

---

## Architecture Diagram

<p align="center">
  <img src="assets/architecture.svg" alt="SecretGuard Architecture Diagram" width="100%" />
</p>

See [docs/architecture.md](docs/architecture.md) for detailed module boundaries.

---

## Dashboard Preview & Views

The React + TypeScript dashboard (`http://127.0.0.1:8000`) includes 8 real-data views backed by SQLite and FastAPI:

| View | Purpose |
| --- | --- |
| **Overview** | Total scans, findings, critical/high counters, Recharts severity distribution & trend charts, and recent scan history |
| **Scan Center** | Workspace-scoped directory browser, scan mode selector (`directory`, `git_tracked`, `git_staged`, `git_history`), live progress bar, and cancellation |
| **Findings Explorer** | Search, severity/category/confidence/extension filters, sorting, pagination, slide-over detail drawer, and suppression with required audit reason |
| **Repositories** | Tracked directories & Git repositories with branch metadata and finding counts |
| **AI Intelligence** | Optional sanitized scan summary and Q&A assistant over masked findings |
| **Reports** | Live JSON / HTML / SARIF preview and direct file downloads |
| **Detection Rules** | Searchable rule catalog with live enable/disable toggles |
| **Settings** | AI provider config (keys stay server-side), entropy/file-size limits, custom exclusions, and privacy toggles |

> *Note*: Interactive browser screenshots are not bundled in `assets/screenshots/` because this build environment runs headless without browser screenshot automation.

---

## CLI Terminal Demonstrations

```text
$ secretguard doctor
╭──────────────────────────────────────────────────────────────╮
│   ____                      _    ____                     _  │
│  / ___|  ___  ___ _ __ ___ | |_ / ___|_   _  __ _ _ __ __| | │
│  \___ \ / _ \/ __| '__/ _ \| __| |  _| | | |/ _` | '__/ _` | │
│   ___) |  __/ (__| | |  __/| |_| |_| | |_| | (_| | | | (_| | │
│  |____/ \___|\___|_|  \___| \__|\____|\__,_|\__,_|_|  \__,_| │
│ AI-Powered Secret Detection & Repository Security · v1.0.0   │
╰──────────────────────────────────────────────────────────────╯
  PASS  Platform: termux (Android / aarch64)
  PASS  Python Version: 3.14.10
  PASS  SQLite Storage: OK (0 scans stored)
  PASS  Git Integration: OK (cwd not a git repo)
  PASS  Detection Rules: 26 active rules
  PASS  AI Intelligence: Disabled (offline local-first mode)
  PASS  Dashboard Assets: Built (frontend/dist)
```

```text
$ secretguard scan docs/ --no-save --no-fail-on-findings
╭──────────────────────────────── Scan Summary ────────────────────────────────╮
│ Scan ID:   2fe6a4656e974270                                                  │
│ Target:    /data/user/0/ai.antigem/files/home/storage/SecretGuard/docs       │
│ Mode:      directory                                                         │
│ Status:    COMPLETED                                                         │
│ Coverage:  6 scanned / 0 skipped / 386 lines (138 ms)                        │
╰──────────────────────────────────────────────────────────────────────────────╯
               Severity Breakdown
┏━━━━━━━━━━┳━━━━━━┳━━━━━━━━┳━━━━━┳━━━━━━┳━━━━━━━┓
┃ Critical ┃ High ┃ Medium ┃ Low ┃ Info ┃ Total ┃
┡━━━━━━━━━━╇━━━━━━╇━━━━━━━━╇━━━━━╇━━━━━━╇━━━━━━━┩
│        0 │    0 │      0 │   0 │    0 │     0 │
└──────────┴──────┴────────┴─────┴──────┴───────┘
No exposed secrets detected.
```

---

## Supported Operating Systems

| Platform | Compatibility Status | Verification Notes |
| --- | --- | --- |
| **Android Termux (ARM64)** | **Verified & Tested** | Directly tested on Python `3.14.10`, Node `v26.13.1`, `pnpm 12.22.0` (`24` pytest + `3` Vitest passing). |
| **Linux (Ubuntu / Debian / Kali / Fedora)** | Engineered / Pending Host Run | Cross-platform Python + GitHub Actions `ubuntu-latest` CI configured; not directly run on a physical desktop Linux host in this session. |
| **Windows 10 / 11 (PowerShell)** | Engineered / Pending Host Run | Cross-platform `pathlib` + `colorama.just_fix_windows_console()` + UTF-8 console support; not directly executed on a Windows host in this session. |

---

## Installation Guide

### Mandatory vs. Optional Dependencies
- **Mandatory (Core + CLI + API)**: Python 3.11+, Git, and Python packages in [requirements.txt](requirements.txt).
- **Optional (Dashboard Source Build & Dev)**: Node.js 20+ and `pnpm` (required only if rebuilding `frontend/dist/`).
- **Optional (AI Triage)**: An OpenAI-compatible, OpenRouter, or self-hosted LLM endpoint + `AI_API_KEY`.

### 1. Android Termux (ARM64)

```bash
pkg update
pkg install python git nodejs clang
npm install -g pnpm

git clone https://github.com/alexavik/SecretGuard.git
cd SecretGuard

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip wheel setuptools
pip install -e ".[dev]"

# Optional: build frontend dashboard bundle
cd frontend
pnpm install
pnpm approve-builds -y esbuild
pnpm build
cd ..

secretguard doctor
secretguard dashboard
```

### 2. Windows 10 / 11 (PowerShell)

```powershell
# Ensure Python 3.11+ and Git for Windows are installed
git clone https://github.com/alexavik/SecretGuard.git
cd SecretGuard

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip wheel setuptools
pip install -e ".[dev]"

# Optional: build frontend dashboard bundle (requires Node.js + pnpm)
cd frontend
pnpm install
pnpm build
cd ..

secretguard doctor
secretguard dashboard
```

### 3. Linux (Ubuntu / Debian / Kali / Fedora)

```bash
# Ubuntu / Debian / Kali: sudo apt install -y python3 python3-venv python3-pip git nodejs npm
# Fedora:                sudo dnf install -y python3 python3-pip git nodejs npm
git clone https://github.com/alexavik/SecretGuard.git
cd SecretGuard

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip wheel setuptools
pip install -e ".[dev]"

# Optional: build frontend dashboard bundle
cd frontend
pnpm install
pnpm build
cd ..

secretguard doctor
secretguard dashboard
```

Full setup, Docker Compose, troubleshooting, and uninstall instructions are in [docs/installation.md](docs/installation.md).

---

## Configuration Guide

Copy [.env.example](.env.example) to `.env` (never commit `.env`):

| Variable | Default | Description |
| --- | --- | --- |
| `SECRETGUARD_DB_URL` | `sqlite:///./secretguard.db` | SQLite database connection URL |
| `SECRETGUARD_HOST` | `127.0.0.1` | Dashboard/API bind host |
| `SECRETGUARD_PORT` | `8000` | Dashboard/API bind port |
| `SECRETGUARD_WORKSPACE_ROOT` | *(cwd)* | Allowed root boundary for dashboard scans |
| `SECRETGUARD_API_TOKEN` | *(empty)* | Optional Bearer token for API authentication |
| `SECRETGUARD_MAX_FILE_SIZE_BYTES` | `1048576` | Max file size scanned (1 MiB) |
| `SECRETGUARD_ENTROPY_THRESHOLD` | `4.5` | Shannon entropy cutoff |
| `SECRETGUARD_MIN_ENTROPY_LENGTH` | `20` | Minimum candidate token length |

---

## AI Integration Guide

AI features are **disabled by default** (`SECRETGUARD_AI_ENABLED=false`). To enable:

```env
SECRETGUARD_AI_ENABLED=true
AI_PROVIDER=openai_compatible
AI_BASE_URL=https://openrouter.ai/api/v1
AI_MODEL=openai/gpt-4o-mini
AI_API_KEY=your_provider_key_here
AI_TIMEOUT=30
AI_MAX_TOKENS=1200
```

- Works with **OpenRouter**, **OpenAI**, or local **Ollama / vLLM** OpenAI-compatible endpoints.
- If the AI provider is unreachable or unconfigured, all scanning, CLI, and reporting workflows continue unaffected.

---

## CLI Command Reference

```bash
secretguard scan .                                  # Scan workspace
secretguard scan /path/to/repo --staged             # Scan staged Git changes
secretguard scan . --history --max-commits 150      # Audit Git commit history
secretguard scan . --no-ai                          # Force offline-only scan
secretguard scan . --format json -o report.json     # Write JSON report
secretguard report --format html -o report.html     # Export HTML report from latest scan
secretguard history                                 # Show stored scan history
secretguard dashboard                               # Start web UI on 127.0.0.1:8000
secretguard rules list                              # List all detection rules
secretguard rules update                            # Reload custom YAML rules
secretguard config show                             # Print redacted active config
secretguard hook install .                          # Install optional pre-commit hook
secretguard doctor                                  # Run environment diagnostics
secretguard version                                 # Show version
```

See [docs/cli-reference.md](docs/cli-reference.md) for all flags and exit codes.

---

## Web Dashboard Guide

Start the server with `secretguard dashboard` and open `http://127.0.0.1:8000`:
- Use **Scan Center** to pick a directory inside `SECRETGUARD_WORKSPACE_ROOT` and run directory, tracked, staged, or history scans.
- Click any row in **Findings** to open the **Finding Detail Drawer**, view masked line context, request sanitized AI guidance, or record a suppression with a mandatory reason.
- Use **Reports** to preview or download sanitized JSON, HTML, or SARIF 2.1.0 files.

---

## Detection Capabilities

Built-in rules cover:
- **Cloud Credentials**: AWS Access/Secret keys, GCP API keys, Azure Storage keys, DigitalOcean PATs, Cloudflare tokens.
- **Database Credentials**: PostgreSQL, MySQL, MariaDB, MongoDB, Redis, AMQP, MSSQL URLs, JDBC & DB password literals.
- **Tokens & SaaS**: GitHub/GitLab PATs, Slack, Telegram bot tokens, Stripe live/test keys, OpenAI/OpenRouter keys, JWTs, HTTP Bearer/Basic auth, SendGrid, PyPI/npm tokens.
- **Private Keys**: PEM RSA/EC/DSA/OpenSSH/PGP/PKCS8 headers and GCP service account key JSON.
- **Generic & Entropy**: Hardcoded API keys, OAuth client secrets, password assignments, and charset-aware Shannon entropy (`SG-ENT-001`).

See [docs/detection-rules.md](docs/detection-rules.md) for custom YAML rule syntax.

---

## Git Scanning Guide

- **Tracked files**: `secretguard scan . --tracked` scans files indexed by Git.
- **Staged changes**: `secretguard scan . --staged` inspects staged blobs (including repositories with no commits yet).
- **Historical commits**: `secretguard scan . --history --max-commits 200` scans commit patches oldest-to-newest, captures `commit_hash`/`commit_author`/`first_seen`, and flags whether each finding is `still_present` in the working tree.
- **Pre-commit protection**: `secretguard hook install .` installs `.git/hooks/pre-commit` (opt-in only; SecretGuard never modifies commits or pushes changes).

---

## Report Formats

- **JSON** (`--format json`): Full sanitized `ScanResult` schema with tool metadata, summary counts, and masked findings.
- **HTML** (`--format html`): Standalone dark-themed report with summary cards, severity bars, and `html.escape()` protection on all untrusted values.
- **SARIF 2.1.0** (`--format sarif`): Compatible with GitHub Code Scanning and CI security dashboards, carrying partial SHA-256 fingerprints and masked evidence only.

---

## Privacy and Security Architecture

- **No Raw Secret Persistence**: Matched credentials are masked before storage in SQLite, logs, reports, API responses, or AI prompts.
- **Strict AI Redaction**: `secretguard/intelligence/redaction.py` strips credential shapes and private keys; full source and `.env` files are never transmitted.
- **Prompt Injection Defense**: Untrusted snippets are isolated in JSON data blocks with strict system rules and Pydantic schema validation.
- **Safe Filesystem & API**: Symlinks are skipped by default, paths are confined inside `SECRETGUARD_WORKSPACE_ROOT`, and the dashboard binds to `127.0.0.1` by default.

Read [docs/privacy.md](docs/privacy.md) and [SECURITY.md](SECURITY.md) for full details.

---

## Troubleshooting

- **Dashboard returns `403 Forbidden` when scanning a path**: Set `SECRETGUARD_WORKSPACE_ROOT` in `.env` to the parent directory containing your target projects.
- **Dashboard shows JSON instead of React UI**: Build the frontend assets via `cd frontend && pnpm install && pnpm build`.
- **Termux `esbuild` build script error**: Run `pnpm approve-builds -y esbuild` inside `frontend/`.

See [docs/troubleshooting.md](docs/troubleshooting.md) for additional solutions.

---

## Frequently Asked Questions

- **Does SecretGuard require an AI key?** No. All detection, Git scanning, CLI commands, dashboard charts, and reports work offline with `SECRETGUARD_AI_ENABLED=false`.
- **Does SecretGuard test whether leaked keys are active?** No. Credential testing is intentionally omitted in v1.0.0.
- **Why does `requirements.txt` use Pydantic v1 (`<2.0`)?** To ensure pure-Python compatibility on platforms like Android Termux ARM64 (Python 3.14) where `pydantic-core` lacks a Rust compiler or prebuilt wheel.

---

## Roadmap

- `.secretguard-baseline.json` export/import for incremental CI adoption.
- Expanded cloud provider & CI/CD secret rulesets.
- Optional SARIF upload helper workflow for GitHub Security tab.

---

## Contribution Guidelines

Contributions are welcome! Please review [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before submitting a pull request.

---

## License & Security Reporting

- **License**: Released under the [MIT License](LICENSE).
- **Security Vulnerabilities**: Please follow the responsible disclosure process in [SECURITY.md](SECURITY.md) rather than opening a public issue.
