# Changelog

All notable changes to **SecretGuard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-03

### Added
- Multi-layer secret detection engine combining modular regex rules, Shannon entropy analysis, contextual scoring, deterministic risk/confidence separation, and SHA-256 fingerprinting.
- Automatic secret masking across terminal output, database storage, API responses, reports, and AI requests.
- Git repository intelligence: tracked files, staged changes, modified/untracked files, optional commit history scanning, baseline comparison, and pre-commit check mode.
- Typer + Rich CLI (`scan`, `report`, `history`, `dashboard`, `rules`, `config`, `version`, `doctor`) with JSON/HTML/SARIF outputs and CI/CD exit codes.
- FastAPI REST API + SQLite/SQLAlchemy persistence with scan task management, cancellation, suppression reasons, and localhost-only default binding.
- Optional OpenAI/OpenRouter-compatible AI intelligence layer with dedicated redaction, structured Pydantic schema validation, and offline fallback.
- React + TypeScript + Tailwind CSS + Recharts security dashboard.
- Comprehensive pytest and Vitest test suites, Docker/Compose support, and GitHub Actions workflows.
