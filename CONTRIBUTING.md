# Contributing to SecretGuard

Thank you for your interest in contributing to **SecretGuard**! We welcome bug reports, detection rule improvements, documentation updates, and feature pull requests.

## Development Principles

- **Privacy First**: Never log, persist, or transmit raw credentials in tests, fixtures, reports, or AI requests.
- **Synthetic Fixtures Only**: All test secrets must be clearly synthetic (e.g., dummy test strings constructed at runtime or labeled as fake fixtures). Never commit real credentials.
- **Zero-Network Core**: Core scanning, CLI commands, and local reporting must function completely offline without requiring AI or external APIs.
- **Clean Architecture**: Keep `core/`, `rules/`, `git/`, `intelligence/`, `api/`, `database/`, and `reports/` cleanly decoupled without circular dependencies.

## Local Setup

```bash
git clone https://github.com/Avik911/SecretGuard.git
cd SecretGuard
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

For the web dashboard:

```bash
cd frontend
pnpm install
pnpm dev
```

## Running Checks

```bash
# Backend & engine tests
pytest -v

# Frontend tests & build
cd frontend
pnpm test
pnpm build
```

## Submitting a Pull Request

1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Add or update unit/integration tests for your changes.
3. Ensure all backend and frontend tests pass.
4. Keep commits focused and descriptive.
5. Open a Pull Request describing the motivation, changes, and verification steps.
