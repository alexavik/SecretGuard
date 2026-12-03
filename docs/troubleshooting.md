# Troubleshooting

## Common Issues

### `Target directory or file does not exist` / `403 Forbidden` in Dashboard
The web dashboard restricts scans to `SECRETGUARD_WORKSPACE_ROOT` (defaults to the directory where `secretguard dashboard` was launched). Set `SECRETGUARD_WORKSPACE_ROOT=/path/to/projects` in `.env` if you want to scan sibling repositories from the browser UI.

### `AI analysis is disabled` or `AI_API_KEY is not configured`
AI features are opt-in. Copy `.env.example` to `.env`, set `SECRETGUARD_AI_ENABLED=true`, and configure `AI_BASE_URL`, `AI_MODEL`, and `AI_API_KEY`.

### `Frontend bundle not built yet`
Run `cd frontend && pnpm install && pnpm build` so FastAPI can serve the compiled React UI at `http://127.0.0.1:8000/`.

### Corrupted SQLite database file
If `secretguard.db` becomes corrupted, SecretGuard automatically moves the invalid file to `.corrupt.bak` and initializes a clean SQLite database on next startup.

### Termux ARM64 Python 3.14 Notes
- Use the project `.venv/` created with `python3 -m venv .venv`.
- Keep `pydantic<2.0` + `fastapi==0.115.x` as specified in `requirements.txt` and `pyproject.toml` unless `rustc`/`maturin` is available for `pydantic-core`.
