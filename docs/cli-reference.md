# CLI Reference

```bash
secretguard [COMMAND] [OPTIONS]
```

## Commands

### `secretguard scan [TARGET]`
Scan a file, directory, staged Git index, or Git commit history.

| Option | Description |
| ------ | ----------- |
| `--staged` | Scan only staged Git changes (`git diff --cached` / index). |
| `--history` | Scan bounded Git commit history for historical leaks. |
| `--tracked` | Scan only Git-tracked files. |
| `--max-commits INT` | Commit limit for `--history` (default: `200`). |
| `--ai / --no-ai` | Enable or disable optional sanitized AI scan summary. |
| `--format, -f` | `table` (default), `json`, `html`, or `sarif`. |
| `--output, -o` | Write formatted report to a file path. |
| `--fail-on-findings / --no-fail-on-findings` | Exit with code `1` when unsuppressed secrets are found (default: enabled). |
| `--save / --no-save` | Save sanitized scan results to SQLite (default: enabled). |
| `--quiet, -q` | Suppress banner and non-essential output. |
| `--verbose, -v` | Include detection method and remediation columns. |

Examples:
```bash
secretguard scan .
secretguard scan /path/to/project --format json --output report.json
secretguard scan . --staged --fail-on-findings
secretguard scan . --history --max-commits 100
secretguard scan . --no-ai
```

### `secretguard report [SCAN_ID]`
Export a JSON, HTML, or SARIF report from a previously stored scan (defaults to most recent scan).

```bash
secretguard report --format html --output report.html
secretguard report <scan_id> --format sarif --output results.sarif
```

### `secretguard history`
List recent scans stored in local SQLite (`--limit 20`).

### `secretguard dashboard`
Start the local web dashboard and REST API (`127.0.0.1:8000` by default).

### `secretguard rules list` / `secretguard rules update`
Inspect all built-in and custom YAML detection rules, or reload `.secretguard-rules.yaml`.

### `secretguard config show`
Print active configuration as JSON with `ai_api_key` and `api_token` redacted.

### `secretguard hook install [REPO_PATH]`
Install an optional local Git `pre-commit` hook running `secretguard scan --staged`.

### `secretguard doctor`
Check OS/architecture, Python version, SQLite health, Git status, active rules, AI config, and built dashboard assets.

### `secretguard version`
Display installed SecretGuard version.
