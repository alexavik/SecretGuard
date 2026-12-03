# Detection Rules & Scoring

SecretGuard combines **pattern rules**, **Shannon entropy analysis**, and **contextual code inspection** to identify exposed credentials while minimizing false positives.

## Built-in Rule Categories

| Category | Examples |
| -------- | -------- |
| `private_keys` | RSA, EC, DSA, OpenSSH, PGP, PKCS8 PEM private keys, GCP service account private keys |
| `cloud_credentials` | AWS Access Key IDs (`AKIA`/`ASIA`), AWS Secret Keys, GCP API Keys (`AIza`), Azure Storage Account Keys, DigitalOcean & Cloudflare tokens |
| `database_credentials` | PostgreSQL, MySQL, MongoDB, Redis, AMQP, MSSQL connection strings with embedded passwords, JDBC & DB password assignments |
| `source_control_tokens` | GitHub PATs (`ghp_`, `github_pat_`), GitLab PATs (`glpat-`) |
| `payment_credentials` | Stripe live & test secret/restricted keys (`sk_live_`, `rk_live_`, `sk_test_`) |
| `ai_api_keys` | OpenAI & OpenRouter-formatted API keys (`sk-...`, `sk-or-v1-...`, `sk-proj-...`) |
| `messaging_tokens` | Telegram Bot tokens |
| `saas_tokens` | Slack tokens (`xoxb-`, `xoxp-`), SendGrid API keys |
| `auth_tokens` | JSON Web Tokens (`eyJ...`), HTTP Bearer & Basic Authorization headers |
| `package_registry_tokens` | PyPI & npm publish tokens |
| `generic_api_keys` / `oauth_credentials` / `hardcoded_passwords` | Generic `api_key`, `client_secret`, and `password` assignments |
| `high_entropy_strings` | Charset-aware Shannon entropy detections (`SG-ENT-001`) |

## Custom YAML Rules

Place custom rules in `.secretguard-rules.yaml` at your project root or inside `secretguard/rules/custom/`:

```yaml
rules:
  - rule_id: SG-CUSTOM-100
    name: Internal Acme API Token
    description: Detects internal Acme service tokens.
    pattern: '\b(acme_[A-Za-z0-9]{24,})\b'
    secret_group: 1
    severity: high
    default_confidence: high
    category: custom_tokens
    has_strong_prefix: true
    remediation: Rotate token in Acme Admin Portal.
    enabled: true
```

## Risk vs. Confidence

SecretGuard evaluates **Severity** (potential security impact) and **Confidence** (likelihood the match is a real credential rather than a placeholder or test fixture) independently.
