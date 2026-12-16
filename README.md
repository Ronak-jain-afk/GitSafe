# GitSafe

GitSafe is a command-line secret scanner for Git repositories. It inspects staged changes, untracked files, repository files, and commit history to prevent API keys, credentials, private keys, and sensitive configuration files from entering version control.

## Capabilities

- **Git hook enforcement**: Install as a `pre-commit` or `pre-push` hook (supports `core.hooksPath`, worktrees, and submodules).
- **CI/CD pipeline support**: Auto-detects `CI=true`, scans commit ranges (`--from` / `--to`), emits GitHub Actions workflow annotations, and outputs JSON or SARIF v2.1.0 with `partialFingerprints`.
- **37 built-in rules**: Covers AWS, GCP, Azure, OpenAI, Anthropic, Hugging Face, GitHub, GitLab, Slack, Discord, Stripe, npm, PyPI, SendGrid, Twilio, JWTs, PEM/PGP/SSH keys, passwords, connection strings, and sensitive config files (`.env`, `*.tfvars`, `kubeconfig`, `.dockercfg`).
- **Noise-filtered entropy detection**: Flags high-entropy strings while filtering out UUIDs, SRI hashes, plain URLs, file paths, code identifiers, and data URIs, with keyword-aware thresholds for hexadecimal secrets.
- **Baselines and suppressions**: Track legacy findings safely via SHA-256 fingerprints in `.gitsafe-baseline.json`, ignore paths or rules in `.gitsafeignore`, or suppress individual lines with `#gitsafe-ignore` / `// gitsafe-ignore` / `#nosec`.
- **Custom YAML rules**: Extend detection with project-specific patterns under `.gitsafe-rules/`.
- **Safe defaults and guards**: Skips common lockfiles and minified assets (`*.min.js`, `*.min.css`, `*.map`) by default, and enforces configurable file-size and line-length limits.

## Installation

Requires Python 3.9 or later and `git` on `PATH`.

### Quick Install (curl)

Installs GitSafe into an isolated environment using `uv`, `pipx`, or a local virtual environment under `~/.local/share/gitsafe`:

```bash
curl -fsSL https://raw.githubusercontent.com/Ronak-jain-afk/GitSafe/main/install.sh | sh
```

To install a specific branch or tag:

```bash
curl -fsSL https://raw.githubusercontent.com/Ronak-jain-afk/GitSafe/main/install.sh | GITSAFE_REF=v1.0.0 sh
```

### Using uv or pipx

```bash
# With uv
uv tool install git+https://github.com/Ronak-jain-afk/GitSafe.git

# With pipx
pipx install git+https://github.com/Ronak-jain-afk/GitSafe.git
```

### Direct pip or From Source

```bash
# Install directly from GitHub
pip install git+https://github.com/Ronak-jain-afk/GitSafe.git

# Or clone for local/editable development
git clone https://github.com/Ronak-jain-afk/GitSafe.git
cd GitSafe
pip install -e .
```

## Quick Start

```bash
# Install the pre-commit hook
gitsafe install

# Or install as a pre-push hook
gitsafe install --hook pre-push

# Run a manual scan on staged changes
gitsafe scan

# Generate a starter .gitsafe.toml
gitsafe init

# Verify repository setup, hooks, and config
gitsafe doctor
```

## CLI Usage

### Scanning

```bash
# Scan staged changes (default)
gitsafe scan

# Include untracked files
gitsafe scan --untracked

# Scan all tracked files in the repository
gitsafe scan --all

# Scan specific files or directories
gitsafe scan --path src/ --path config/

# Scan commit history
gitsafe scan --history
gitsafe scan --history --since "2 weeks ago" --branch main

# Scan unpushed local commits (used by the pre-push hook)
gitsafe scan --pre-push

# Preview files that would be scanned
gitsafe scan --dry-run
```

### Output Formats and Severity Gating

```bash
# JSON or SARIF output written to a file
gitsafe scan --format json --output report.json
gitsafe scan --format sarif --output results.sarif

# Fail only on critical findings
gitsafe scan --fail-on critical

# Ignore .gitsafe-baseline.json for a full unbaselined run
gitsafe scan --all --no-baseline
```

### Baselines

Generate a SHA-256 fingerprint baseline for existing findings so only newly introduced secrets block commits. Raw secret values are never written to the baseline file.

```bash
# Baseline all tracked files (writes .gitsafe-baseline.json)
gitsafe baseline

# Baseline only specific paths or staged changes
gitsafe baseline --path tests/fixtures/
gitsafe baseline --staged --output custom-baseline.json
```

### Rules and Diagnostics

```bash
# List all built-in and custom rules with enabled status
gitsafe rules list
gitsafe rules list --format json

# Test rules against a string or file
gitsafe rules test 'api_key = "AKIA..."'
gitsafe rules test path/to/file.py --rule AWS_ACCESS_KEY

# Validate git, hooks, config, .gitsafeignore, custom rules, and baseline
gitsafe doctor
```

### Suppression Audit

```bash
# List all inline suppression comments in tracked files
gitsafe audit

# Machine-readable summary and CI gate
gitsafe audit --format json
gitsafe audit --fail-on-found
```

### Hook Management

```bash
gitsafe install [--hook pre-commit|pre-push] [--force]
gitsafe uninstall [--hook pre-commit|pre-push]
```

## Configuration

Run `gitsafe init` to create `.gitsafe.toml` in the repository root:

```toml
version = "1.0"

[scan]
fail_on = "high"          # low | medium | high | critical
max_file_size_kb = 512
max_line_length = 2000    # skip single lines longer than this (e.g. minified bundles)
early_exit = false        # stop rule loop on first critical match per line

[output]
format = "terminal"       # terminal | json | sarif
show_summary = true

[rules]
# enable = ["AWS_ACCESS_KEY", "PRIVATE_KEY"]  # empty = all enabled
# disable = ["HIGH_ENTROPY_STRING"]

[entropy]
enabled = true
min_entropy = 4.0
min_length = 16
hex_min_entropy = 3.5          # threshold for hex strings near secret keywords
filter_false_positives = true  # skip UUIDs, SRI hashes, plain URLs, paths, identifiers
require_keyword = false        # only report entropy hits on lines with secret keywords

[ignore]
use_default_ignores = true     # skip lockfiles and *.min.js, *.min.css, *.map
baseline = ".gitsafe-baseline.json"
# files = ["tests/*", "docs/*"]
# rules = ["HARDCODED_PASSWORD"]

[allowlist]
# patterns = ["example", "localhost", "dummy_key", "test"]

[redaction]
reveal_start = 4
reveal_end = 2
# full_redaction = true        # defaults to true in CI, false locally

[ci]
annotation_format = "none"     # github | none
# max_findings = 50            # stop and block after N findings
```

### CI Environment Variables

| Variable | Effect |
|---|---|
| `CI_GITSAFE_FAIL_ON` | Override `scan.fail_on` (`low`, `medium`, `high`, `critical`) |
| `CI_GITSAFE_FORMAT` | Override `output.format` (`terminal`, `json`, `sarif`) |
| `CI_GITSAFE_DISABLE_RULES` | Comma-separated list of rule IDs to disable |
| `CI_GITSAFE_IGNORE_PATHS` | Colon-separated (`;` on Windows) ignore path globs |
| `CI_GITSAFE_EXIT_ZERO` | Set to `1` for audit-only mode (exits `0` even if findings block) |
| `CI_GITSAFE_MAX_FINDINGS` | Positive integer circuit-breaker to stop and block at `N` findings |

## Suppressions

### Inline Comments

Inline suppressions support `#`, `//`, and `/* ... */` comments:

```python
# Suppress all rules on this line
password = "test123"  #gitsafe-ignore

# Suppress specific rules
key = "AKIA..."  #gitsafe-ignore[AWS_ACCESS_KEY]

# Suppress the immediately following line
#gitsafe-ignore
secret_value = "..."
```

`#nosec` is also accepted as a shorthand for `#gitsafe-ignore`.

### `.gitsafeignore`

```gitignore
# Ignore all rules for matching paths
tests/fixtures/*

# Ignore a specific rule for matching paths
rule:HIGH_ENTROPY_STRING tests/*
```

## Custom Rules

Place YAML rule definitions inside `.gitsafe-rules/`:

```yaml
- id: INTERNAL_API_KEY
  name: Internal API Key
  description: Detects internal service API keys.
  pattern: "internal-api-[a-zA-Z0-9]{32}"
  severity: critical
  category: secret
  allowlist_patterns: ["example", "test"]
```

File-level rules can use `file_patterns` (e.g. `["*.secret", "auth.json"]`) instead of `pattern`.

## CI/CD Integration

### GitHub Actions

Use the included composite action:

```yaml
name: Secret Scan
on: [pull_request, push]

jobs:
  gitsafe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Ronak-jain-afk/GitSafe@v1
        with:
          from-ref: ${{ github.event.pull_request.base.sha }}
          to-ref: ${{ github.event.pull_request.head.sha }}
          output: results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

Note: SARIF output always redacts matched secret values and includes `partialFingerprints` so GitHub Code Scanning tracks alerts consistently across rebases.

### GitLab CI

```yaml
secret-scan:
  stage: test
  script:
    - pip install git+https://github.com/Ronak-jain-afk/GitSafe.git
    - gitsafe scan --ci --format json --output gl-secret-report.json
      --from $CI_MERGE_REQUEST_DIFF_BASE_SHA --to $CI_COMMIT_SHA
  artifacts:
    reports:
      secret_detection: gl-secret-report.json
```

### pre-commit Framework

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Ronak-jain-afk/GitSafe
    rev: v1.0.0
    hooks:
      - id: gitsafe
```

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean, or no findings at or above `fail_on` (or `CI_GITSAFE_EXIT_ZERO=1`) |
| `1` | Findings at or above `fail_on` severity, or `ci.max_findings` reached |
| `2` | Invalid arguments, configuration/rule error, Git error, or internal scanner error |

## Built-in Rules

| Rule ID | Category | Severity | Description |
|---|---|---|---|
| `AWS_ACCESS_KEY` | key | critical | AWS access key IDs (`AKIA...`) |
| `AWS_SECRET_KEY` | secret | critical | AWS secret access keys |
| `AWS_SESSION_TOKEN` | secret | high | AWS session tokens |
| `GITHUB_TOKEN` | secret | critical | GitHub PATs (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) |
| `GITLAB_TOKEN` | secret | critical | GitLab PATs (`glpat-`) |
| `GENERIC_JWT` | secret | high | JSON Web Tokens (`eyJ...`) |
| `SLACK_TOKEN` | secret | critical | Slack bot, user, and workspace tokens |
| `SLACK_WEBHOOK` | secret | high | Slack incoming webhook URLs |
| `STRIPE_SECRET_KEY` | secret | critical | Stripe secret API keys (`sk_live_`) |
| `STRIPE_PUBLISHABLE_KEY` | key | low | Stripe publishable keys (`pk_live_`) |
| `GENERIC_API_KEY` | secret | medium | Generic `api_key` assignments |
| `GENERIC_TOKEN` | secret | medium | Generic `token` assignments |
| `GCP_API_KEY` | key | high | Google Cloud and Firebase API keys (`AIza...`) |
| `OPENAI_API_KEY` | secret | critical | OpenAI project, service-account, and admin keys |
| `ANTHROPIC_API_KEY` | secret | critical | Anthropic API keys (`sk-ant-api03-`) |
| `HUGGINGFACE_TOKEN` | secret | high | Hugging Face access tokens (`hf_`) |
| `AZURE_STORAGE_CONNECTION` | credential | critical | Azure Storage connection strings with `AccountKey` |
| `NPM_TOKEN` | secret | critical | npm access tokens (`npm_`) |
| `PYPI_TOKEN` | secret | critical | PyPI upload tokens (`pypi-`) |
| `SENDGRID_KEY` | secret | critical | SendGrid API keys (`SG.`) |
| `TWILIO_API_KEY` | secret | high | Twilio API keys (`SK` + 32 hex characters) |
| `DISCORD_WEBHOOK` | secret | high | Discord webhook URLs |
| `PRIVATE_KEY` | key | critical | PEM-encoded private key headers |
| `PGP_PRIVATE_KEY` | key | critical | PGP private key blocks |
| `PKCS12_FILE` | key | high | PKCS#12 / PFX certificate bundles (`*.p12`, `*.pfx`) |
| `HARDCODED_PASSWORD` | credential | high | Password assignments in code |
| `CONNECTION_STRING` | credential | high | Database connection strings with embedded credentials |
| `BASIC_AUTH_URL` | credential | high | HTTP/HTTPS URLs with embedded credentials |
| `ENV_FILE` | config | high | `.env` files |
| `PEM_FILE` | key | critical | PEM key and certificate files (`*.pem`, `*.key`) |
| `SSH_KEY_FILE` | key | critical | SSH private key files (`id_rsa`, `id_ed25519`, etc.) |
| `CREDENTIALS_FILE` | config | high | Credential files (`credentials.json`, `.netrc`, `.npmrc`, etc.) |
| `KEYSTORE_FILE` | key | high | Java/Android keystores (`*.keystore`, `*.jks`) |
| `TERRAFORM_VARS_FILE` | config | high | Terraform variable files (`*.tfvars`, `*.tfvars.json`) |
| `KUBECONFIG_FILE` | config | high | Kubernetes config files (`kubeconfig`, `*.kubeconfig`) |
| `DOCKER_CONFIG_FILE` | config | high | Legacy Docker registry credential files (`.dockercfg`) |
| `HIGH_ENTROPY_STRING` | sensitive | medium | High-entropy candidate secrets |

## Development

```bash
pip install -e ".[dev]"
pytest -v
ruff check src tests
```

## License

MIT
