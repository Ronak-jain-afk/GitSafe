"""Token detection rules — GitHub, GitLab, Slack, Stripe, Cloud/AI, SaaS, generic JWT, etc."""

from gitsafe.rules.models import Rule

GITHUB_TOKEN = Rule(
    id="GITHUB_TOKEN",
    name="GitHub Personal Access Token",
    description="Detects GitHub PATs (ghp_, gho_, ghu_, ghs_, ghr_ prefixed).",
    category="secret",
    severity="critical",
    pattern=r"(?P<secret>gh[pousr]_[A-Za-z0-9_]{36,255})",
    allowlist_patterns=[r"example", r"test", r"ghp_xxxx"],
)

GITLAB_TOKEN = Rule(
    id="GITLAB_TOKEN",
    name="GitLab Personal Access Token",
    description="Detects GitLab PATs (glpat- prefix).",
    category="secret",
    severity="critical",
    pattern=r"(?P<secret>glpat-[A-Za-z0-9\-_]{20,})",
    allowlist_patterns=[r"example", r"test"],
)

GENERIC_JWT = Rule(
    id="GENERIC_JWT",
    name="JSON Web Token",
    description="Detects JWTs (eyJ... three-part base64url tokens).",
    category="secret",
    severity="high",
    pattern=r"(?P<secret>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)",
    allowlist_patterns=[r"example", r"test"],
)

SLACK_TOKEN = Rule(
    id="SLACK_TOKEN",
    name="Slack Token",
    description="Detects Slack bot/user/workspace tokens.",
    category="secret",
    severity="critical",
    pattern=r"(?P<secret>xox[bporsca]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*)",
    allowlist_patterns=[r"example", r"test"],
)

SLACK_WEBHOOK = Rule(
    id="SLACK_WEBHOOK",
    name="Slack Webhook URL",
    description="Detects Slack incoming webhook URLs.",
    category="secret",
    severity="high",
    pattern=r"(?P<secret>https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+)",
)

STRIPE_SECRET_KEY = Rule(
    id="STRIPE_SECRET_KEY",
    name="Stripe Secret Key",
    description="Detects Stripe secret API keys (sk_live_ prefix).",
    category="secret",
    severity="critical",
    pattern=r"(?P<secret>sk_live_[A-Za-z0-9]{24,})",
    allowlist_patterns=[r"example", r"test"],
)

STRIPE_PUBLISHABLE_KEY = Rule(
    id="STRIPE_PUBLISHABLE_KEY",
    name="Stripe Publishable Key",
    description="Detects Stripe publishable keys. Lower severity since they are semi-public.",
    category="key",
    severity="low",
    pattern=r"(?P<secret>pk_live_[A-Za-z0-9]{24,})",
)

GENERIC_API_KEY = Rule(
    id="GENERIC_API_KEY",
    name="Generic API Key Assignment",
    description="Detects generic API key assignments in code.",
    category="secret",
    severity="medium",
    pattern=r"(?i)(?:api_key|apikey|api_secret|api_token)\s*[:=]\s*['\"](?P<secret>[A-Za-z0-9_\-]{16,})['\"]",
    allowlist_patterns=[r"example", r"test", r"dummy", r"placeholder", r"your[-_]?api"],
)

GENERIC_TOKEN = Rule(
    id="GENERIC_TOKEN",
    name="Generic Token Assignment",
    description="Detects generic token assignments (token = '...').",
    category="secret",
    severity="medium",
    pattern=r"(?i)(?:token|access_token|auth_token|secret_token)\s*[:=]\s*['\"](?P<secret>[A-Za-z0-9_\-]{16,})['\"]",
    allowlist_patterns=[r"example", r"test", r"dummy", r"placeholder", r"your[-_]?token"],
)

GCP_API_KEY = Rule(
    id="GCP_API_KEY",
    name="Google Cloud / Firebase API Key",
    description="Detects Google Cloud and Firebase API keys (AIza... prefix).",
    category="key",
    severity="high",
    pattern=r"(?:^|[^A-Za-z0-9_-])(?P<secret>AIza[0-9A-Za-z_-]{35})(?:$|[^A-Za-z0-9_-])",
    allowlist_patterns=[r"example", r"test"],
)

OPENAI_API_KEY = Rule(
    id="OPENAI_API_KEY",
    name="OpenAI API Key",
    description="Detects OpenAI project, service-account, and admin API keys.",
    category="secret",
    severity="critical",
    pattern=r"(?:^|[^A-Za-z0-9_-])(?P<secret>sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])",
    allowlist_patterns=[r"example", r"test"],
)

ANTHROPIC_API_KEY = Rule(
    id="ANTHROPIC_API_KEY",
    name="Anthropic API Key",
    description="Detects Anthropic API keys (sk-ant-api03- prefix).",
    category="secret",
    severity="critical",
    pattern=r"(?:^|[^A-Za-z0-9_-])(?P<secret>sk-ant-api03-[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])",
    allowlist_patterns=[r"example", r"test"],
)

HUGGINGFACE_TOKEN = Rule(
    id="HUGGINGFACE_TOKEN",
    name="Hugging Face Token",
    description="Detects Hugging Face access tokens (hf_ prefix).",
    category="secret",
    severity="high",
    pattern=r"(?:^|[^A-Za-z0-9_])(?P<secret>hf_[A-Za-z0-9]{34,})(?:$|[^A-Za-z0-9_])",
    allowlist_patterns=[r"example", r"test"],
)

AZURE_STORAGE_CONNECTION = Rule(
    id="AZURE_STORAGE_CONNECTION",
    name="Azure Storage Connection String",
    description="Detects Azure Storage connection strings containing AccountKey.",
    category="credential",
    severity="critical",
    pattern=(
        r"DefaultEndpointsProtocol=https?;AccountName=[^;\s]+;"
        r"AccountKey=(?P<secret>[A-Za-z0-9+/=]{40,})"
    ),
    allowlist_patterns=[r"example", r"test"],
)

NPM_TOKEN = Rule(
    id="NPM_TOKEN",
    name="npm Access Token",
    description="Detects npm granular/automation access tokens (npm_ prefix).",
    category="secret",
    severity="critical",
    pattern=r"(?:^|[^A-Za-z0-9_])(?P<secret>npm_[A-Za-z0-9]{36})(?:$|[^A-Za-z0-9_])",
    allowlist_patterns=[r"example", r"test"],
)

PYPI_TOKEN = Rule(
    id="PYPI_TOKEN",
    name="PyPI API Token",
    description="Detects PyPI upload tokens (pypi-AgEIcHlwaS5vcmc prefix).",
    category="secret",
    severity="critical",
    pattern=r"(?:^|[^A-Za-z0-9_-])(?P<secret>pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})(?:$|[^A-Za-z0-9_-])",
    allowlist_patterns=[r"example", r"test"],
)

SENDGRID_KEY = Rule(
    id="SENDGRID_KEY",
    name="SendGrid API Key",
    description="Detects SendGrid API keys (SG. prefix).",
    category="secret",
    severity="critical",
    pattern=r"(?:^|[^A-Za-z0-9_.-])(?P<secret>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?:$|[^A-Za-z0-9_.-])",
    allowlist_patterns=[r"example", r"test"],
)

TWILIO_API_KEY = Rule(
    id="TWILIO_API_KEY",
    name="Twilio API Key",
    description="Detects Twilio API keys assigned in code (SK + 32 hex chars).",
    category="secret",
    severity="high",
    pattern=(
        r"(?i:(?:twilio(?:[_-]?(?:api[_-]?)?(?:key|secret|sid|token))?|api[_-]?key|secret))"
        r"\s*[:=]\s*['\"]?(?P<secret>SK[0-9a-fA-F]{32})['\"]?"
    ),
    allowlist_patterns=[r"example", r"test"],
)

DISCORD_WEBHOOK = Rule(
    id="DISCORD_WEBHOOK",
    name="Discord Webhook URL",
    description="Detects Discord webhook URLs.",
    category="secret",
    severity="high",
    pattern=r"(?P<secret>https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+)",
    allowlist_patterns=[r"example", r"test"],
)

ALL_TOKEN_RULES = [
    GITHUB_TOKEN,
    GITLAB_TOKEN,
    GENERIC_JWT,
    SLACK_TOKEN,
    SLACK_WEBHOOK,
    STRIPE_SECRET_KEY,
    STRIPE_PUBLISHABLE_KEY,
    GENERIC_API_KEY,
    GENERIC_TOKEN,
    GCP_API_KEY,
    OPENAI_API_KEY,
    ANTHROPIC_API_KEY,
    HUGGINGFACE_TOKEN,
    AZURE_STORAGE_CONNECTION,
    NPM_TOKEN,
    PYPI_TOKEN,
    SENDGRID_KEY,
    TWILIO_API_KEY,
    DISCORD_WEBHOOK,
]
