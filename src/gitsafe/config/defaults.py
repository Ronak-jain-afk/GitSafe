"""Default configuration values and starter .gitsafe.toml template."""

DEFAULT_TOML = """\
# GitSafe Configuration
# See https://github.com/Ronak-jain-afk/gitsafe for documentation
version = "1.0"

[scan]
fail_on = "high"          # low | medium | high | critical — fail at or above this level
max_file_size_kb = 512
# early_exit = false      # stop rule loop on first critical per line (performance mode)

[output]
format = "terminal"       # terminal | json | sarif
show_summary = true

[rules]
# enable = ["AWS_ACCESS_KEY", "PRIVATE_KEY"]   # empty = all enabled
# disable = ["HIGH_ENTROPY_STRING"]

[entropy]
enabled = true
min_entropy = 4.0
min_length = 16

[ignore]
# files = ["tests/*", "docs/*"]
# rules = ["HARDCODED_PASSWORD"]

[allowlist]
# patterns = ["example", "localhost", "dummy_key", "test"]

[redaction]
# reveal_start = 4
# reveal_end = 2
# full_redaction = true

[ci]
# annotation_format = "github"   # github | none
# max_findings = 50              # circuit-breaker
"""
