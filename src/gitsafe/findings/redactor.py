"""Secret value redaction for safe output."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from gitsafe.config.schema import RedactionConfig


def redact(
    value: str,
    config: RedactionConfig,
    *,
    ci_mode: bool = False,
) -> str:
    """Redact a matched secret value based on configuration."""
    # Determine if we should redact fully
    full = config.full_redaction
    if full is None:
        full = ci_mode  # default: full in CI, partial local

    reveal_start = max(0, config.reveal_start)
    reveal_end = max(0, config.reveal_end)

    if full or (reveal_start == 0 and reveal_end == 0) or len(value) <= (reveal_start + reveal_end):
        return "[REDACTED]"

    start = value[:reveal_start]
    end = value[-reveal_end:] if reveal_end > 0 else ""
    return f"{start}...{end}"
