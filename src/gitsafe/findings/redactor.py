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

    if full or len(value) <= (config.reveal_start + config.reveal_end):
        return "[REDACTED]"

    start = value[: config.reveal_start]
    end = value[-config.reveal_end :] if config.reveal_end > 0 else ""
    return f"{start}...{end}"
