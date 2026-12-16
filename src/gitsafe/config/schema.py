"""Configuration schema — dataclasses for every config section."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Literal, Optional

Severity = Literal["low", "medium", "high", "critical"]

SEVERITY_ORDER: dict[str, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}

DEFAULT_IGNORE_GLOBS: tuple[str, ...] = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "uv.lock",
    "poetry.lock",
    "Cargo.lock",
    "go.sum",
    "composer.lock",
    "Gemfile.lock",
    "*.min.js",
    "*.min.css",
    "*.map",
)


def severity_at_or_above(finding_sev: str, threshold: str) -> bool:
    """Return True if *finding_sev* is at or above *threshold*."""
    return SEVERITY_ORDER.get(finding_sev, 0) >= SEVERITY_ORDER.get(threshold, 0)


@dataclass
class ScanConfig:
    fail_on: Severity = "high"  # fail on findings at or above this level
    max_file_size_kb: int = 512
    max_line_length: int = 2000  # skip regex/entropy on single lines longer than this
    early_exit: bool = False  # if True, stop rule loop on first critical per line


@dataclass
class OutputConfig:
    format: Literal["terminal", "json", "sarif"] = "terminal"
    show_summary: bool = True


@dataclass
class RulesConfig:
    enable: List[str] = field(default_factory=list)  # empty = all enabled
    disable: List[str] = field(default_factory=list)


@dataclass
class EntropyConfig:
    enabled: bool = True
    min_entropy: float = 4.0
    min_length: int = 16
    hex_min_entropy: Optional[float] = 3.5
    filter_false_positives: bool = True
    require_keyword: bool = False


@dataclass
class IgnoreConfig:
    files: List[str] = field(default_factory=list)
    rules: List[str] = field(default_factory=list)
    use_default_ignores: bool = True
    baseline: Optional[str] = ".gitsafe-baseline.json"


@dataclass
class AllowlistConfig:
    patterns: List[str] = field(default_factory=list)


@dataclass
class CIConfig:
    annotation_format: Literal["github", "none"] = "none"
    max_findings: Optional[int] = None  # circuit-breaker: fail immediately at N findings
    exit_zero: bool = False  # audit-only mode: exit 0 even when findings block


@dataclass
class RedactionConfig:
    reveal_start: int = 4
    reveal_end: int = 2
    full_redaction: Optional[bool] = None  # if None, use CI default


@dataclass
class GitSafeConfig:
    version: str = "1.0"
    scan: ScanConfig = field(default_factory=ScanConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    rules: RulesConfig = field(default_factory=RulesConfig)
    entropy: EntropyConfig = field(default_factory=EntropyConfig)
    ignore: IgnoreConfig = field(default_factory=IgnoreConfig)
    allowlist: AllowlistConfig = field(default_factory=AllowlistConfig)
    ci: CIConfig = field(default_factory=CIConfig)
    redaction: RedactionConfig = field(default_factory=RedactionConfig)
