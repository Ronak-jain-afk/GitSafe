"""Load and merge configuration from .gitsafe.toml, CLI flags, and env vars."""

from __future__ import annotations

import dataclasses
import os
from pathlib import Path
from typing import Any, Dict, Optional

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib  # type: ignore[no-redef]

from gitsafe.config.schema import (
    AllowlistConfig,
    CIConfig,
    EntropyConfig,
    GitSafeConfig,
    IgnoreConfig,
    OutputConfig,
    RedactionConfig,
    RulesConfig,
    ScanConfig,
)


class ConfigError(Exception):
    """Raised when config is malformed or unreadable."""


def find_config_file(repo_root: Path, override: Optional[str] = None) -> Optional[Path]:
    """Locate the config file. *override* takes precedence."""
    if override:
        p = Path(override)
        if not p.is_file():
            raise ConfigError(f"Config file not found: {override}")
        return p
    candidate = repo_root / ".gitsafe.toml"
    return candidate if candidate.is_file() else None


def _parse_toml(path: Path) -> Dict[str, Any]:
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except Exception as exc:
        raise ConfigError(f"Failed to parse {path}: {exc}") from exc


def _merge_env_overrides(cfg: GitSafeConfig) -> None:
    """Apply CI_GITSAFE_* environment variable overrides."""
    if val := os.environ.get("CI_GITSAFE_FAIL_ON"):
        if val in ("low", "medium", "high", "critical"):
            cfg.scan.fail_on = val  # type: ignore[assignment]
    if val := os.environ.get("CI_GITSAFE_FORMAT"):
        if val in ("terminal", "json", "sarif"):
            cfg.output.format = val  # type: ignore[assignment]
    if val := os.environ.get("CI_GITSAFE_DISABLE_RULES"):
        cfg.rules.disable.extend(r.strip() for r in val.split(",") if r.strip())
    if val := os.environ.get("CI_GITSAFE_IGNORE_PATHS"):
        sep = ":" if os.name != "nt" else ";"
        cfg.ignore.files.extend(p.strip() for p in val.split(sep) if p.strip())
    if os.environ.get("CI_GITSAFE_EXIT_ZERO") == "1":
        cfg.ci.exit_zero = True
    if val := os.environ.get("CI_GITSAFE_MAX_FINDINGS"):
        try:
            parsed = int(val)
            if parsed > 0:
                cfg.ci.max_findings = parsed
        except ValueError:
            pass


def _build_section(data: Dict[str, Any], cls: type, section: str):
    """Build a dataclass from a TOML section dict, ignoring unknown keys."""
    section_data = data.get(section, {})
    if not isinstance(section_data, dict):
        raise ConfigError(f"Config section [{section}] must be a table.")
    valid_fields = {f.name for f in dataclasses.fields(cls)}
    filtered = {k: v for k, v in section_data.items() if k in valid_fields}
    return cls(**filtered)


def load_config(
    repo_root: Path,
    config_override: Optional[str] = None,
) -> GitSafeConfig:
    """Load, validate, and return a GitSafeConfig."""
    config_path = find_config_file(repo_root, config_override)

    if config_path is None:
        cfg = GitSafeConfig()
    else:
        raw = _parse_toml(config_path)
        ignore_cfg = _build_section(raw, IgnoreConfig, "ignore")
        # Support legacy [ignore].paths by folding it into ignore.files.
        legacy_paths = raw.get("ignore", {}).get("paths")
        if isinstance(legacy_paths, list):
            ignore_cfg.files.extend(str(p) for p in legacy_paths)

        redaction_cfg = _build_section(raw, RedactionConfig, "redaction")
        # Allow [ci].full_redaction as a fallback when [redaction].full_redaction is unset.
        ci_raw = raw.get("ci", {})
        if (
            redaction_cfg.full_redaction is None
            and isinstance(ci_raw, dict)
            and isinstance(ci_raw.get("full_redaction"), bool)
        ):
            redaction_cfg.full_redaction = ci_raw["full_redaction"]

        cfg = GitSafeConfig(
            version=raw.get("version", "1.0"),
            scan=_build_section(raw, ScanConfig, "scan"),
            output=_build_section(raw, OutputConfig, "output"),
            rules=_build_section(raw, RulesConfig, "rules"),
            entropy=_build_section(raw, EntropyConfig, "entropy"),
            ignore=ignore_cfg,
            allowlist=_build_section(raw, AllowlistConfig, "allowlist"),
            ci=_build_section(raw, CIConfig, "ci"),
            redaction=redaction_cfg,
        )

    _merge_env_overrides(cfg)
    return cfg
