"""Baseline fingerprinting — suppress known legacy findings without storing secrets."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List

from gitsafe.config.loader import ConfigError
from gitsafe.findings.models import Finding

DEFAULT_BASELINE_FILE = ".gitsafe-baseline.json"


def compute_fingerprint(rule_id: str, file: str, matched_value: str) -> str:
    """Return a SHA-256 fingerprint for a finding (never stores the raw secret)."""
    payload = f"{rule_id}\0{file}\0{matched_value}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class BaselineEntry:
    """A single fingerprinted finding stored in a baseline file."""

    fingerprint: str
    rule_id: str
    file: str
    line_no: int


class Baseline:
    """In-memory index of fingerprinted legacy findings."""

    def __init__(self, entries: Iterable[BaselineEntry] = ()) -> None:
        self._entries: Dict[str, BaselineEntry] = {
            e.fingerprint: e for e in entries
        }

    def __len__(self) -> int:
        return len(self._entries)

    def contains(self, rule_id: str, file: str, matched_value: str) -> bool:
        """Return True if the finding matches a fingerprinted entry."""
        fp = compute_fingerprint(rule_id, file, matched_value)
        return fp in self._entries

    @classmethod
    def from_findings(cls, findings: Iterable[Finding]) -> Baseline:
        """Build a Baseline from scan findings."""
        entries: List[BaselineEntry] = []
        for f in findings:
            fp = compute_fingerprint(f.rule_id, f.file, f.matched_value)
            entries.append(
                BaselineEntry(
                    fingerprint=fp,
                    rule_id=f.rule_id,
                    file=f.file,
                    line_no=f.line_no,
                )
            )
        return cls(entries)

    @classmethod
    def load(cls, path: Path) -> Baseline:
        """Load a baseline JSON file. Returns an empty Baseline if absent."""
        if not path.is_file():
            return cls()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"Failed to load baseline {path}: {exc}") from exc

        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise ConfigError(f"Invalid baseline format in {path}: expected 'entries' list")

        entries: List[BaselineEntry] = []
        for raw in data["entries"]:
            if not isinstance(raw, dict) or "fingerprint" not in raw:
                raise ConfigError(f"Invalid baseline entry in {path}")
            entries.append(
                BaselineEntry(
                    fingerprint=str(raw["fingerprint"]),
                    rule_id=str(raw.get("rule_id", "")),
                    file=str(raw.get("file", "")),
                    line_no=int(raw.get("line_no", 0)),
                )
            )
        return cls(entries)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize baseline to a JSON-compatible dictionary."""
        ordered = sorted(
            self._entries.values(),
            key=lambda e: (e.file, e.line_no, e.rule_id, e.fingerprint),
        )
        return {
            "version": "1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "count": len(ordered),
            "entries": [
                {
                    "fingerprint": e.fingerprint,
                    "rule_id": e.rule_id,
                    "file": e.file,
                    "line_no": e.line_no,
                }
                for e in ordered
            ],
        }

    def save(self, path: Path) -> None:
        """Write baseline JSON to *path*."""
        path.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
