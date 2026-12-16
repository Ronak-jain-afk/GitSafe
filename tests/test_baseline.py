"""Tests for baseline fingerprinting and suppression."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gitsafe.config.loader import ConfigError
from gitsafe.config.schema import GitSafeConfig
from gitsafe.findings.baseline import Baseline, compute_fingerprint
from gitsafe.findings.models import Finding
from gitsafe.rules.registry import build_registry
from gitsafe.scanner.engine import scan


class TestBaselineModel:
    def test_fingerprint_deterministic_and_non_secret(self):
        secret = "AKIAIOSFODNN7REAL123"
        fp1 = compute_fingerprint("AWS_ACCESS_KEY", "config.py", secret)
        fp2 = compute_fingerprint("AWS_ACCESS_KEY", "config.py", secret)
        assert fp1 == fp2
        assert len(fp1) == 64
        assert secret not in fp1

    def test_save_and_load_roundtrip_hides_raw_secret(self, tmp_path: Path):
        secret = "AKIAIOSFODNN7REAL123"
        finding = Finding(
            id="FINDING-001",
            rule_id="AWS_ACCESS_KEY",
            rule_name="AWS Access Key ID",
            severity="critical",
            category="key",
            file="config.py",
            line_no=3,
            matched_value=secret,
            description="Detects AWS access key IDs.",
            detection_methods=["regex"],
        )
        bl_path = tmp_path / ".gitsafe-baseline.json"
        bl = Baseline.from_findings([finding])
        bl.save(bl_path)

        raw_text = bl_path.read_text(encoding="utf-8")
        assert secret not in raw_text
        data = json.loads(raw_text)
        assert data["count"] == 1

        loaded = Baseline.load(bl_path)
        assert len(loaded) == 1
        assert loaded.contains("AWS_ACCESS_KEY", "config.py", secret) is True
        assert loaded.contains("AWS_ACCESS_KEY", "other.py", secret) is False

    def test_load_missing_returns_empty(self, tmp_path: Path):
        bl = Baseline.load(tmp_path / ".gitsafe-baseline.json")
        assert len(bl) == 0

    def test_load_malformed_raises_config_error(self, tmp_path: Path):
        bad = tmp_path / ".gitsafe-baseline.json"
        bad.write_text("{not valid json")
        with pytest.raises(ConfigError):
            Baseline.load(bad)


class TestBaselineScannerIntegration:
    def test_baseline_suppresses_known_secret_but_flags_new_one(self, tmp_path: Path):
        legacy_diff = (
            "diff --git a/app.py b/app.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/app.py\n"
            "@@ -0,0 +1,1 @@\n"
            '+LEGACY = "AKIAIOSFODNN7REAL101"\n'
        )
        cfg = GitSafeConfig()
        reg = build_registry(cfg, tmp_path)
        first = scan(legacy_diff, cfg, reg, tmp_path)
        assert first.total_findings == 1

        Baseline.from_findings(first.findings).save(tmp_path / ".gitsafe-baseline.json")

        # Re-scanning with baseline suppresses legacy finding
        second = scan(legacy_diff, cfg, reg, tmp_path)
        assert second.total_findings == 0
        assert second.blocked is False
        assert any(s.reason == "baseline" for s in second.suppressed)

        # Adding a new secret still triggers and blocks
        updated_diff = (
            "diff --git a/app.py b/app.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/app.py\n"
            "@@ -0,0 +1,2 @@\n"
            '+LEGACY = "AKIAIOSFODNN7REAL101"\n'
            '+NEW_KEY = "AKIAIOSFODNN7REAL202"\n'
        )
        third = scan(updated_diff, cfg, reg, tmp_path)
        assert third.total_findings == 1
        assert third.findings[0].matched_value == "AKIAIOSFODNN7REAL202"
        assert third.blocked is True

        # Opting out of baseline reports both
        no_bl = scan(updated_diff, cfg, reg, tmp_path, use_baseline=False)
        assert no_bl.total_findings == 2
