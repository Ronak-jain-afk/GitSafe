"""Finding models, aggregation, and redaction."""

from gitsafe.findings.aggregator import deduplicate
from gitsafe.findings.baseline import DEFAULT_BASELINE_FILE, Baseline, compute_fingerprint
from gitsafe.findings.models import Finding, RawFinding, ScanResult
from gitsafe.findings.redactor import redact

__all__ = [
    "Baseline",
    "DEFAULT_BASELINE_FILE",
    "Finding",
    "RawFinding",
    "ScanResult",
    "compute_fingerprint",
    "deduplicate",
    "redact",
]
