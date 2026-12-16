"""Shannon entropy calculator, candidate extraction, and false-positive filtering."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import List, Optional, Tuple

# Tokenization: split on whitespace, quotes, = signs, colons, semicolons, commas
_TOKEN_RE = re.compile(r"""[^\s=:;,'"<>(){}\[\]]+""")

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SRI_HASH_RE = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/=]{16,}$")
_URL_NO_CREDS_RE = re.compile(
    r"^(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:[:/][^\s]*)?$"
)
_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){2,}$")
_UNIX_PATH_RE = re.compile(r"^(?:\.\.?/|~/|/)?(?:[a-z0-9_.-]+/){2,}[A-Za-z0-9_.-]+$")
_EXT_PATH_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.[A-Za-z]{1,6}$")
_SNAKE_KEBAB_RE = re.compile(r"^[a-z]{2,}(?:[_-][a-z]{2,}){2,}$")
_CAMEL_CASE_RE = re.compile(r"^[A-Z]?[a-z]{2,}(?:[A-Z][a-z]{2,}){2,}$")

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_KEYWORD_RE = re.compile(
    r"(?:secret|token|api[-_]?key|key|auth|pass(?:word|wd)?|pwd|cred(?:ential)?|bearer|private|signing|hmac|salt)",
    re.IGNORECASE,
)
_DATA_URI_RE = re.compile(
    r"data:(?:image|font|audio|video)/[a-z0-9.+-]+;base64,",
    re.IGNORECASE,
)
_COLON_DIGEST_PREFIX_RE = re.compile(r"(?:sha256|sha384|sha512|md5):", re.IGNORECASE)


def shannon_entropy(s: str) -> float:
    """Compute Shannon entropy (bits per character) of string *s*.

    H = -Σ p(c) · log₂(p(c))  over unique characters c.
    """
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def is_benign_token(token: str, line: str = "") -> bool:
    """Return True if *token* matches a known non-secret high-entropy pattern."""
    if _UUID_RE.match(token):
        return True
    if _SRI_HASH_RE.match(token):
        return True
    if "@" not in token and _URL_NO_CREDS_RE.match(token):
        return True
    if not token.startswith("eyJ") and _DOTTED_IDENT_RE.match(token):
        return True
    if "+" not in token and "=" not in token:
        if _UNIX_PATH_RE.match(token) or _EXT_PATH_RE.match(token):
            return True
    if _SNAKE_KEBAB_RE.match(token) or _CAMEL_CASE_RE.match(token):
        return True

    if line:
        if _DATA_URI_RE.search(line) and f";base64,{token}" in line:
            return True
        if _HEX_RE.match(token) and _COLON_DIGEST_PREFIX_RE.search(line):
            for prefix in ("sha256:", "sha384:", "sha512:", "md5:"):
                if f"{prefix}{token}" in line.lower():
                    return True

    return False


def extract_candidates(line: str, min_length: int = 16) -> List[str]:
    """Extract candidate secret strings from a line of text.

    Splits on whitespace, quotes, assignment operators and punctuation,
    then filters by *min_length*.
    """
    if len(line) < min_length:
        return []
    tokens = _TOKEN_RE.findall(line)
    candidates: List[str] = []
    for tok in tokens:
        tok = tok.strip("'\"")
        if len(tok) >= min_length:
            candidates.append(tok)
    return candidates


def find_high_entropy(
    line: str,
    min_entropy: float = 4.0,
    min_length: int = 16,
    *,
    hex_min_entropy: Optional[float] = None,
    filter_false_positives: bool = True,
    require_keyword: bool = False,
) -> List[Tuple[str, float]]:
    """Return (candidate, entropy) pairs from *line* that exceed thresholds."""
    if len(line) < min_length:
        return []

    has_keyword = bool(_KEYWORD_RE.search(line))
    if require_keyword and not has_keyword:
        return []

    results: List[Tuple[str, float]] = []
    for candidate in extract_candidates(line, min_length):
        if filter_false_positives and is_benign_token(candidate, line):
            continue

        h = shannon_entropy(candidate)
        threshold = min_entropy
        if (
            hex_min_entropy is not None
            and has_keyword
            and _HEX_RE.match(candidate)
        ):
            threshold = min(min_entropy, hex_min_entropy)

        if h >= threshold:
            results.append((candidate, h))
    return results
