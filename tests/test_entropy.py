"""Tests for the entropy scanner."""

import string

from gitsafe.scanner.entropy import (
    extract_candidates,
    find_high_entropy,
    is_benign_token,
    shannon_entropy,
)


class TestShannonEntropy:
    def test_empty_string(self):
        assert shannon_entropy("") == 0.0

    def test_single_char_repeated(self):
        # "aaaa" → entropy 0 (only one symbol)
        assert shannon_entropy("aaaa") == 0.0

    def test_two_equal_chars(self):
        # "ab" → entropy 1.0
        assert abs(shannon_entropy("ab") - 1.0) < 0.01

    def test_uniform_distribution(self):
        # All unique chars → max entropy for length
        s = string.ascii_lowercase[:16]  # 16 unique chars
        h = shannon_entropy(s)
        assert h > 3.9  # log2(16) = 4.0

    def test_hex_string(self):
        # Random-looking hex string
        h = shannon_entropy("a1b2c3d4e5f67890abcdef1234567890")
        assert h >= 3.5

    def test_base64_string(self):
        # Base64-encoded random bytes
        h = shannon_entropy("dGhpcyBpcyBhIHRlc3Qgc3RyaW5n")
        assert h >= 3.5

    def test_english_word(self):
        # English words have low entropy
        h = shannon_entropy("password")
        assert h < 3.5

    def test_known_entropy(self):
        # "abcd" has 4 symbols, each p=0.25, H = -4*(0.25*log2(0.25)) = 2.0
        assert abs(shannon_entropy("abcd") - 2.0) < 0.01


class TestCandidateExtraction:
    def test_basic_split(self):
        candidates = extract_candidates('key = "longValueHereForTesting"', min_length=10)
        assert any("longValueHereForTesting" in c for c in candidates)

    def test_min_length_filter(self):
        candidates = extract_candidates("a b c short", min_length=10)
        assert len(candidates) == 0

    def test_assignment_split(self):
        candidates = extract_candidates("TOKEN=abc123def456ghi789jkl", min_length=16)
        assert len(candidates) >= 1


class TestFindHighEntropy:
    def test_detects_random_hex(self):
        line = 'secret = "a1b2c3d4e5f67890abcdef1234567890"'
        hits = find_high_entropy(line, min_entropy=3.5, min_length=16)
        assert len(hits) >= 1

    def test_ignores_low_entropy(self):
        line = 'name = "aaaaaaaaaaaaaaaaaaaaaa"'
        hits = find_high_entropy(line, min_entropy=3.0, min_length=16)
        assert len(hits) == 0

    def test_respects_min_length(self):
        line = 'key = "short"'
        hits = find_high_entropy(line, min_entropy=2.0, min_length=16)
        assert len(hits) == 0


class TestFalsePositiveFiltering:
    def test_ignores_uuid(self):
        line = 'request_id = "a1b2c3d4-e5f6-4789-9abc-def012345678"'
        assert find_high_entropy(line, min_entropy=4.0, min_length=16) == []

    def test_ignores_sri_hash(self):
        line = 'integrity = "sha512-9xK2mP7vQ8rT1wZ4yB6nC3jL5hF0dG2sA9kM4pR7tV1xZ==" '
        assert find_high_entropy(line, min_entropy=3.5, min_length=16) == []

    def test_ignores_colon_sha256_digest(self):
        line = 'digest = "sha256:a1b2c3d4e5f67890abcdef1234567890"'
        assert find_high_entropy(line, min_entropy=3.5, min_length=16) == []

    def test_ignores_plain_url_without_credentials(self):
        line = 'schema = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-schema-2.1.0.json"'
        assert find_high_entropy(line, min_entropy=3.5, min_length=16) == []

    def test_still_catches_secret_in_url_query_param(self):
        line = 'url = "https://api.example.com/v1/data?token=xK9mP2vQ8rT1wZ4yB6nC3jL5"'
        hits = find_high_entropy(line, min_entropy=4.0, min_length=16)
        assert any(cand == "xK9mP2vQ8rT1wZ4yB6nC3jL5" for cand, _ in hits)

    def test_ignores_file_paths_and_dotted_identifiers(self):
        line = 'from gitsafe.scanner.suppression.SuppressionChecker import "src/gitsafe/scanner/entropy.py"'
        assert find_high_entropy(line, min_entropy=3.5, min_length=16) == []

    def test_ignores_camel_case_and_snake_case_identifiers(self):
        line = "class ApplicationFactoryProviderException: get_authenticated_user_permissions()"
        assert find_high_entropy(line, min_entropy=3.5, min_length=16) == []

    def test_ignores_data_uri_base64(self):
        line = 'img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"'
        assert find_high_entropy(line, min_entropy=3.5, min_length=16) == []

    def test_hex_threshold_requires_keyword_context(self):
        # 32-char hex string with ~3.88 bits entropy (< 4.0, >= 3.5)
        hex_val = "0123456789abcdef0123456789abcd00"
        assert find_high_entropy(
            f'commit_sha = "{hex_val}"', min_entropy=4.0, hex_min_entropy=3.5
        ) == []
        hits = find_high_entropy(
            f'api_secret = "{hex_val}"', min_entropy=4.0, hex_min_entropy=3.5
        )
        assert len(hits) == 1

    def test_require_keyword_option(self):
        line = 'random_var = "xK9mP2vQ8rT1wZ4yB6nC3jL5"'
        assert find_high_entropy(line, min_entropy=4.0, require_keyword=True) == []
        assert len(find_high_entropy('api_key = "xK9mP2vQ8rT1wZ4yB6nC3jL5"', min_entropy=4.0, require_keyword=True)) == 1

    def test_can_disable_false_positive_filtering(self):
        uuid = "a1b2c3d4-e5f6-4789-9abc-def012345678"
        assert is_benign_token(uuid) is True
        hits = find_high_entropy(
            f'id = "{uuid}"', min_entropy=4.0, filter_false_positives=False
        )
        assert len(hits) == 1
