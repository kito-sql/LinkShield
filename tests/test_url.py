"""
Owner: Student B (Backend & Core)

What this file does:
    Automated Python tests (`pytest tests/test_url.py`) that run every URL test
    case from `testvectors/url_features.json` (Contract I6) against
    `backend/phishcore/features/url.py`.

Inputs / Outputs:
    - Inputs: Loads the >= 40 URL test vectors and expected fields from
      `testvectors/url_features.json`.
    - Outputs: Pass/fail test results in `pytest` verifying Python URL parsing
      matches Contract I6.

Important beginner rule / pitfall:
    Never water down or skip a failing test vector just to make `pytest` green!
    If an expected output changes, discuss it with Student A and update
    `testvectors/url_features.json` (plus `docs/decisions.md`) so Python and JS
    (`tests/test_url_js.mjs`) stay 100% aligned.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.phishcore.features.url import (
    UnsafeURLError,
    extract_url_features,
    extract_url_indicators,
    validate_public_host,
    validate_public_url,
)

VECTORS_PATH = Path(__file__).resolve().parent.parent / "testvectors" / "url_features.json"


def _load_vectors() -> list[dict]:
    raw = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    return raw["vectors"] if isinstance(raw, dict) else raw


VECTORS = _load_vectors()


def test_vector_count_meets_contract_i6() -> None:
    """Contract I6 requires at least 40 shared URL test vectors."""
    assert isinstance(VECTORS, list)
    assert len(VECTORS) >= 40


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_url_feature_parity(vector: dict) -> None:
    """Verify extract_url_features() matches every expected field in Contract I6."""
    actual = extract_url_features(vector["url"])
    for key, expected_val in vector["expected"].items():
        assert actual[key] == expected_val, (
            f"[{vector['id']}] mismatch on '{key}': got {actual[key]!r}, "
            f"expected {expected_val!r} for {vector['url']!r}"
        )


def test_extract_url_indicators_mapping() -> None:
    """Verify URL features map cleanly to Contract I3 indicator IDs."""
    indicators = extract_url_indicators("http://192.0.2.10/login")
    assert set(indicators) == {"ip_host", "suspicious_keywords", "http_no_https"}

    deep_indicators = extract_url_indicators(
        "https://www.paypal.com@a.b.c.d.evil.tk/verify"
    )
    assert set(deep_indicators) == {
        "at_symbol_in_url",
        "deep_subdomains_gt3",
        "suspicious_keywords",
        "suspicious_tld",
    }


@pytest.mark.parametrize(
    ("raw_url", "expected_host"),
    [
        ("http://2130706433/login", "127.0.0.1"),
        ("http://0x7f000001/login", "127.0.0.1"),
        ("http://0177.0.0.1/login", "127.0.0.1"),
        ("http://017700000001/login", "127.0.0.1"),
        ("http://127.1/login", "127.0.0.1"),
        ("http://0x7f.1/login", "127.0.0.1"),
        ("https://1572395042/portal", "93.184.216.34"),
    ],
)
def test_obfuscated_ipv4_detection_and_canonicalization(raw_url: str, expected_host: str) -> None:
    """Decimal, hex, octal, and shorthand IPv4 forms must trigger is_ip and canonicalize."""
    feats = extract_url_features(raw_url)
    assert feats["is_ip"] is True
    assert feats["host"] == expected_host
    assert feats["registered_domain"] == expected_host
    assert "ip_host" in extract_url_indicators(raw_url)


def test_overflow_numeric_host_not_parsed_as_ip() -> None:
    """Out-of-range 32-bit integers must not wrap into valid IPv4 addresses."""
    feats = extract_url_features("https://9999999999/login")
    assert feats["is_ip"] is False


@pytest.mark.parametrize(
    "obfuscated_private",
    [
        "http://2130706433/login",
        "http://0x7f000001/login",
        "http://0177.0.0.1/login",
        "http://167772161/internal",
        "http://2852039166/latest/meta-data/",
        "http://3232235777/admin",
    ],
)
def test_validate_public_url_blocks_obfuscated_private_ips(obfuscated_private: str) -> None:
    """SSRF guard must block decimal, hex, and octal private/loopback/link-local IPs."""
    with pytest.raises(UnsafeURLError) as exc_info:
        validate_public_url(obfuscated_private, resolve_dns=False)
    assert exc_info.value.code == "ssrf_blocked"

    raw_host = obfuscated_private.split("://", 1)[1].split("/", 1)[0]
    with pytest.raises(UnsafeURLError) as host_exc:
        validate_public_host(raw_host, resolve_dns=False)
    assert host_exc.value.code == "ssrf_blocked"
