"""
Owner: Student B (Backend & Core)

What this file does:
    Automated tests (`pytest tests/test_whois_tls.py`) for domain age
    (`whois_age.py`), HTTPS certificate checks (`tls_check.py`), and the 24-hour
    SQLite cache (`cache.py`). Uses fake/mocked network replies so tests run
    fast and completely offline.

Inputs / Outputs:
    - Inputs: Mocked RDAP/WHOIS responses, mocked TLS certificates, simulated
      timeouts, and temporary SQLite cache paths.
    - Outputs: Pass/fail checks proving `< 30d`, `30-180d`, `> 180d`, `< 14d`
      cert, cache hits, and `unknown` error states behave properly.

Important beginner rule / pitfall:
    Do NOT make real internet requests inside unit tests—always mock network
    calls (`monkeypatch` / `unittest.mock`)! Specifically test that a timeout
    or redacted WHOIS/TLS response puts `"whois"` or `"tls"` into `unknown[]`
    and NEVER returns a "safe" result.
"""


from datetime import datetime, timezone

from backend.phishcore.features.whois_age import normalize_whois_date


def test_normalize_single_datetime_gets_utc():
    result = normalize_whois_date(datetime(2024, 1, 1))
    assert result == datetime(2024, 1, 1, tzinfo=timezone.utc)


def test_normalize_list_picks_earliest():
    dates = [datetime(2024, 5, 1), datetime(2023, 1, 1)]
    result = normalize_whois_date(dates)
    assert result == datetime(2023, 1, 1, tzinfo=timezone.utc)


def test_normalize_list_ignores_non_dates():
    result = normalize_whois_date(["garbage", None, datetime(2022, 3, 3)])
    assert result == datetime(2022, 3, 3, tzinfo=timezone.utc)


def test_normalize_none_returns_none():
    assert normalize_whois_date(None) is None


def test_normalize_string_returns_none():
    assert normalize_whois_date("2024-01-01") is None


from backend.phishcore.features import whois_age
from backend.phishcore.features.whois_age import check_domain_age


def test_fallback_used_when_rdap_fails(monkeypatch):
    monkeypatch.setattr(whois_age, "get_registration_date_rdap", lambda d: None)
    monkeypatch.setattr(
        whois_age,
        "get_registration_date_whois",
        lambda d: datetime(2000, 1, 1, tzinfo=timezone.utc),
    )

    result = check_domain_age("https://example.com")

    assert result["age_category"] == "over_180_days"


def test_whois_not_called_when_rdap_succeeds(monkeypatch):
    monkeypatch.setattr(
        whois_age,
        "get_registration_date_rdap",
        lambda d: datetime(2000, 1, 1, tzinfo=timezone.utc),
    )

    def fail(d):
        raise AssertionError("WHOIS should not be called")

    monkeypatch.setattr(whois_age, "get_registration_date_whois", fail)

    result = check_domain_age("https://example.com")

    assert result["age_category"] == "over_180_days"


def test_both_fail_returns_unknown(monkeypatch):
    monkeypatch.setattr(whois_age, "get_registration_date_rdap", lambda d: None)
    monkeypatch.setattr(whois_age, "get_registration_date_whois", lambda d: None)

    result = check_domain_age("https://example.com")

    assert result["age_category"] == "unknown"
    assert result["registration_date"] is None

import socket
import ssl

from backend.phishcore.features import tls_check


def test_tls_valid_old_cert_adds_no_points(monkeypatch):
    monkeypatch.setattr(tls_check, "_fetch_certificate", lambda *a, **k: {"notBefore": "x"})
    monkeypatch.setattr(tls_check, "get_cert_age_days", lambda c: 200)

    result = tls_check.check_tls("example.com")

    assert result["status"] == "valid"
    assert result["indicators"] == []
    assert result["unknown"] == []


def test_tls_new_cert_triggers_indicator(monkeypatch):
    monkeypatch.setattr(tls_check, "_fetch_certificate", lambda *a, **k: {"notBefore": "x"})
    monkeypatch.setattr(tls_check, "get_cert_age_days", lambda c: 5)

    result = tls_check.check_tls("example.com")

    assert result["indicators"] == ["tls_cert_lt_14d"]


def test_tls_verification_error_triggers_indicator(monkeypatch):
    def bad(*a, **k):
        raise ssl.SSLCertVerificationError("hostname mismatch")

    monkeypatch.setattr(tls_check, "_fetch_certificate", bad)

    result = tls_check.check_tls("example.com")

    assert result["status"] == "invalid_or_mismatch"
    assert result["indicators"] == ["tls_invalid_or_mismatch"]
    assert result["unknown"] == []


def test_tls_timeout_is_unknown_not_safe(monkeypatch):
    def slow(*a, **k):
        raise socket.timeout("timed out")

    monkeypatch.setattr(tls_check, "_fetch_certificate", slow)

    result = tls_check.check_tls("example.com")

    assert result["status"] == "unknown"
    assert result["unknown"] == ["tls"]
    assert result["indicators"] == []


def test_tls_http_scheme_not_applicable(monkeypatch):
    def fail(*a, **k):
        raise AssertionError("must not connect for http")

    monkeypatch.setattr(tls_check, "_fetch_certificate", fail)

    result = tls_check.check_tls("example.com", scheme="http")

    assert result["status"] == "not_applicable"


def test_tls_private_ip_never_contacted(monkeypatch):
    def fail(*a, **k):
        raise AssertionError("must not connect to private IPs")

    monkeypatch.setattr(tls_check, "_fetch_certificate", fail)

    for host in ["127.0.0.1", "192.168.1.1", "10.0.0.5"]:
        result = tls_check.check_tls(host)
        assert result["unknown"] == ["tls"]


def test_cert_age_days_parsing():
    now = datetime(2025, 6, 11, tzinfo=timezone.utc)
    cert = {"notBefore": "Jun  1 00:00:00 2025 GMT"}

    assert tls_check.get_cert_age_days(cert, now=now) == 10


def test_cert_age_days_bad_input_is_none():
    assert tls_check.get_cert_age_days({}) is None
    assert tls_check.get_cert_age_days({"notBefore": "garbage"}) is None


from backend.phishcore import cache


def test_cache_miss_returns_none(tmp_path):
    db = tmp_path / "c.sqlite"
    assert cache.get_cached("example.com", "whois", db_path=db) is None


def test_cache_hit_returns_stored_value(tmp_path):
    db = tmp_path / "c.sqlite"
    value = {"age_category": "over_180_days"}

    assert cache.set_cached("example.com", "whois", value, db_path=db, now=1000)
    assert cache.get_cached("example.com", "whois", db_path=db, now=1500) == value


def test_cache_entry_expires_after_24h(tmp_path):
    db = tmp_path / "c.sqlite"
    cache.set_cached("example.com", "whois", {"age_category": "over_180_days"},
                     db_path=db, now=1000)

    just_before = 1000 + cache.CACHE_TTL_SECONDS - 1
    just_after = 1000 + cache.CACHE_TTL_SECONDS

    assert cache.get_cached("example.com", "whois", db_path=db, now=just_before) is not None
    assert cache.get_cached("example.com", "whois", db_path=db, now=just_after) is None


def test_cache_refuses_unknown_results(tmp_path):
    db = tmp_path / "c.sqlite"

    assert not cache.set_cached("a.com", "whois", {"age_category": "unknown"}, db_path=db)
    assert not cache.set_cached("a.com", "tls", {"status": "unknown", "unknown": ["tls"]}, db_path=db)
    assert cache.get_cached("a.com", "whois", db_path=db) is None


def test_cache_kinds_are_separate(tmp_path):
    db = tmp_path / "c.sqlite"
    cache.set_cached("example.com", "whois", {"age_category": "over_180_days"}, db_path=db)
    cache.set_cached("example.com", "tls", {"status": "valid"}, db_path=db)

    assert cache.get_cached("example.com", "tls", db_path=db)["status"] == "valid"
    assert cache.get_cached("example.com", "whois", db_path=db)["age_category"] == "over_180_days"


def test_cache_domain_is_case_insensitive(tmp_path):
    db = tmp_path / "c.sqlite"
    cache.set_cached("Example.COM", "tls", {"status": "valid"}, db_path=db)

    assert cache.get_cached("example.com", "tls", db_path=db) is not None


def test_cache_overwrite_replaces_old_value(tmp_path):
    db = tmp_path / "c.sqlite"
    cache.set_cached("example.com", "tls", {"status": "valid"}, db_path=db, now=1000)
    cache.set_cached("example.com", "tls", {"status": "invalid_or_mismatch"}, db_path=db, now=2000)

    assert cache.get_cached("example.com", "tls", db_path=db, now=2100)["status"] == "invalid_or_mismatch"