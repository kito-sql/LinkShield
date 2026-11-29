"""
Owner: Student B (Backend & Core)

What this file does:
    Automated tests (`pytest tests/test_whois_tls.py`) for domain age
    (`whois_age.py`), HTTPS certificate checks (`tls_check.py`), the 24-hour
    SQLite cache (`cache.py`), and `phishcore.analyze()` (Contract I4).
    Uses fake/mocked network replies so tests run fast and completely offline.

Inputs / Outputs:
    - Inputs: Mocked RDAP/WHOIS responses, mocked TLS certificates, simulated
      timeouts, and temporary SQLite cache paths.
    - Outputs: Pass/fail checks proving `< 30d`, `30-180d`, `> 180d`, `< 14d`
      cert, cache hits, `unknown` error states, and `offline=True` behave properly.

Important beginner rule / pitfall:
    Do NOT make real internet requests inside unit tests—always mock network
    calls (`monkeypatch` / `unittest.mock`)! Specifically test that a timeout
    or redacted WHOIS/TLS response puts `"whois"` or `"tls"` into `unknown[]`
    and NEVER returns a "safe" result.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend import phishcore
from backend.phishcore.cache import DomainCache
from backend.phishcore.features import tls_check, whois_age
from backend.phishcore.features.url import UnsafeURLError


def test_cache_ttl_and_thread_safety(tmp_path: Path) -> None:
    """Verify DomainCache stores/reads by key, expires after TTL, and is thread-safe."""
    db_path = tmp_path / "cache.sqlite"
    cache = DomainCache(db_path=db_path, ttl_seconds=1)
    try:
        assert cache.get("whois", "example.com") is None
        cache.set("whois", "Example.COM", {"domain_age_days": 500, "whois_status": "ok"})
        hit = cache.get("whois", "example.com")
        assert hit == {"domain_age_days": 500, "whois_status": "ok"}

        stats = cache.stats()
        assert stats["hits"] == 1
        assert stats["misses"] == 1
        assert stats["entries"] == 1

        # Wait past 1s TTL -> expired entry must not be returned.
        time.sleep(1.15)
        assert cache.get("whois", "example.com") is None

        # Concurrent writes/reads across threads must not raise sqlite errors.
        long_ttl_cache = DomainCache(db_path=tmp_path / "concurrent.sqlite", ttl_seconds=60)
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                domain = f"site{idx % 5}.example"
                long_ttl_cache.set("tls", domain, {"tls_valid": True, "tls_age_days": idx, "tls_status": "ok"})
                _ = long_ttl_cache.get("tls", domain)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        long_ttl_cache.close()
    finally:
        cache.close()


def test_whois_age_rdap_buckets_and_cache_hit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify <30d, 30-180d, >180d RDAP classification and 24h cache hits."""
    cache = DomainCache(db_path=tmp_path / "whois.sqlite", ttl_seconds=3600)
    monkeypatch.setattr(whois_age, "validate_public_host", lambda host, resolve_dns=True: ["93.184.216.34"])

    calls = {"rdap": 0}

    def fake_rdap_young(domain: str, timeout: float):
        calls["rdap"] += 1
        return 10, "ok"

    monkeypatch.setattr(whois_age, "_query_rdap", fake_rdap_young)
    res_young = whois_age.check_domain_age("newphish.example", cache=cache)
    assert res_young["domain_age_days"] == 10
    assert res_young["whois_status"] == "ok"
    assert res_young["indicators"] == ["domain_age_lt_30d"]
    assert res_young["unknown"] is False
    assert res_young["cache_hit"] is False

    # Second call for same registered_domain hits SQLite cache with zero RDAP calls.
    res_cached = whois_age.check_domain_age("newphish.example", cache=cache)
    assert res_cached["cache_hit"] is True
    assert res_cached["indicators"] == ["domain_age_lt_30d"]
    assert calls["rdap"] == 1

    monkeypatch.setattr(whois_age, "_query_rdap", lambda domain, timeout: (90, "ok"))
    res_mid = whois_age.check_domain_age("midage.example", cache=cache)
    assert res_mid["indicators"] == ["domain_age_30_180d"]
    assert res_mid["unknown"] is False

    monkeypatch.setattr(whois_age, "_query_rdap", lambda domain, timeout: (900, "ok"))
    res_old = whois_age.check_domain_age("established.example", cache=cache)
    assert res_old["indicators"] == []
    assert res_old["unknown"] is False
    cache.close()


def test_whois_fallback_and_fail_honest_unknown(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify RDAP->WHOIS fallback and that failures/redactions return unknown without caching."""
    cache = DomainCache(db_path=tmp_path / "whois_unk.sqlite", ttl_seconds=3600)
    monkeypatch.setattr(whois_age, "validate_public_host", lambda host, resolve_dns=True: ["93.184.216.34"])

    # RDAP fails -> WHOIS fallback succeeds
    monkeypatch.setattr(whois_age, "_query_rdap", lambda domain, timeout: (None, "unknown"))
    monkeypatch.setattr(whois_age, "_query_whois", lambda domain, timeout: (12, "ok"))
    res_fallback = whois_age.check_domain_age("fallback.example", cache=cache)
    assert res_fallback["source"] == "whois"
    assert res_fallback["indicators"] == ["domain_age_lt_30d"]
    assert res_fallback["unknown"] is False

    # Both RDAP and WHOIS fail/redact -> fail-honest unknown + NOT cached
    monkeypatch.setattr(whois_age, "_query_rdap", lambda domain, timeout: (None, "unknown"))
    monkeypatch.setattr(whois_age, "_query_whois", lambda domain, timeout: (None, "redacted"))
    res_redacted = whois_age.check_domain_age("private.example", cache=cache)
    assert res_redacted["unknown"] is True
    assert res_redacted["whois_status"] == "redacted"
    assert res_redacted["indicators"] == ["whois_unavailable_or_redacted"]
    assert cache.get("whois", "private.example") is None
    cache.close()


def test_whois_and_tls_block_ssrf_before_network(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify SSRF validation blocks private/loopback DNS results before any RDAP/TLS socket."""
    cache = DomainCache(db_path=tmp_path / "ssrf.sqlite", ttl_seconds=3600)

    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(
        whois_age,
        "_query_rdap",
        lambda *a, **kw: pytest.fail("_query_rdap must not be called on SSRF host"),
    )
    monkeypatch.setattr(
        tls_check,
        "_fetch_live_tls",
        lambda *a, **kw: pytest.fail("_fetch_live_tls must not be called on SSRF host"),
    )

    with pytest.raises(UnsafeURLError):
        whois_age.check_domain_age("rebind.example", cache=cache)
    with pytest.raises(UnsafeURLError):
        tls_check.check_tls("rebind.example", "https", cache=cache)
    cache.close()


def test_tls_check_valid_young_invalid_and_timeout(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify TLS checks handle old valid certs, <14d certs, invalid certs, and timeouts."""
    cache = DomainCache(db_path=tmp_path / "tls.sqlite", ttl_seconds=3600)
    monkeypatch.setattr(tls_check, "validate_public_host", lambda host, resolve_dns=True: ["93.184.216.34"])

    monkeypatch.setattr(tls_check, "_fetch_live_tls", lambda h, ips, timeout: (True, 60, "ok"))
    res_ok = tls_check.check_tls("www.good.example", "https", registered_domain="good.example", cache=cache)
    assert res_ok["indicators"] == []
    assert res_ok["unknown"] is False
    assert res_ok["cache_hit"] is False

    # Second lookup hits cache
    res_ok_cached = tls_check.check_tls("app.good.example", "https", registered_domain="good.example", cache=cache)
    assert res_ok_cached["cache_hit"] is True

    monkeypatch.setattr(tls_check, "_fetch_live_tls", lambda h, ips, timeout: (True, 3, "ok"))
    res_young = tls_check.check_tls("freshcert.example", "https", registered_domain="freshcert.example", cache=cache)
    assert res_young["indicators"] == ["tls_cert_lt_14d"]
    assert res_young["unknown"] is False

    monkeypatch.setattr(tls_check, "_fetch_live_tls", lambda h, ips, timeout: (False, None, "invalid"))
    res_bad = tls_check.check_tls("expired.example", "https", registered_domain="expired.example", cache=cache)
    assert res_bad["indicators"] == ["tls_invalid_or_mismatch"]
    assert res_bad["unknown"] is False

    monkeypatch.setattr(tls_check, "_fetch_live_tls", lambda h, ips, timeout: (None, None, "unknown"))
    res_timeout = tls_check.check_tls("slow.example", "https", registered_domain="slow.example", cache=cache)
    assert res_timeout["indicators"] == []
    assert res_timeout["unknown"] is True
    assert cache.get("tls", "slow.example") is None
    cache.close()


def test_phishcore_analyze_offline_zero_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Contract I4 offline=True makes zero network calls and honors offline_facts."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: pytest.fail("socket.getaddrinfo called in offline=True mode"),
    )
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda *a, **kw: pytest.fail("socket.create_connection called in offline=True mode"),
    )

    phish_result = phishcore.analyze(
        "https://login.examplebank-verify.tk/auth",
        signals={
            "has_password_field": True,
            "form_action_domains": ["collector.example"],
            "title": "ExampleBank Sign In",
            "brand_hits": ["examplebank"],
            "hidden_iframes": 1,
            "offdomain_link_ratio": 0.75,
        },
        options={
            "offline": True,
            "offline_facts": {
                "domain_age_days": 5,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 2,
                "tls_status": "ok",
            },
        },
    )
    assert set(phish_result.keys()) == {
        "score",
        "level",
        "reasons",
        "unknown",
        "model_proba",
        "took_ms",
    }
    assert phish_result["score"] == 100
    assert phish_result["level"] == "likely_phishing"
    assert phish_result["unknown"] == []
    assert phish_result["model_proba"] is None
    assert isinstance(phish_result["took_ms"], int) and phish_result["took_ms"] >= 0
    points = [r["points"] for r in phish_result["reasons"]]
    assert points == sorted(points, reverse=True)

    # Missing/null offline facts must surface honestly in unknown[]
    unknown_result = phishcore.analyze(
        "https://dead-phish-example.tk/verify",
        signals=None,
        options={
            "offline": True,
            "offline_facts": {
                "domain_age_days": None,
                "whois_status": "unknown",
                "tls_valid": None,
                "tls_age_days": None,
                "tls_status": "unknown",
            },
        },
    )
    assert unknown_result["unknown"] == ["whois", "tls"]
    assert any(r["id"] == "whois_unavailable_or_redacted" for r in unknown_result["reasons"])


def test_phishcore_analyze_allowlist_cap_and_bypass(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify allowlist <=10 cap applies on safe login and bypasses on form_third_party."""
    safe_allowlisted = phishcore.analyze(
        "https://accounts.examplebank.com/signin",
        signals={
            "has_password_field": True,
            "form_action_domains": [],
            "title": "Sign in - ExampleBank",
            "brand_hits": ["examplebank"],
            "hidden_iframes": 0,
            "offdomain_link_ratio": 0.0,
        },
        options={
            "offline": True,
            "use_allowlist": True,
            "offline_facts": {
                "domain_age_days": 5000,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 40,
                "tls_status": "ok",
            },
        },
    )
    assert safe_allowlisted["score"] <= 10
    assert safe_allowlisted["level"] == "low"

    compromised_allowlisted = phishcore.analyze(
        "https://accounts.examplebank.com/signin",
        signals={
            "has_password_field": True,
            "form_action_domains": ["evil-collector.test"],
            "title": "Sign in - ExampleBank",
            "brand_hits": ["examplebank"],
            "hidden_iframes": 0,
            "offdomain_link_ratio": 0.0,
        },
        options={
            "offline": True,
            "use_allowlist": True,
            "offline_facts": {
                "domain_age_days": 5000,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 40,
                "tls_status": "ok",
            },
        },
    )
    assert compromised_allowlisted["score"] >= 35
    assert compromised_allowlisted["level"] in ("suspicious", "likely_phishing")


def test_whois_not_called_when_rdap_succeeds(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify WHOIS fallback is never invoked when RDAP returns a valid creation age."""
    cache = DomainCache(db_path=tmp_path / "rdap_only.sqlite", ttl_seconds=3600)
    monkeypatch.setattr(whois_age, "validate_public_host", lambda host, resolve_dns=True: ["93.184.216.34"])
    monkeypatch.setattr(whois_age, "_query_rdap", lambda domain, timeout: (500, "ok"))
    monkeypatch.setattr(
        whois_age,
        "_query_whois",
        lambda domain, timeout: pytest.fail("WHOIS fallback must not be called when RDAP succeeds"),
    )

    res = whois_age.check_domain_age("example.com", cache=cache)
    assert res["domain_age_days"] == 500
    assert res["whois_status"] == "ok"
    assert res["source"] == "rdap"
    assert res["unknown"] is False
    cache.close()


def test_parse_datetime_list_ignores_invalid_and_future_date_is_unknown(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Verify list parsing skips garbage entries and future dates degrade to unknown."""
    parsed = whois_age._parse_datetime(
        ["garbage", None, datetime(2024, 5, 1), datetime(2023, 1, 1)]
    )
    assert parsed == datetime(2023, 1, 1, tzinfo=timezone.utc)

    future_dt = datetime.now(timezone.utc) + timedelta(days=5)
    assert whois_age._age_days_from_dt(future_dt) is None

    cache = DomainCache(db_path=tmp_path / "future.sqlite", ttl_seconds=3600)
    monkeypatch.setattr(whois_age, "validate_public_host", lambda host, resolve_dns=True: ["93.184.216.34"])
    monkeypatch.setattr(whois_age, "_query_rdap", lambda domain, timeout: (None, "unknown"))
    monkeypatch.setattr(whois_age, "_query_whois", lambda domain, timeout: (None, "unknown"))
    res = whois_age.check_domain_age("future.example", cache=cache)
    assert res["unknown"] is True
    assert res["domain_age_days"] is None
    assert res["indicators"] == ["whois_unavailable_or_redacted"]

    res_offline_neg = whois_age.check_domain_age(
        "future.example",
        offline=True,
        offline_facts={"domain_age_days": -3, "whois_status": "ok"},
    )
    assert res_offline_neg["unknown"] is True
    assert res_offline_neg["whois_status"] == "unknown"
    assert res_offline_neg["domain_age_days"] is None
    cache.close()


def test_tls_http_skipped_and_private_ips_never_contacted(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Verify http:// skips TLS lookup and literal/obfuscated private IPs raise SSRF before sockets."""
    cache = DomainCache(db_path=tmp_path / "tls_ssrf.sqlite", ttl_seconds=3600)
    monkeypatch.setattr(
        tls_check,
        "_fetch_live_tls",
        lambda *a, **kw: pytest.fail("_fetch_live_tls must not be called for http or private IPs"),
    )

    http_res = tls_check.check_tls("example.com", scheme="http", cache=cache)
    assert http_res["tls_status"] == "missing"
    assert http_res["unknown"] is False
    assert http_res["indicators"] == []

    for host in ("127.0.0.1", "192.168.1.1", "10.0.0.5", "2130706433", "0x7f000001", "0177.0.0.1"):
        with pytest.raises(UnsafeURLError):
            tls_check.check_tls(host, scheme="https", cache=cache)
    cache.close()


def test_cert_not_before_parsing_and_bad_or_future_input() -> None:
    """Verify stdlib cert_time_to_seconds parsing, future-date guard, and bad input handling."""
    now = datetime(2025, 6, 11, tzinfo=timezone.utc)
    assert tls_check._parse_cert_not_before({"notBefore": "Jun  1 00:00:00 2025 GMT"}, now=now) == 10
    assert tls_check._parse_cert_not_before({"notBefore": "Jun 20 00:00:00 2025 GMT"}, now=now) is None
    assert tls_check._parse_cert_not_before({}) is None
    assert tls_check._parse_cert_not_before({"notBefore": "garbage"}) is None
    assert tls_check._parse_cert_not_before(None) is None


def test_cache_kinds_overwrite_24h_ttl_and_sqlite_resilience(tmp_path: Path) -> None:
    """Verify cache refuses unknown, isolates namespaces, overwrites, expires at 24h, and survives sqlite errors."""
    cache = DomainCache(db_path=tmp_path / "c24.sqlite", ttl_seconds=86400)
    try:
        # Defense-in-depth refusal of unknown entries
        assert cache.set("whois", "a.com", {"domain_age_days": None, "whois_status": "unknown"}) is False
        assert cache.set("tls", "a.com", {"tls_valid": None, "tls_status": "unknown", "unknown": True}) is False
        assert cache.get("whois", "a.com") is None

        # Kind isolation
        assert cache.set("whois", "example.com", {"domain_age_days": 400, "whois_status": "ok"}, now=1000) is True
        assert cache.set("tls", "example.com", {"tls_valid": True, "tls_age_days": 50, "tls_status": "ok"}, now=1000) is True
        assert cache.get("whois", "example.com", now=1001)["domain_age_days"] == 400
        assert cache.get("tls", "example.com", now=1001)["tls_status"] == "ok"

        # Overwrite replaces prior entry
        assert cache.set("tls", "example.com", {"tls_valid": False, "tls_age_days": None, "tls_status": "invalid"}, now=2000) is True
        assert cache.get("tls", "example.com", now=2100)["tls_status"] == "invalid"

        # Deterministic 24h TTL boundary with injectable now
        assert cache.get("whois", "example.com", now=1000 + 86400 - 1) is not None
        assert cache.get("whois", "example.com", now=1000 + 86400) is None
    finally:
        cache.close()

    # After close (or on sqlite3.Error), get/set degrade gracefully instead of raising 500
    assert cache.get("whois", "example.com") is None
    assert cache.set("whois", "example.com", {"domain_age_days": 100, "whois_status": "ok"}) is False
