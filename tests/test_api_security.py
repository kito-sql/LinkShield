"""
Owner: Student B (Backend & Core)

What this file does:
    Automated security and API contract tests (`pytest tests/test_api_security.py`)
    for `backend/app.py` (Contract I1). Uses Flask's built-in test client to
    verify `/health`, `/dashboard`, `/api/v1/analyze`, SSRF blocking, 64 KB
    payload limits, rate limiting, and restricted CORS headers.

Inputs / Outputs:
    - Inputs: Test HTTP requests with valid payloads, bad JSON, oversized bodies,
      and dangerous URLs (`file://`, `http://127.0.0.1`, `http://192.168.1.1`,
      `http://169.254.169.254`, or domains resolving to private IPs).
    - Outputs: Pass/fail checks proving `app.py` returns valid I1 JSON for safe
      requests and blocks unsafe requests with `400` / `413` / `429` BEFORE
      making any outbound RDAP/WHOIS/TLS lookup.

Important beginner rule / pitfall:
    Never test SSRF protections by attacking real external servers! Use Flask's
    `app.test_client()` and mock DNS resolution (`socket.getaddrinfo`) to prove
    that private, loopback, and link-local IPs are blocked before any socket
    connection is attempted.
"""

from __future__ import annotations

import json
import socket

import pytest

from backend import app as backend_app
from backend import phishcore


@pytest.fixture(autouse=True)
def _reset_app_state():
    """Keep rate limits, config, and scan history isolated per test."""
    backend_app.reset_runtime_state()
    backend_app.app.config["RATE_LIMIT_MAX"] = backend_app.DEFAULT_RATE_LIMIT_MAX
    backend_app.app.config["RATE_LIMIT_WINDOW"] = backend_app.DEFAULT_RATE_LIMIT_WINDOW
    yield
    backend_app.reset_runtime_state()
    backend_app.app.config["RATE_LIMIT_MAX"] = backend_app.DEFAULT_RATE_LIMIT_MAX
    backend_app.app.config["RATE_LIMIT_WINDOW"] = backend_app.DEFAULT_RATE_LIMIT_WINDOW


def test_health_and_dashboard_endpoints() -> None:
    """Verify /health returns 200 ok and /dashboard serves HTML monitor."""
    client = backend_app.app.test_client()

    health_res = client.get("/health")
    assert health_res.status_code == 200
    assert health_res.get_json() == {"status": "ok"}

    dash_res = client.get("/dashboard")
    assert dash_res.status_code == 200
    assert b"LinkShield" in dash_res.data

    data_res = client.get("/api/v1/dashboard-data")
    assert data_res.status_code == 200
    payload = data_res.get_json()
    assert "scans" in payload and "summary" in payload and "eval_results" in payload


def test_analyze_valid_contract_i1_and_dashboard_recording(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify POST /api/v1/analyze returns Contract I1 JSON and records scan telemetry."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    client = backend_app.app.test_client()
    resp = client.post(
        "/api/v1/analyze",
        json={
            "url": "https://example-login.test/verify",
            "content": {
                "has_password_field": True,
                "form_action_domains": ["collector.test"],
                "title": "Sign in to your account",
                "brand_hits": ["examplebank"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.4,
            },
            "options": {
                "offline": True,
                "offline_facts": {
                    "domain_age_days": None,
                    "whois_status": "unknown",
                    "tls_valid": True,
                    "tls_age_days": 30,
                    "tls_status": "ok",
                },
            },
        },
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert set(body.keys()) == {"score", "level", "reasons", "unknown", "model_proba", "took_ms"}
    assert body["score"] >= 60
    assert body["level"] == "likely_phishing"
    assert body["unknown"] == ["whois"]
    assert body["model_proba"] is None

    dash = client.get("/api/v1/dashboard-data").get_json()
    assert dash["summary"]["total_scans"] == 1
    assert dash["scans"][0]["registered_domain"] == "example-login.test"


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///C:/Windows/win.ini",
        "ftp://example.com/resource",
        "javascript:alert(1)",
        "gopher://127.0.0.1:6379/_INFO",
        "http://localhost/admin",
        "http://localhost.localdomain:5000/health",
        "http://sub.localhost/test",
        "http://127.0.0.1:5000/dashboard",
        "http://0.0.0.0/status",
        "http://10.0.0.1/internal",
        "http://172.16.5.4/panel",
        "http://192.168.1.1/login",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/admin",
        "http://[fe80::1]/config",
        "http://[::ffff:127.0.0.1]/admin",
        "http://printer.local/admin",
        "http://2130706433/login",
        "http://0x7f000001/login",
        "http://0177.0.0.1/login",
        "http://017700000001/admin",
        "http://127.1/admin",
        "http://2852039166/latest/meta-data/",
    ],
)
def test_ssrf_syntactic_blocks_before_phishcore(
    monkeypatch: pytest.MonkeyPatch, bad_url: str
) -> None:
    """Reject non-http(s), localhost, and private/loopback/link-local URLs before any lookup."""
    monkeypatch.setattr(
        phishcore,
        "analyze",
        lambda *a, **kw: pytest.fail(f"phishcore.analyze must not run for blocked URL {bad_url}"),
    )
    client = backend_app.app.test_client()
    resp = client.post(
        "/api/v1/analyze",
        json={"url": bad_url, "content": {}},
    )
    assert resp.status_code == 400
    body = resp.get_json()
    assert body["error"] in ("invalid_url", "ssrf_blocked")


def test_ssrf_dns_rebinding_blocked_before_outbound_lookups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject domains whose DNS resolution points to loopback/private/link-local IPs."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))
        ],
    )
    monkeypatch.setattr(
        phishcore,
        "analyze",
        lambda *a, **kw: pytest.fail("phishcore.analyze must not run when DNS resolves to link-local IP"),
    )
    client = backend_app.app.test_client()
    resp = client.post(
        "/api/v1/analyze",
        json={"url": "https://rebind-attack.example/login", "content": {}},
    )
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "ssrf_blocked"


def test_bad_json_missing_content_and_payload_size_limit() -> None:
    """Verify clean 400 errors on invalid payloads and 413 on >64 KB request bodies."""
    client = backend_app.app.test_client()

    bad_json_resp = client.post(
        "/api/v1/analyze",
        data="{not-json",
        content_type="application/json",
    )
    assert bad_json_resp.status_code == 400
    assert bad_json_resp.get_json()["error"] == "invalid_json"

    missing_content_resp = client.post(
        "/api/v1/analyze",
        json={"url": "https://example.com"},
    )
    assert missing_content_resp.status_code == 400
    assert missing_content_resp.get_json()["error"] == "invalid_content"

    oversized_body = json.dumps(
        {
            "url": "https://example.com",
            "content": {"title": "A" * (70 * 1024)},
        }
    )
    large_resp = client.post(
        "/api/v1/analyze",
        data=oversized_body,
        content_type="application/json",
    )
    assert large_resp.status_code == 413
    assert large_resp.get_json()["error"] == "payload_too_large"


def test_rate_limiting_returns_429(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify exceeding RATE_LIMIT_MAX returns HTTP 429 with Retry-After header."""
    backend_app.app.config["RATE_LIMIT_MAX"] = 2
    backend_app.app.config["RATE_LIMIT_WINDOW"] = 60.0
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    monkeypatch.setattr(
        phishcore,
        "analyze",
        lambda url, sig, options=None: {
            "score": 0,
            "level": "low",
            "reasons": [],
            "unknown": [],
            "model_proba": None,
            "took_ms": 1,
        },
    )

    client = backend_app.app.test_client()
    payload = {"url": "https://example.com", "content": {}}
    assert client.post("/api/v1/analyze", json=payload).status_code == 200
    assert client.post("/api/v1/analyze", json=payload).status_code == 200

    limited = client.post("/api/v1/analyze", json=payload)
    assert limited.status_code == 429
    assert limited.get_json()["error"] == "rate_limit_exceeded"
    assert "Retry-After" in limited.headers


def test_cors_allows_extensions_and_blocks_arbitrary_origins() -> None:
    """Verify CORS allows chrome-extension/moz-extension/127.0.0.1:5000 and rejects untrusted origins."""
    client = backend_app.app.test_client()

    for allowed_origin in (
        "chrome-extension://abcdefghijklmnop",
        "moz-extension://12345678-1234-1234-1234-1234567890ab",
        "http://127.0.0.1:5000",
        "http://localhost:5000",
    ):
        resp = client.get("/health", headers={"Origin": allowed_origin})
        assert resp.headers.get("Access-Control-Allow-Origin") == allowed_origin

    blocked = client.get("/health", headers={"Origin": "https://evil.example.com"})
    assert "Access-Control-Allow-Origin" not in blocked.headers


def test_url_over_2048_chars_returns_400_and_405_returns_json() -> None:
    """Reject URLs > 2048 chars with 400 and return JSON on 405 Method Not Allowed."""
    client = backend_app.app.test_client()

    too_long_url = "https://example.com/" + ("a" * 2040)
    resp = client.post("/api/v1/analyze", json={"url": too_long_url, "content": {}})
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "invalid_url"

    bad_method = client.get("/api/v1/analyze")
    assert bad_method.status_code == 405
    method_body = bad_method.get_json()
    assert method_body["error"] == "method_not_allowed"
    assert "message" in method_body


def test_analyze_optional_debug_query_param(monkeypatch: pytest.MonkeyPatch) -> None:
    """Include debug details only when ?debug=1 is explicitly requested."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )
    client = backend_app.app.test_client()
    payload = {
        "url": "https://example.com/login",
        "content": {},
        "options": {
            "offline": True,
            "offline_facts": {
                "domain_age_days": 500,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 40,
                "tls_status": "ok",
            },
        },
    }
    normal_resp = client.post("/api/v1/analyze", json=payload)
    assert normal_resp.status_code == 200
    assert "debug" not in normal_resp.get_json()

    debug_resp = client.post("/api/v1/analyze?debug=1", json=payload)
    assert debug_resp.status_code == 200
    debug_body = debug_resp.get_json()
    assert "debug" in debug_body
    assert debug_body["debug"]["registered_domain"] == "example.com"
    assert "features" in debug_body["debug"]
    assert "indicators" in debug_body["debug"]
    assert "cache_hits" in debug_body["debug"]
