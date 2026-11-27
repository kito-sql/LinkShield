"""
Owner: Student B (Backend & Core)

What this file does:
    Automated security and API contract tests (`pytest tests/test_api_security.py`)
    for `backend/app.py` (Contract I1). Uses Flask's built-in test client to
    verify `/health`, `/api/v1/analyze`, and all security defenses.

Inputs / Outputs:
    - Inputs: Test HTTP requests with valid payloads, bad JSON, oversized bodies,
      and dangerous URLs (`file://`, `http://127.0.0.1`, `http://192.168.1.1`,
      `http://169.254.169.254`, or domains resolving to private IPs).
    - Outputs: Pass/fail checks proving `app.py` returns valid I1 JSON for safe
      requests and blocks unsafe requests with `400` / `413` BEFORE making any
      outbound RDAP/WHOIS/TLS lookup.

Important beginner rule / pitfall:
    Never test SSRF protections by attacking real external servers! Use Flask's
    `app.test_client()` and mock DNS resolution (`socket.getaddrinfo`) to prove
    that private, loopback, and link-local IPs are blocked before any socket
    connection is attempted.
"""
