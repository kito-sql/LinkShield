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
