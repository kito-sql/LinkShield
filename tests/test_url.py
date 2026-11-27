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
