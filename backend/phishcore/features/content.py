"""
Owner: Student A (Browser Extension & Page Signals)

What this file does:
    This Python module turns the raw webpage clues collected by extension/content.js
    (Contract I2) into clean detection indicators for the backend scoring engine.
    For example, it checks whether a password field is present, whether a form sends
    data to a different domain, whether there are hidden iframes, and whether more
    than half of the page's links go to outside websites.

Connects with / Outputs:
    - Input: Contract I2 signals dictionary from extension/content.js (and page domain)
    - Called by: backend/phishcore/__init__.py (owned by Student B)
    - Output: Triggered indicator IDs from Contract I3 (e.g., "has_password_field",
      "form_third_party", "hidden_iframe_or_trick", "offdomain_links_gt_50pct")
    - Tested by: tests/test_content.py

Key beginner rule:
    Only return official indicator IDs listed in docs/interfaces/I3_indicators_weights.md
    (do not invent new ID names here). Safely handle missing or unexpected values in
    the signals dictionary so malformed input never crashes the backend.
"""
