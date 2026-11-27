"""
Owner: Student C (Data, Brands & Evaluation)

What this file does:
    This module checks whether a webpage address or page title/text mentions a known
    brand (like a bank or email provider) while being hosted on an unrelated domain.
    It also includes a simple similarity check to catch clever misspellings and
    look-alike brand names.

Connects with / Outputs:
    - Reads brand list from: data/brands.json
    - Called by: backend/phishcore/__init__.py (for URL brand checks and content
      brand-mismatch checks)
    - Triggers Contract I3 indicator IDs: "brand_in_subdomain_or_path" (+20) and
      "brand_mismatch_content" (+25)

Key beginner rule:
    Always compare against the page's registered domain (e.g. "paypal.com", not
    "paypal.com.evil.tk"), and write unit tests covering official domains (must NOT
    flag), unrelated sites, and deliberate typos/look-alikes (must flag).
"""
