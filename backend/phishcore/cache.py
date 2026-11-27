"""
Owner: Student B (Backend & Core)

What this file does:
    Provides a 24-hour local SQLite database cache for slow external lookups
    (domain age from RDAP/WHOIS and HTTPS certificate details from TLS). Saving
    results by `registered_domain` keeps live browsing fast and avoids hitting
    rate limits.

Inputs / Outputs:
    - Inputs: A `registered_domain` string (e.g., `"example.co.uk"`) and
      lookup result dictionaries to read or store with a timestamp.
    - Outputs: Cached domain/TLS facts if found and younger than 24 hours, or
      `None` when a fresh lookup is needed.

Important beginner rule / pitfall:
    Key the cache by `registered_domain` (from `url.py`, NOT the full URL path),
    keep the `.sqlite` database file out of Git (it is already in `.gitignore`),
    and never cache temporary network errors as "valid/safe" for 24 hours.
"""
