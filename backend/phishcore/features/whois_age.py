"""
Owner: Student B (Backend & Core)

What this file does:
    Checks how many days ago a domain name was first registered, because brand-new
    domains (< 30 days old) are heavily used in phishing attacks. It tries RDAP
    first (a modern JSON registration lookup over HTTPS) and falls back to
    classic WHOIS (`python-whois`), with a short 3-second timeout.

Inputs / Outputs:
    - Inputs: A public `registered_domain` string (e.g., `"example.com"`), or
      saved `offline_facts` when `options["offline"]` is `True` (Contract I4).
    - Outputs: Domain age in days and triggered Contract I3 indicators
      (`domain_age_lt_30d`, `domain_age_30_180d`, or
      `whois_unavailable_or_redacted` plus `"whois"` in `unknown[]`).

Important beginner rule / pitfall:
    NEVER treat a failed, timed-out, or privacy-redacted lookup as "safe" or old!
    If you cannot read the creation date, return `"whois"` in `unknown[]` and
    trigger `whois_unavailable_or_redacted`. Always enforce the ~3s timeout, run
    in parallel with `tls_check.py`, and skip all network calls in `offline=True`.
"""
