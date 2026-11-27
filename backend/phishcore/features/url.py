"""
Owner: Student B (Backend & Core)

What this file does:
    Breaks a web address (URL) into clean parts using the Public Suffix List
    (`tldextract`) and checks the 8 URL phishing clues (IP host, Punycode or
    mixed-script look-alike letters, brand in subdomain/path, `@` trap, >3
    subdomains, suspicious words, >75 chars, and high-abuse TLDs) plus HTTP.

Inputs / Outputs:
    - Inputs: A URL string (e.g., `"https://paypal.com@evil.co.uk/login"`),
      plus brand data from Student C when checking brand-in-subdomain/path.
    - Outputs: Parsed URL fields (`scheme`, `host`, `registered_domain`,
      `subdomain_depth`) and boolean flags matching Contract I6
      (`testvectors/url_features.json`) and Contract I3 indicator IDs.

Important beginner rule / pitfall:
    NEVER parse domains by doing `host.split(".")[-2:]`! That breaks on
    two-part endings like `.co.uk` or `.com.au`. Always use `tldextract` for
    `registered_domain`, parse `@` only in the authority section (not in query
    parameters), and make sure every test in `testvectors/url_features.json` (I6)
    passes in both Python and Student A's JavaScript.
"""
