# Contract I6 — Shared URL Test Vectors (`testvectors/url_features.json`)

- **Owner:** Student B
- **Consumers:**
  - Python unit tests: `tests/test_url.py` (`pytest`, testing `backend/phishcore/features/url.py`)
  - JavaScript unit tests: `tests/test_url_js.mjs` (`node --test`, testing `extension/lib/urlFeatures.js`)
- **Freeze Gate:** Mid-Week 2 (M2) with **at least 40 test vectors** (`>= 40` URLs).

## Purpose

Ensure Python (`phishcore/features/url.py`) and JavaScript (`extension/lib/urlFeatures.js`) parse URLs identically on normal addresses and tricky edge cases—without falling into naive `.split('.')` bugs on `.co.uk`, IPv6, `@` userinfo traps, or Punycode.

## Vector File Schema (`testvectors/url_features.json`)

Top-level JSON array of objects (`>= 40` entries):

```json
[
  {
    "id": "at_userinfo_trap_01",
    "description": "Userinfo @ symbol hides real host evil-verify.tk behind paypal.com",
    "url": "https://www.paypal.com@evil-verify.tk/signin",
    "expected": {
      "scheme": "https",
      "host": "evil-verify.tk",
      "registered_domain": "evil-verify.tk",
      "is_ip": false,
      "has_at_symbol": true,
      "has_punycode_or_mixed_script": false,
      "subdomain_depth": 0,
      "deep_subdomains_gt3": false,
      "suspicious_keywords": false,
      "url_length_gt75": false,
      "suspicious_tld": true,
      "http_no_https": false
    }
  },
  {
    "id": "co_uk_deep_subdomain_02",
    "description": "Multi-part public suffix (.co.uk) with >3 subdomain levels",
    "url": "https://login.secure.portal.mail.example.co.uk/auth/update",
    "expected": {
      "scheme": "https",
      "host": "login.secure.portal.mail.example.co.uk",
      "registered_domain": "example.co.uk",
      "is_ip": false,
      "has_at_symbol": false,
      "has_punycode_or_mixed_script": false,
      "subdomain_depth": 4,
      "deep_subdomains_gt3": true,
      "suspicious_keywords": true,
      "url_length_gt75": false,
      "suspicious_tld": false,
      "http_no_https": false
    }
  }
]
```

## Required Edge-Case Coverage (`>= 40` Vectors)

| Category | Minimum Cases | Examples to Cover |
| --- | --- | --- |
| Normal legitimate URLs | 6+ | Apex domain, `www.` prefix, deep legitimate paths, query parameters, non-default ports (`:8443`) |
| Multi-part public suffixes | 5+ | `.co.uk`, `.com.au`, `.org.uk`, `.ac.uk` verifying `registered_domain` is not truncated to `.uk` |
| IP address hosts | 4+ | IPv4 (`http://192.0.2.10/login`), IPv4 with port, IPv6 literal (`http://[2001:db8::1]/signin`) |
| Punycode & mixed-script | 5+ | `xn--pple-43d.com`, Cyrillic/Latin mixed scripts, legitimate internationalized domains |
| `@` userinfo deception | 4+ | `https://paypal.com@evil.test/`, `@` in query string (must NOT trigger authority `@` trap if after path/query!) |
| Subdomain depth (`> 3`) | 4+ | Exactly 3 subdomains (`false`), 4 subdomains (`true`), `.co.uk` with 3 vs 4 subdomains |
| Suspicious keywords & length (`> 75`) | 6+ | `login`, `verify`, `update`, boundary lengths (`75` chars = `false`, `76` chars = `true`) |
| Suspicious TLDs & HTTP transport | 6+ | `.tk`, `.xyz`, `.top`, `http://` vs `https://` |

## Parity Rule

Every vector in `testvectors/url_features.json` must pass in **both**:
1. `pytest tests/test_url.py`
2. `node --test tests/test_url_js.mjs`

If an expected value or URL feature rule changes, update `testvectors/url_features.json` and log the decision in [`../decisions.md`](../decisions.md) so Python and JS stay in lockstep.
