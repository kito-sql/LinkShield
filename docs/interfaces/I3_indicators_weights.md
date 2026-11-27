# Contract I3 — Indicator Catalogue & Tunable Weights

- **Owner:**
  - **Student C** owns `backend/phishcore/scoring/indicators.json` (stable indicator IDs, groups, and plain-English user-facing explanations), `backend/phishcore/scoring/weights.json` (tunable point values, combo bonus, allowlist cap, and thresholds), `backend/phishcore/scoring/rules.py` (scoring engine, task `C2b`, per [ADR-007](../decisions.md)), and `tests/test_scoring.py`.
  - **Student B** integrates Student C's `scoring/rules.py` inside `backend/phishcore/__init__.py` (Contract I4 orchestrator).
- **Freeze Rules:**
  - Indicator IDs are frozen at **End of Week 1 (M1)**.
  - Starting weights below come from PDF pp. 4–5 and are tuned **only on the 70% development set** in Week 3 (M3) with every change recorded in a tuning log.

## 19 Starting Indicators

| Group | Indicator ID | Starting Points | Condition / Trigger | Plain-English User Explanation (`indicators.json`) |
| --- | --- | ---: | --- | --- |
| **URL (8)** | `ip_host` | 25 | Host is an IPv4 or IPv6 literal instead of a domain name | The website address uses a raw IP number instead of a normal domain name. |
| **URL (8)** | `punycode_mixed_script` | 20 | Punycode (`xn--`) label or mixed-script Unicode look-alike characters | The domain contains encoded or look-alike characters that can imitate another site. |
| **URL (8)** | `brand_in_subdomain_or_path` | 20 | Known brand appears in subdomain or path, not the registered domain | The address mentions a known brand outside its official registered domain. |
| **URL (8)** | `at_symbol_in_url` | 10 | `@` userinfo symbol appears in the URL authority | The address uses an '@' symbol, which can hide the true destination host. |
| **URL (8)** | `deep_subdomains_gt3` | 8 | More than 3 subdomain levels to the left of the registered domain | The address uses an unusually deep chain of subdomains. |
| **URL (8)** | `suspicious_keywords` | 5 | Suspicious lure words (`login`, `verify`, `update`, etc.) in host or path | The address includes common phishing keywords like login, verify, or update. |
| **URL (8)** | `url_length_gt75` | 5 | Total URL length > 75 characters | The address is unusually long, which is a weak warning sign. |
| **URL (8)** | `suspicious_tld` | 5 | TLD appears on the project's maintained high-abuse TLD list | The domain ending appears on the project's high-abuse TLD list. |
| **Transport (1)** | `http_no_https` | 10 | Page uses unencrypted `http://` instead of `https://` | The connection is not encrypted with HTTPS. |
| **Domain (3)** | `domain_age_lt_30d` | 25 | Domain registered less than 30 days ago (RDAP/WHOIS) | This domain was registered very recently (under 30 days ago). |
| **Domain (3)** | `domain_age_30_180d` | 10 | Domain registered 30–180 days ago (RDAP/WHOIS) | This domain is relatively new (30 to 180 days old). |
| **Domain (3)** | `whois_unavailable_or_redacted` | 5 | WHOIS/RDAP lookup failed, timed out, or was redacted (`"whois"` added to `unknown`) | Domain registration age could not be verified (weak clue, marked unknown). |
| **Certificate (2)** | `tls_invalid_or_mismatch` | 15 | Port 443 TLS check found missing, expired, self-signed, or hostname-mismatched cert | The HTTPS certificate check failed or did not match this domain. |
| **Certificate (2)** | `tls_cert_lt_14d` | 5 | TLS certificate issued less than 14 days ago | The security certificate was issued very recently (under 14 days ago). |
| **Content (5)** | `has_password_field` | 10 | Page contains a password input field (`I2.has_password_field == true`) | The page asks for a password (normal on real logins, risky when combined with other clues). |
| **Content (5)** | `form_third_party` | 25 | Form `action` submits to a different registered domain (`I2.form_action_domains`) | A form submits your entered data to a different website domain. |
| **Content (5)** | `brand_mismatch_content` | 25 | Page text/title/logo imitates a brand while hosted on another registered domain | The page content imitates a known brand while hosted on an unrelated domain. |
| **Content (5)** | `hidden_iframe_or_trick` | 5 | Hidden iframe (`I2.hidden_iframes > 0`) or suspicious DOM trick | The page contains hidden frames or structural tricks worth inspecting. |
| **Content (5)** | `offdomain_links_gt_50pct` | 5 | More than 50% of page links point to other domains (`I2.offdomain_link_ratio > 0.50`) | Most links on this page lead away to external domains. |

## Combination Bonus, Caps, and Risk Thresholds

1. **Sum:** Add `weights[id]` for every triggered indicator.
2. **Combination Bonus (`combo_bonus: +15`):**
   - Triggered when `has_password_field` is true **AND** (`domain_age_lt_30d` is true **OR** `brand_mismatch_content` is true).
   - Included in `reasons[]` with `id: "combo_bonus"` and `points: 15`.
3. **Popular Allowlist Cap (`allowlist_cap: 10`):**
   - If `use_allowlist` is enabled, the page's `registered_domain` appears in `data/allowlist.txt`, **AND** `form_third_party` did **not** trigger, cap the score at `10` (`score = min(score, 10)`).
   - Because compromised popular domains or third-party form exfiltration can still happen, `eval/run_eval.py` **must** report results both with allowlist ON and allowlist OFF.
4. **Hard Cap (`max_score: 100`):** `score = min(score, 100)`.
5. **Risk Levels:**
   - `0–29` → `"low"`
   - `30–59` → `"suspicious"`
   - `60–100` → `"likely_phishing"`
6. **Reason Ordering:** Sort `reasons[]` descending by `points` so the popup displays the top 3 contributing clues first.

## Expected JSON Formats

### `backend/phishcore/scoring/indicators.json` (excerpt)

```json
{
  "ip_host": {
    "group": "url",
    "label": "Raw IP address host",
    "text": "The website address uses a raw IP number instead of a normal domain name."
  },
  "form_third_party": {
    "group": "content",
    "label": "Third-party form destination",
    "text": "A form submits your entered data to a different website domain."
  }
}
```

### `backend/phishcore/scoring/weights.json`

```json
{
  "indicators": {
    "ip_host": 25,
    "punycode_mixed_script": 20,
    "brand_in_subdomain_or_path": 20,
    "at_symbol_in_url": 10,
    "deep_subdomains_gt3": 8,
    "suspicious_keywords": 5,
    "url_length_gt75": 5,
    "suspicious_tld": 5,
    "http_no_https": 10,
    "domain_age_lt_30d": 25,
    "domain_age_30_180d": 10,
    "whois_unavailable_or_redacted": 5,
    "tls_invalid_or_mismatch": 15,
    "tls_cert_lt_14d": 5,
    "has_password_field": 10,
    "form_third_party": 25,
    "brand_mismatch_content": 25,
    "hidden_iframe_or_trick": 5,
    "offdomain_links_gt_50pct": 5
  },
  "combo_bonus": 15,
  "allowlist_cap": 10,
  "max_score": 100,
  "thresholds": {
    "suspicious": 30,
    "likely_phishing": 60
  }
}
```
