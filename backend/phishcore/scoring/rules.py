"""
Owner: Student B (Backend & Core)

What this file does:
    Combines all triggered phishing clues into a single clear risk score from
    0 to 100 and builds the plain-English explanation list (`reasons[]`). It
    reads clue text from `indicators.json` (Student B) and point weights from
    `weights.json` (Student C) per Contract I3.

Inputs / Outputs:
    - Inputs: Triggered indicator IDs from URL, domain, TLS, brand, and content
      checks, plus `registered_domain` and `options["use_allowlist"]` (Contract I4).
    - Outputs: Final `score` (0-100), `level` ("low" 0-29, "suspicious" 30-59,
      "likely_phishing" 60-100), and `reasons` sorted highest-points first.

Important beginner rule / pitfall:
    Follow Contract I3's exact math order: (1) sum `weights[id]`, (2) add
    `+15` `combo_bonus` if `has_password_field` AND (`domain_age_lt_30d` OR
    `brand_mismatch_content`), (3) if `use_allowlist` is True and the domain
    is on `data/allowlist.txt` AND `form_third_party` did NOT trigger, cap at
    `<= 10`, (4) cap final score at `100`. Keep `phishcore` as the one true
    scorer—never hard-code weights in Python!
"""
