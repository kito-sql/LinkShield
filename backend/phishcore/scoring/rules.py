"""
Owner: Student C (Scoring, Data & Evaluation)

What this file does:
    Combines all triggered phishing clues into a single clear risk score from
    0 to 100 and builds the plain-English explanation list (`reasons[]`). It
    reads clue descriptions from `indicators.json`, point weights from
    `weights.json`, and trusted popular domains from `data/allowlist.txt`, then
    returns the scored result to Student B's `phishcore/__init__.py`.

Inputs / Outputs:
    - Inputs: Triggered indicator IDs from URL, domain, TLS, brand, and content
      checks, plus `registered_domain` and `options["use_allowlist"]` (Contract I4).
    - Outputs: Final `score` (0-100), `level` ("low" 0-29, "suspicious" 30-59,
      "likely_phishing" 60-100), and `reasons` sorted highest-points first,
      returned to Student B's `phishcore/__init__.py`.

Important beginner rule / pitfall:
    Follow Contract I3's exact math order: (1) sum `weights[id]`, (2) add
    `+15` `combo_bonus` if `has_password_field` AND (`domain_age_lt_30d` OR
    `brand_mismatch_content`), (3) if `use_allowlist` is True and the domain
    is on `data/allowlist.txt` AND `form_third_party` did NOT trigger, cap at
    `<= 10`, (4) cap final score at `100`. Keep scoring centralized here—never
    hard-code weights in Python!
"""
