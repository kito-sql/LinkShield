"""
Owner: Student B (Backend & Core)

What this file does:
    Marks `backend/phishcore/scoring/` as a Python package. This folder holds
    the rule-based score calculator (`rules.py`), the clue descriptions
    (`indicators.json`, Student B), and the point weights (`weights.json`,
    Student C).

Inputs / Outputs:
    - Inputs: None (used by Python when importing `phishcore.scoring.*`).
    - Outputs: None.

Important beginner rule / pitfall:
    Do not hard-code point numbers inside Python files—always load the weights
    from `weights.json` and the plain-English text from `indicators.json`
    (Contract I3).
"""
