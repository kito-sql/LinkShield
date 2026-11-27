"""
Owner: Student B (Backend & Core)

What this file does:
    Marks `backend/phishcore/features/` as a Python package. This folder holds
    all the individual clue-checkers ("feature extractors"): `url.py` (Student B),
    `whois_age.py` (Student B), `tls_check.py` (Student B), `content.py`
    (Student A), and `brand.py` (Student C).

Inputs / Outputs:
    - Inputs: None (used by Python when importing `phishcore.features.*`).
    - Outputs: None.

Important beginner rule / pitfall:
    Respect file ownership inside this folder: edit only your own feature files
    (`url.py`, `whois_age.py`, `tls_check.py`) and import `content.py` (Student A)
    and `brand.py` (Student C) from `phishcore/__init__.py` without duplicating
    their logic.
"""
