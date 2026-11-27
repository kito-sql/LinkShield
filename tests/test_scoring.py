"""
Owner: Student C (Scoring, Data & Evaluation)

What this file does:
    Automated tests (`pytest tests/test_scoring.py`) for `scoring/rules.py` and
    Student B's `phishcore.analyze()` orchestrator (Contracts I3 and I4). Verifies
    score addition, the `+15` combo bonus, the `<= 10` popular-domain allowlist
    cap (`data/allowlist.txt`), risk-level cutoffs (`0-29`, `30-59`, `60-100`),
    and `offline=True` mode.

Inputs / Outputs:
    - Inputs: Synthetic indicator sets, `data/allowlist.txt` cases, and
      Contract I4 `options` (`offline=True`, `use_allowlist=True/False`).
    - Outputs: Deterministic pass/fail assertions in `pytest`.

Important beginner rule / pitfall:
    Always test edge cases: (1) allowlist cap MUST NOT protect a popular domain
    when `form_third_party` triggers, (2) `score` must cap at 100, (3) `reasons`
    must be sorted descending by points, and (4) `offline=True` must make zero
    network calls and still report missing snapshot facts as `unknown`.
"""
