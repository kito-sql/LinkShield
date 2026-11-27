"""
Owner: Student B (Backend & Core)

What this file does:
    This is the main coordinator of LinkShield's shared analysis library
    (`phishcore`), implementing Contract I4 (`analyze(url, signals, options)`).
    It brings together Student B's URL, domain age, and HTTPS certificate
    checks, Student A's page content rules (`features/content.py`), and
    Student C's brand checks (`features/brand.py`) and scoring engine
    (`scoring/rules.py`).

Inputs / Outputs:
    - Inputs: A target `url` string, optional page `signals` from the browser
      (Contract I2), and optional `options` (such as `offline=True` for saved
      snapshot tests or `use_allowlist=True/False`).
    - Outputs: A Contract I1 dictionary containing `score` (0-100), `level`
      ("low", "suspicious", or "likely_phishing"), sorted `reasons`, `unknown`
      (checks that failed or timed out), `model_proba`, and `took_ms`.

Important beginner rule / pitfall:
    Keep `phishcore` as the ONE TRUE SCORER! Both the live Flask server
    (`backend/app.py`) and Student C's offline evaluator (`eval/run_eval.py`)
    must call `phishcore.analyze()` so live protection and offline test scores
    never drift apart. Also, in `offline=True` mode, make zero network calls.
"""
