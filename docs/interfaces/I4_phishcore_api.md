# Contract I4 — Shared `phishcore` Python API

- **Owner:** Student B (`backend/phishcore/`)
- **Freeze Gate:** End of Week 1 (M1); `offline=True` snapshot support verified in Week 3 (M3, Task B8).
- **Consumers:**
  - Live Flask server: `backend/app.py` (`POST /api/v1/analyze`)
  - Offline evaluator: `eval/run_eval.py` (imports `phishcore` directly — no HTTP calls)

## Entrypoint Signature

```python
def analyze(
    url: str,
    signals: dict | None = None,
    options: dict | None = None,
) -> dict:
    """Analyze a URL and optional DOM signals using the single shared scoring engine.

    Args:
        url: Target http/https URL string.
        signals: Contract I2 content signals dict (defaults safely if None/partial).
        options: Optional execution flags:
            - offline (bool, default False): If True, skip all live RDAP/WHOIS/TLS
              network calls and read from options["offline_facts"] instead.
            - offline_facts (dict | None, default None): Pre-recorded domain/TLS facts
              matching Contract I5 (`domain_age_days`, `whois_status`, `tls_valid`,
              `tls_age_days`, `tls_status`).
            - use_allowlist (bool, default True): Apply the <=10 popular-domain cap
              (unless `form_third_party` fires). Set False in eval to compare ON vs OFF.
            - use_ml (bool, default False): Optional ML probability computation (B9/C8).
              Never silently overrides the rule-based score/level.

    Returns:
        Contract I1-compatible dictionary:
        {
            "score": int,          # 0..100
            "level": str,          # "low" | "suspicious" | "likely_phishing"
            "reasons": list[dict], # [{"id": str, "points": int, "text": str}, ...] sorted desc by points
            "unknown": list[str],  # subset of ["whois", "tls"]
            "model_proba": float | None,
            "took_ms": int,
        }
    """
```

## Execution & Invariants

1. **Single Scoring Authority:**
   - `phishcore.analyze()` integrates:
     - URL checks (`features/url.py`, owned by B)
     - Brand checks (`features/brand.py`, owned by C)
     - Content signal rules (`features/content.py`, owned by A — B calls A's functions rather than duplicating content logic)
     - Domain age (`features/whois_age.py`, owned by B) & TLS check (`features/tls_check.py`, owned by B), run **in parallel** in live mode with a short timeout (~3s) and a **24-hour SQLite cache keyed by registered domain**.
     - Scoring engine (`scoring/rules.py`, owned by **Student C** using I3 `scoring/indicators.json` + `scoring/weights.json` + `data/allowlist.txt`, verified by `tests/test_scoring.py`).
2. **Offline Snapshot Mode (`options["offline"] = True`):**
   - Makes **zero** outbound network requests (no DNS/RDAP/WHOIS/TLS).
   - Evaluates the exact same URL, brand, content, and scoring logic using `options["offline_facts"]`.
   - Missing or `null` snapshot facts must map honestly to `unknown` (never treated as safe).
3. **Fail-Honest `unknown` Handling:**
   - If RDAP/WHOIS fails, times out, or is redacted → append `"whois"` to `unknown` (and trigger `whois_unavailable_or_redacted` if configured).
   - If TLS lookup fails or times out on an `https://` URL → append `"tls"` to `unknown` (do not mark TLS as valid/safe).
4. **Optional ML Separation (`use_ml`):**
   - When `use_ml=False` (default), `model_proba` is `None` (`null` in JSON) and rule-based output is strictly unchanged.
   - When `use_ml=True` and a model artifact is present, `model_proba` returns a float in `[0.0, 1.0]` as an auxiliary field without replacing `score` or `level`.
