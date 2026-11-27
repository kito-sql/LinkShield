# LinkShield Frozen Interfaces (`I1`–`I6`)

> **Source of truth:** `Phishing_Detector_Refined_Architecture_and_Student_Plan.pdf` (Section 4, p. 6; Sections 5–7, pp. 7–18; Section 12, p. 23).

Interfaces (contracts) define the exact data shapes exchanged across the browser extension (**Student A**), the Flask backend / `phishcore` engine (**Student B**), and the dataset / brand / evaluation pipeline (**Student C**). Agreeing on these contracts before coding prevents integration mismatches.

## Interface Catalogue

| ID | Contract | Owner | Artifact | Freeze Gate | Verification |
| --- | --- | --- | --- | --- | --- |
| **I1** | Flask API Request & Response (`POST /api/v1/analyze`) | Student B | [`I1_analyze_api.json`](./I1_analyze_api.json) | End of Week 1 (M1) | `tests/test_api_contract.py` / `tests/test_api_security.py` |
| **I2** | Extension DOM Content Signals | Student A | [`I2_content_signals.json`](./I2_content_signals.json) | End of Week 1 (M1) | `tests/test_content.py` + `content.js` on >=20 sites |
| **I3** | Indicator Catalogue & Tunable Weights | Student C (`scoring/indicators.json`, `scoring/weights.json`, `scoring/rules.py`) | [`I3_indicators_weights.md`](./I3_indicators_weights.md) | IDs Week 1 (M1); Weights tuned Week 3 (M3, dev set only) | `tests/test_scoring.py` (Student C) |
| **I4** | Shared `phishcore.analyze()` Python API | Student B (`phishcore/__init__.py` orchestrator) | [`I4_phishcore_api.md`](./I4_phishcore_api.md) | End of Week 1 (M1); offline mode Week 3 (M3) | `tests/test_scoring.py` (Student C) + `eval/run_eval.py` (Student C) |
| **I5** | Labelled Dataset & Snapshot Record | Student C | [`I5_dataset_record.json`](./I5_dataset_record.json) | End of Week 1 (M1); 70/30 split frozen Week 2 (M2) | `eval/collect.py` + schema check |
| **I6** | Shared URL Test Vectors (`>= 40` URLs) | Student B | [`I6_testvectors_spec.md`](./I6_testvectors_spec.md) | Mid-Week 2 (M2) | Both `pytest` (`tests/test_url.py`) and `node --test` (`tests/test_url_js.mjs`) |

## Shared Scoring & Semantic Rules

1. **Single Scoring Authority:** `backend/phishcore` is the sole authoritative scoring engine. Both the live Flask API (`POST /api/v1/analyze`) and the offline evaluation runner (`eval/run_eval.py`) call `phishcore.analyze()` directly. `extension/lib/urlFeatures.js` only provides a quick local preview and must never override or diverge from `phishcore`.
2. **Risk Level Enum (`level`):**
   - `0–29` → `"low"`
   - `30–59` → `"suspicious"`
   - `60–100` → `"likely_phishing"`
3. **Combination Bonus & Caps:**
   - **Combo Bonus (`+15`):** Applied if `has_password_field` is `true` **AND** (`domain_age_lt_30d` OR `brand_mismatch_content` is `true`).
   - **Popular Allowlist Cap (`<= 10`):** If `registered_domain` is on `data/allowlist.txt` **AND** `form_third_party` did not fire (and allowlist is enabled), cap final `score` at `10`.
   - **Hard Cap (`100`):** `score = min(score, 100)`.
4. **Fail-Honest `unknown` Semantics:** Timed-out, unreachable, or redacted WHOIS/RDAP or TLS checks are **never** treated as safe. They are recorded in `unknown` (e.g., `["whois"]`, `["tls"]`, or `["whois", "tls"]`).

## Rules for Freezing & Changing Interfaces

- **Week 1 Freeze (`I1`–`I5`):** Example files are committed by the end of Week 1 (Milestone M1).
- **Mid-Week 2 Completion (`I6`):** `testvectors/url_features.json` (`>= 40` URLs) is completed by mid-Week 2 once the initial URL feature list is settled.
- **No Casual Renames:** Once frozen, do not rename fields, enum strings, or indicator IDs casually.
- **Change Proposal Process:** Any proposed interface change must be logged as a new ADR entry in [`../decisions.md`](../decisions.md), explain why the change is needed, and receive agreement from every affected student before merging.
- **Shape Tests Required:** Every interface must have at least one automated test verifying its structure/schema.
