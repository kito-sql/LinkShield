# LinkShield Architecture Decision Records (ADR)

This document records the core architectural decisions for **LinkShield** and serves as the change-control log for frozen interfaces (`I1`–`I6`).

> **Change Rule (`Phishing_Detector_Refined_Architecture_and_Student_Plan.pdf`, p. 23):**
> When an interface or shared rule needs to change after freeze, add a new ADR entry below explaining *why*, list affected files/interfaces, and get agreement from every student who consumes it before merging.

---

## ADR Template

```markdown
## ADR-XXX: <Short Imperative Title>

- **Status:** Proposed | Accepted | Superseded by ADR-YYY
- **Date:** YYYY-MM-DD
- **Owner / Proposer:** Student A / B / C / Team
- **Affected Files / Interfaces:** e.g. `docs/interfaces/I1_analyze_api.json`, `backend/phishcore/`

### Context
What problem, constraint, or edge case prompted this decision?

### Decision
What exact rule, schema, or architecture choice was agreed?

### Alternatives Considered
What else was considered and why was it rejected?

### Consequences
What becomes easier, what constraints apply, and which tests verify compliance?
```

---

## Initial Frozen Decisions

## ADR-001: Single Scoring Authority in `phishcore`

- **Status:** Accepted (Frozen)
- **Date:** 2026-11-27
- **Owner / Proposer:** Team (Architecture Plan pp. 2–3, 8, 13)
- **Affected Files / Interfaces:** `backend/phishcore/`, `backend/app.py`, `eval/run_eval.py`, `extension/lib/urlFeatures.js`, [`docs/interfaces/I4_phishcore_api.md`](./interfaces/I4_phishcore_api.md)

### Context
In a three-student project, it is easy for the extension (`background.js`), the Flask API (`app.py`), and the offline evaluator (`eval/run_eval.py`) to drift into three slightly different scoring formulas.

### Decision
`backend/phishcore` (`analyze(url, signals, options)`) is the **single scoring authority**. Both the live Flask endpoint (`POST /api/v1/analyze`) and `eval/run_eval.py` call `phishcore.analyze()` directly. `extension/lib/urlFeatures.js` only mirrors basic URL checks (validated against `I6`) for quick local hints while the backend request is in flight or offline, and must **never** implement a separate scoring formula.

### Consequences
Live extension detections and offline evaluation metrics measure the exact same detector. Student A owns `backend/phishcore/features/content.py`, Student C owns `backend/phishcore/features/brand.py` and `weights.json`, and Student B integrates them inside `phishcore`.

---

## ADR-002: Frozen Interfaces `I1`–`I6` & Change-Control Protocol

- **Status:** Accepted (Frozen)
- **Date:** 2026-11-27
- **Owner / Proposer:** Team (Architecture Plan p. 6, p. 19)
- **Affected Files / Interfaces:** `docs/interfaces/`, `testvectors/url_features.json`

### Context
Students A, B, and C develop browser, backend, and dataset/evaluation components in parallel over four weeks.

### Decision
Contracts `I1`–`I5` are frozen by the end of Week 1 (Milestone M1) with canonical examples in `docs/interfaces/`. Contract `I6` (`testvectors/url_features.json`, `>= 40` URLs) is frozen by mid-Week 2 (Milestone M2). Risk level strings are fixed to `"low"` (`0–29`), `"suspicious"` (`30–59`), and `"likely_phishing"` (`60–100`). Every interface must be guarded by at least one automated shape/parity test.

### Consequences
No developer may rename JSON keys, indicator IDs, or function arguments unilaterally; any change requires an accepted ADR here.

---

## ADR-003: Popular Allowlist Cap (`<= 10`) & Mandatory ON/OFF Reporting

- **Status:** Accepted (Frozen)
- **Date:** 2026-11-27
- **Owner / Proposer:** Team (Architecture Plan p. 5, p. 17, p. 21)
- **Affected Files / Interfaces:** `backend/phishcore/scoring/rules.py`, `data/allowlist.txt`, `eval/run_eval.py`, [`docs/interfaces/I3_indicators_weights.md`](./interfaces/I3_indicators_weights.md)

### Context
Legitimate high-traffic login pages (banks, email, universities) often have password fields, long URLs, or newly renewed TLS certs. At the same time, evaluating false positives solely against a Tranco allowlist can artificially inflate accuracy.

### Decision
When `use_allowlist=True` and the page's `registered_domain` is in `data/allowlist.txt`, the final score is capped at `10` **unless** `form_third_party` triggers (password/form submitting to a different registered domain). Additionally, `eval/run_eval.py` **must** support toggling `use_allowlist` and report metrics **both with allowlist ON and allowlist OFF**.

### Consequences
Reduces false positives on benign logins while still catching third-party credential exfiltration, and prevents misleadingly optimistic FPR claims in the final report.

---

## ADR-004: Fail-Honest `unknown` Semantics, Security Boundaries & Safe Demo Replay

- **Status:** Accepted (Frozen)
- **Date:** 2026-11-27
- **Owner / Proposer:** Team (Architecture Plan pp. 12–13, 20, 22)
- **Affected Files / Interfaces:** `backend/app.py`, `backend/phishcore/features/whois_age.py`, `backend/phishcore/features/tls_check.py`, `extension/content.js`, `extension/background.js`, `extension/popup/`

### Context
Network lookups (RDAP/WHOIS/TLS) often time out or return GDPR-redacted responses; live phishing pages frequently go offline or are unsafe to open during a live class demo; and accepting arbitrary URLs on a local Flask API introduces SSRF risk.

### Decision
1. **Fail-honest uncertainty:** Failed/timed-out RDAP, WHOIS, or TLS checks are never treated as proof of safety; they append `"whois"` / `"tls"` to `unknown[]`, and an unreachable Flask API displays an explicit `OFF` / unverified state in the popup.
2. **API SSRF & CORS guard:** `POST /api/v1/analyze` accepts only `http://` and `https://` URLs, rejects private/loopback/link-local IPs before outbound lookups, enforces payload size limits, and restricts CORS to extension origins.
3. **Privacy invariant:** `content.js` only extracts Contract `I2` structural signals and never reads `input.value` or browsing history.
4. **Replay demo mode:** Live defenses (*soutenance*) must never visit live malicious pages; the extension includes a Replay/Demo mode backed by saved safe fixtures alongside legitimate live examples.

### Consequences
Prevents silent false negatives on network failures, protects teammates' machines, and guarantees a reliable live demonstration.

---

## ADR-005: Two-Part UI Strategy — MV3 Popup + Flask-Served `/dashboard` Console

- **Status:** Accepted (Frozen)
- **Date:** 2026-11-27
- **Owner / Proposer:** Team (Time-Boxed Delivery Strategy)
- **Affected Files / Interfaces:** `extension/popup/`, `backend/app.py`, `backend/templates/`

### Context
Setting up React, Vite, TypeScript, and a separate frontend build pipeline would consume critical days of a four-week beginner project without improving detection quality.

### Decision
Use a lean **two-part vanilla HTML/CSS/JS UI**:
1. **MV3 Extension Badge & Popup (`extension/popup/`):** Risk level in words, numeric `0–100` score, symbol + color badge, Top-3 reasons first, collapsed Details accordion, explicit `unknown` / `offline` states, and Replay Demo Mode.
2. **Flask-Served Monitoring Console (`GET /dashboard` via `backend/templates/`):** Single-page telemetry view served directly by Flask showing recent scans, `took_ms` latency, SQLite cache hit rate, `unknown` tracker, 19-indicator breakdown, safe fixture sandbox, and `eval/results/` metrics/plots.

Full-page blocking interstitials remain strictly optional (`Drop-If-Rushed`) until core rule-based evaluation is complete.

### Consequences
Zero frontend bundler overhead, immediate visibility into backend telemetry and evaluation results during development and the defense.

---

## ADR-006: Target Environment — Windows Local Tooling, Edge MV3 Primary, Isolated Git Repo

- **Status:** Accepted (Frozen)
- **Date:** 2026-11-27
- **Owner / Proposer:** Team (Local Environment Audit)
- **Affected Files / Interfaces:** `extension/manifest.json`, `.gitignore`, `README.md`

### Context
Local environment checks confirmed Python 3.14 (`uv`), Node 24, Microsoft Edge (`msedge.exe`), and Firefox are installed on Windows, while `chrome.exe` is not installed locally. Additionally, `C:\Users\kito\.git` exists at the home directory root.

### Decision
1. Target **Microsoft Edge (Chromium MV3)** as the primary browser for loading and testing `extension/` (compatible with Chrome MV3); treat Firefox packaging as optional if time allows.
2. Manage Python dependencies in a local `.venv` via `uv` (`requirements.txt`), run Python tests with `pytest`, and run JS `I6` vector tests with `node --test`.
3. Never run Git commands from `C:\Users\kito`; always scope Git operations inside `C:\Users\kito\Desktop\LinkShield` (using `git -C C:\Users\kito\Desktop\LinkShield ...`) and use task branches (`feat/student-a-...`, etc.) rather than committing directly to `main`.

### Consequences
Every teammate can run and verify both Python and JS checks natively on Windows without extra browser installs or accidental home-directory Git pollution.

---

## ADR-007: Rebalance Student B and Student C Workload (`B6` → `C2b`)

- **Status:** Accepted (Frozen)
- **Date:** 2026-11-27
- **Owner / Proposer:** Team (Workload Rebalance)
- **Affected Files / Interfaces:** `backend/phishcore/scoring/__init__.py`, `backend/phishcore/scoring/rules.py`, `backend/phishcore/scoring/indicators.json`, `backend/phishcore/scoring/weights.json`, `tests/test_scoring.py`, `data/allowlist.txt`, [`docs/interfaces/I3_indicators_weights.md`](./interfaces/I3_indicators_weights.md), [`docs/interfaces/I4_phishcore_api.md`](./interfaces/I4_phishcore_api.md)

### Context
In the initial task split, Student B owned the Flask API, `phishcore` orchestrator, URL features, RDAP/WHOIS age, TLS check, SQLite cache, `I6` test vectors, API security, offline mode, *and* the scoring engine (`B6`), creating an uneven workload while Student C already owned `weights.json`, `data/allowlist.txt`, tuning, and evaluation.

### Decision
Student A's workload stays completely unchanged. Consolidate `backend/phishcore/scoring/` (`__init__.py`, `rules.py`, `indicators.json`, `weights.json`) and `tests/test_scoring.py` (reassigned from `B6` to `C2b`) under **Student C**, while **Student B** keeps `backend/phishcore/__init__.py` (`I4` orchestrator), `backend/app.py`, `/dashboard`, `cache.py`, `url.py`, `whois_age.py`, `tls_check.py`, `testvectors/url_features.json`, and `tests/test_{url,whois_tls,api_security}.py`.

### Consequences
Student B and Student C have balanced `11` / `11` substantive file workloads. Student C owns the entire indicator catalogue, scoring rules, `data/allowlist.txt`, weight tuning, and evaluation loop end-to-end without waiting on Student B, while Student B integrates Student A's `content.py` and Student C's `brand.py` and `scoring/rules.py` inside `phishcore/__init__.py`.
