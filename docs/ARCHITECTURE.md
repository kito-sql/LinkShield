# LinkShield — System Architecture

> Extracted from `Phishing_Detector_Refined_Architecture_and_Student_Plan.pdf` (pp. 1–25) and `Sujet-1-Cybersécurité-Détecteur-de-pages-de-phishing.pdf` (pp. 1–2). Read this document together before writing application code.

---

## 1. Architectural Principles

1. **Clear Browser vs. Backend Split:** The browser extension gathers only DOM signals that require access to the live rendered page (`I2`). Python handles URL parsing, domain registration lookups (RDAP/WHOIS), TLS certificate inspection, brand matching, and scoring.
2. **Single Scoring Authority (`phishcore`):** All indicator evaluation and score aggregation live in one shared Python library (`backend/phishcore/`). Both the live Flask API and the offline evaluation script (`eval/run_eval.py`) import `phishcore.analyze()` directly so live behavior and offline benchmarks can never drift apart.
3. **Quick Local Hints Without Competing Scores:** `extension/lib/urlFeatures.js` mirrors basic URL checks (verified against `I6`) solely to give instant visual feedback while the backend responds, or limited warning if offline. JavaScript must **never** tune or override the backend score.
4. **Fail-Honest Uncertainty (`unknown` ≠ `safe`):** Network timeouts, GDPR-redacted registration dates, or unreachable Flask APIs must explicitly report `unknown` or `offline` — never green/low-risk.

---

## 2. End-to-End Architecture & Data Flow

### Mermaid Diagram

```mermaid
flowchart LR
    subgraph Browser["Browser (Edge / Chrome MV3 — Student A)"]
        Page["Visited Webpage DOM"]
        CS["extension/content.js<br/>Extracts Contract I2<br/>(zero .value / history reads)"]
        BG["extension/background.js<br/>Navigation listener, local URL hints,<br/>tab cache, 4s fetch timeout, badge"]
        URLJS["extension/lib/urlFeatures.js<br/>Quick URL checks (I6 parity)"]
        POP["extension/popup/<br/>Risk words, score/100, Top 3 reasons,<br/>Details, Offline/Unknown, Replay Mode"]

        Page -->|"DOM inspection"| CS
        CS -->|"I2 JSON"| BG
        URLJS --> BG
        BG <-->|"Tab state / Replay fixtures"| POP
    end

    subgraph Backend["Local Python Backend (127.0.0.1:5000 — Student B)"]
        API["backend/app.py (Flask)<br/>GET /health<br/>POST /api/v1/analyze (I1)<br/>GET /dashboard (Monitor)<br/>Scheme + SSRF + Size + CORS guards"]
        CORE["phishcore.analyze(url, signals, options)<br/>Contract I4"]
        URLPY["features/url.py (B)"]
        CONPY["features/content.py (A)"]
        BRDPY["features/brand.py (C)"]
        EXT["Parallel External Checks (3s timeout)<br/>whois_age.py (RDAP→WHOIS) + tls_check.py (443)<br/>+ 24h SQLite Cache by registered_domain"]
        RULES["scoring/rules.py<br/>indicators.json + weights.json (I3)<br/>+15 bonus, allowlist cap <=10, cap 100"]
        DASH["templates/dashboard.html<br/>Live scan feed, took_ms, cache rate,<br/>unknown tracker, eval viewer"]

        API --> CORE
        API --> DASH
        CORE --> URLPY
        CORE --> CONPY
        CORE --> BRDPY
        CORE --> EXT
        URLPY & CONPY & BRDPY & EXT --> RULES
    end

    subgraph Eval["Data, Reference & Offline Evaluation (Student C)"]
        DATA["data/brands.json & allowlist"]
        SNAP["eval/datasets/ & snapshots/<br/>(70% dev / 30% held-out by domain)"]
        RUNEVAL["eval/run_eval.py<br/>Imports phishcore directly (offline=True)<br/>Confusion Matrix, Recall, FPR, ROC/AUC"]

        DATA --> BRDPY & RULES
        SNAP --> RUNEVAL
        RUNEVAL -->|"Direct Python call (I4, no HTTP)"| CORE
    end

    BG -->|"HTTP POST /api/v1/analyze<br/>(4s timeout, CORS)"| API
```

### ASCII Flow Overview

```text
[1. Visit] Tab navigates -> [2. Collect] content.js extracts I2 JSON (no input .value)
                                |
[3. Send]  background.js runs quick local urlFeatures.js -> POST /api/v1/analyze (4s timeout)
                                |
[4. Guard] Flask app.py checks: valid JSON, <=64KB, http/https only, non-private/non-loopback IP/DNS, CORS
                                |
[5. Core]  phishcore.analyze(url, signals, options):
             |-- url.py (URL patterns & PSL registered domain)
             |-- content.py (Student A's DOM indicator rules)
             |-- brand.py (Student C's brands.json + similarity match)
             '-- [If offline=False] SQLite 24h cache -> else parallel 3s RDAP/WHOIS + TLS:443
                                |
[6. Score] rules.py sums weights.json + (+15 combo bonus) -> allowlist cap <=10 -> cap 100 -> Top reasons
                                |
[7. Show]  I1 JSON -> background.js caches per tab & sets badge -> popup shows words, score, Top 3, Details
           (Parallel: GET /dashboard reads in-memory scan telemetry + eval/results/ metrics & ROC plots)
                                |
[8. Eval]  eval/run_eval.py calls phishcore.analyze(..., options={"offline": True}) on saved I5 snapshots
```

---

## 3. Repository Structure & File Ownership Boundaries

| Layer | Component / Path | Responsibility | Primary Owner |
| --- | --- | --- | --- |
| **Browser** | `extension/manifest.json` | MV3 extension config & minimal permissions | **Student A** |
| **Browser** | `extension/content.js` | Reads permitted DOM signals (`I2`) | **Student A** |
| **Browser** | `extension/background.js` | Tab listeners, local check, 4s API `fetch`, tab cache, badge | **Student A** |
| **Browser** | `extension/popup/` | Readable alert UI, symbol+color, Details, Replay mode | **Student A** |
| **Browser** | `extension/lib/urlFeatures.js` | JS mirror of simple URL checks (verified against `I6`) | **Student A** |
| **Backend** | `backend/phishcore/features/content.py` | Python rules interpreting `I2` content signals | **Student A** |
| **Backend** | `backend/app.py` | Flask HTTP API (`GET /health`, `POST /api/v1/analyze`, `GET /dashboard`) + security guards | **Student B** |
| **Backend** | `backend/templates/dashboard.html` | Live monitoring, telemetry, sandbox, and eval viewer | **Student B** |
| **Backend** | `backend/phishcore/__init__.py` | Shared `analyze(url, signals, options)` library (`I4`) | **Student B** |
| **Backend** | `backend/phishcore/features/url.py` | PSL-aware URL parser & 8 URL indicators | **Student B** |
| **Backend** | `backend/phishcore/features/whois_age.py` | RDAP-first, WHOIS-fallback domain age (3s timeout, `unknown` on fail) | **Student B** |
| **Backend** | `backend/phishcore/features/tls_check.py` | Port 443 TLS validity/hostname/age check (parallel w/ RDAP) | **Student B** |
| **Backend** | `backend/phishcore/cache.py` | 24h SQLite cache keyed by `registered_domain` | **Student B** |
| **Backend** | `backend/phishcore/scoring/rules.py` | Point aggregation, `+15` bonus, allowlist cap, `0–100` cap, ranked reasons | **Student B** |
| **Backend** | `backend/phishcore/scoring/indicators.json` | Stable indicator IDs, groups, and user-facing explanations (`I3`) | **Student B** |
| **Test Vectors** | `testvectors/url_features.json` | `>= 40` URL test vectors tested by both Python & JS (`I6`) | **Student B** |
| **Reference Data** | `data/brands.json` & `data/allowlist` | 20–30 curated brands (official domains, keywords) + popular allowlist | **Student C** |
| **Backend** | `backend/phishcore/features/brand.py` | Brand keyword & similarity matching against official domains | **Student C** |
| **Scoring** | `backend/phishcore/scoring/weights.json` | Tunable indicator point values (`I3`) | **Student C** |
| **Evaluation** | `eval/collect.py`, `run_eval.py`, `datasets/`, `snapshots/`, `results/` | Dataset collection, 70/30 domain-grouped split, snapshots, offline eval, tuning log, optional `ml.py` | **Student C** |

> **Ownership Boundary Clarification (Refined Plan p. 3):**
> Student A owns **both** browser-side extraction (`content.js`) **and** the Python rules interpreting those signals (`content.py`). Student C owns brand data (`brands.json`), matching (`brand.py`), `allowlist`, and `weights.json`. Student B integrates A's `content.py` and C's `brand.py` into `phishcore.analyze()` without creating duplicate copies.

---

## 4. Frozen Interfaces (`I1–I6`)

Canonical contracts live in [`docs/interfaces/`](interfaces/README.md) and changes are logged in [`docs/decisions.md`](decisions.md):

| ID | Interface | Owner | Contract Summary |
| --- | --- | --- | --- |
| **I1** | `POST /api/v1/analyze` | **B** | Input: `{url, content}` → Output: `{score, level, reasons:[{id,points,text}], unknown:[...], model_proba, took_ms}` + standard JSON error format. |
| **I2** | Content Signals | **A** | `{has_password_field: bool, form_action_domains: str[], title: str, brand_hits: str[], hidden_iframes: int, offdomain_link_ratio: float}` |
| **I3** | Indicators & Weights | **B / C** | B owns stable IDs & plain-English `text` in `indicators.json`; C maintains numeric weights in `weights.json`. |
| **I4** | `phishcore` Python API | **B** | `analyze(url, signals, options)` returning the `I1`-compatible dict; `options` supports `offline=True` (reads snapshot facts instead of network) and `use_allowlist=True/False`. |
| **I5** | Dataset Record | **C** | Labelled JSONL record containing `url`, `registered_domain`, `label`, `source`, `collected_at`, `split`, `unreachable`, `signals` (`I2`), and saved `domain_facts` / `tls_facts`. |
| **I6** | Shared URL Test Vectors | **B** | `testvectors/url_features.json` with `>= 40` URLs and expected URL feature values, executed by both `pytest` and `node --test`. |

*Note on PDF p. 6 illustrative snippet:* The PDF's `I1` example shows `"score": 65, "level": "suspicious"` strictly as an illustrative mock example; in the finalized scoring rules (`0–29` / `30–59` / `60–100`), a score of `65` maps to `"likely_phishing"`.

---

## 5. Scoring Engine & the 19 Starting Indicators

### 5.1 Indicator Catalogue (Refined Plan p. 4)

| Group | Indicator | Starting Points | Detection Logic / Meaning |
| --- | --- | --- | --- |
| **URL (1/8)** | Raw IP address host | `+25` | Host is IPv4 or IPv6 literal instead of domain name |
| **URL (2/8)** | Punycode / mixed-script | `+20` | `xn--` IDNA label or mixed Unicode scripts (homoglyph risk) |
| **URL (3/8)** | Brand in subdomain/path | `+20` | Brand keyword in subdomain/path when registered domain ≠ official brand domain |
| **URL (4/8)** | `@` symbol in URL | `+10` | Userinfo `@` trap misleading readers about actual host |
| **URL (5/8)** | `> 3` subdomain levels | `+8` | Unusually deep subdomain chain left of PSL registered domain |
| **URL (6/8)** | Suspicious words | `+5` | Lure words (`login`, `verify`, `update`, etc.) in host or path |
| **URL (7/8)** | URL length `> 75` chars | `+5` | Weak signal alone |
| **URL (8/8)** | Suspicious TLD | `+5` | Domain suffix matches maintained suspicious TLD list |
| **Transport** | HTTP instead of HTTPS | `+10` | Unencrypted `http://` connection *(Note: valid HTTPS adds `0`, never minus points)* |
| **Domain (1/3)** | Registered `< 30` days ago | `+25` | Very newly registered domain (RDAP/WHOIS) |
| **Domain (2/3)** | Registered `30–180` days ago | `+10` | Relatively new domain |
| **Domain (3/3)** | WHOIS/RDAP unavailable/redacted | `+5` | Fail-honest uncertainty clue; also appends `"whois"` to `unknown[]` |
| **Certificate (1/2)** | Missing/expired/self-signed/mismatch | `+15` | Port 443 TLS check detected an invalid or mismatched certificate |
| **Certificate (2/2)** | Certificate issued `< 14` days ago | `+5` | Weak clue (legitimate sites also auto-renew frequently) |
| **Content (1/5)** | Password field present | `+10` | `input[type="password"]` exists (weak alone; normal logins have them) |
| **Content (2/5)** | 3rd-party form action | `+25` | `<form action>` submits credentials to a different registered domain |
| **Content (3/5)** | Brand mismatch in page | `+25` | Page title/text/logo implies a known brand not matching registered domain |
| **Content (4/5)** | Hidden iframe / page trick | `+5` | `hidden_iframes > 0` |
| **Content (5/5)** | `> 50%` off-domain links | `+5` | `offdomain_link_ratio > 0.50` |

### 5.2 Aggregation, Bonus, Allowlist Cap & Risk Bands (Refined Plan pp. 4–5)

1. **Base Sum:** Add weights from `weights.json` for every fired indicator.
2. **Combination Bonus (`+15`):** Added when `has_password_field == true` **AND** (`domain_age < 30 days` **OR** `brand_mismatch == true`).
3. **Popular Allowlist Cap (`<= 10`):** If `registered_domain` is on `data/allowlist` **AND** `form_third_party` did **not** fire (`options["use_allowlist"]` enabled), cap `score = min(score, 10)`. *(Safeguard only — compromised popular sites or 3rd-party form exfiltration bypass the cap.)*
4. **Total Cap:** `score = min(score, 100)`.
5. **Risk Bands:**
   - `0–29` → `"low"`
   - `30–59` → `"suspicious"`
   - `60–100` → `"likely_phishing"`
6. **Ordered Explanations:** Sort triggered reasons descending by `points` using plain-English text from `indicators.json`.
7. **Optional ML Field:** When enabled behind a config flag (`B9`), `model_proba` returns the classifier probability separately; when disabled, `model_proba: null` and rule scores are untouched.

---

## 6. External Lookups, Caching & `unknown` Semantics

- **Domain Parsing:** Always resolve `registered_domain` (eTLD+1) using the **Public Suffix List** (`tldextract` in Python) so multi-part suffixes like `.co.uk` or `.gouv.fr` are never split naively via `.split('.')[-2:]`.
- **Parallel Execution (`B4` + `B5`):** Run RDAP-first (`https://rdap.org/domain/...`, fallback to `python-whois`) and port-443 TLS check (`ssl` + `socket`) concurrently via `ThreadPoolExecutor`, each capped at a **3-second timeout**.
- **24-Hour SQLite Cache:** Keyed by `registered_domain` in a local SQLite file (`*.sqlite`, gitignored) with a 24h TTL to keep live browsing latency low.
- **Fail-Honest `unknown` Handling:** If RDAP/WHOIS times out, hits rate limits, or is GDPR-redacted—or if TLS inspection fails due to transient network blockage—add `"whois"` / `"tls"` to `unknown[]`, never treat missing data as proof of age or safety.

---

## 7. Security, SSRF, Privacy & Ethical Boundaries

| Boundary | Enforcement Mechanism |
| --- | --- |
| **Scheme Allowlist** | Accept **only** `http://` and `https://` URLs (`400 Bad Request` otherwise). |
| **SSRF Protection** | Before opening any outbound socket (TLS or RDAP/WHOIS), reject private (`10/8`, `172.16/12`, `192.168/16`), loopback (`127/8`, `::1`), link-local (`169.254/16`), multicast, and reserved IPs—including resolving hostnames via `socket.getaddrinfo` to block DNS rebinding. |
| **Request & CORS Hardening** | Cap Flask request body size (`64 KB`), enforce strict extension CORS origins (plus local `/dashboard`), and optionally rate-limit. |
| **Extension Privacy** | Request minimal MV3 permissions (`tabs`, `storage`, localhost API host). Never read `<input>.value`, keystrokes, cookies, or general browsing history. |
| **Ethical Testing** | Use only approved public datasets (PhishTank, OpenPhish, Tranco). **Never create or host a phishing page.** Inspect live phishing pages only inside an isolated VM/container with short timeouts and zero real credentials. |

---

## 8. Two-Part UI & Monitoring Strategy

To deliver maximum clarity and defense-readiness without frontend build overhead (`React`/`Vite`), LinkShield uses two lightweight vanilla HTML/CSS/JS surfaces:

1. **Tier 1 — MV3 Extension Badge & Popup (`extension/popup/`):**
   - **Badge:** Color + short text/symbol (`✓` low, `!` suspicious, `✕` high, `?` checking/unknown, `⏻` offline).
   - **Popup:** Plain-word risk level + numeric `score / 100` + `registered_domain` + Top 3 reasons + collapsed **Details** accordion (remaining reasons, `unknown` warnings, `took_ms`, `model_proba`) + explicit **API Offline** banner + **Replay Demo Mode** for safe live *soutenance* demos.
2. **Tier 2 — Flask Live Monitoring & Telemetry Console (`GET /dashboard`):**
   - Single static/template HTML+JS page served directly by `backend/app.py`.
   - Displays rolling live scan feed, median `took_ms` latency, 24h SQLite cache hit rate, `unknown` check rate, 19-indicator breakdown inspector, safe manual URL/fixture sandbox tester, and the latest `eval/results/` confusion matrix & ROC metrics.
3. **Optional Tier 3 (`Drop-If-Rushed`):** Full-page warning interstitial (`score >= 60`) only after Tier 1, Tier 2, evaluation, and usability testing are complete.
