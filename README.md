# LinkShield

LinkShield is a Chrome/Edge (Manifest V3) phishing-detection extension backed by a local Python (`Flask`) analysis server (`http://127.0.0.1:5000`). It scores webpages (`0–100`) using privacy-safe structural DOM signals, URL/homoglyph heuristics, brand impersonation checks, domain-age lookups (RDAP/WHOIS), and TLS certificate validation—explaining every alert in plain English.

---

## Architecture & Unified Capabilities

All scoring flows through **one shared Python core** (`backend/phishcore/`, Contract `I4`: `phishcore.analyze()`) so live browser protection and offline evaluation always produce identical scores.

1. **Browser Extension (`extension/` — Student A):**
   - **Privacy-safe DOM collector (`content.js`):** Extracts Contract `I2` signals (`has_password_field` via `type="password"` or `autocomplete="current-password"`/`"new-password"`, external `form_action_domains`, page title & brand metadata hints, `hidden_iframes`, and `offdomain_link_ratio`). Never reads `input.value`, typed passwords, or browsing history.
   - **Local URL preview (`lib/urlFeatures.js`):** Zero-dependency JS URL feature mirror (Contract `I6` parity with Python, including decimal/hex/octal IPv4 detection) used only for instant popup preview chips—never computes a competing risk score.
   - **Resilient service worker (`background.js`):** Per-tab race guard (`requestIds`), 4-second `AbortController` timeout, 1.5-second SPA navigation fallback, per-tab bypass state in `chrome.storage.session`, and honest toolbar badges (`OK`, `!`, `!!`, `?`, `...`, `OFF`).
   - **Popup & optional block overlay (`popup/`, `blocage.js`):** Animated risk ring, risk level (`low`, `suspicious`, `likely_phishing`), Top 3 plain-English reasons, Details drawer, 5-fixture **Replay Demo Mode**, and an optional high-risk (`score >= 80`) closed-Shadow-DOM block overlay (`blocage.js`) with **Go Back**, **Continue Anyway / Ignore & Proceed**, and a popup auto-block toggle.
2. **Backend API, Lookups & Live Monitor (`backend/` — Student B):**
   - **Hardened Flask server (`backend/app.py`):** Exposes `/health`, `/api/v1/analyze` (plus optional `?debug=1`), `/dashboard`, `/api/v1/dashboard-data`, and `/api/v1/eval-asset/<filename>`. Enforces extension/localhost CORS allowlists, 120 req/60s rate limiting (`429`), 64 KB body limit (`413`), 2048-char URL cap (`400`), JSON error handlers (`400`/`404`/`405`/`413`/`429`/`500`), and SSRF blocking (rejects non-HTTP(S), localhost, private/loopback/link-local IPs including decimal/hex/octal IPv4 forms, and DNS rebinding).
   - **Parallel network checks & 24h cache:** `whois_age.py` (RDAP-first with WHOIS fallback) and `tls_check.py` (port 443 certificate verification and age `< 14d`) run concurrently with a 3-second timeout, future-date guards, fail-honest `unknown[]` reporting, and a 24-hour SQLite TTL cache (`cache.py`, never caching `unknown`).
   - **Live monitoring dashboard (`templates/dashboard.html`):** Zero-CDN console at `GET /dashboard` displaying live scan history, latency/cache KPIs, indicator breakdowns, a safe manual test sandbox, and saved evaluation charts.
3. **Scoring Brain, Brand Intelligence & Evaluation (`backend/phishcore/scoring/`, `data/`, `eval/` — Student C):**
   - **Centralized rules engine (`rules.py`, `indicators.json`, `weights.json`):** 19 Contract `I3` indicators, `+15` combo bonus, `<= 10` allowlist cap (`data/allowlist.txt`, bypassed whenever `form_third_party` triggers), and a `100` score ceiling.
   - **Brand & typosquatting detection (`brand.py`, `data/brands.json`):** Multi-domain official allowlists, IDNA/Punycode decoding, confusable/leetspeak skeleton matching, and length-gated fuzzy checks.
   - **Offline evaluation & optional ML (`eval/`):** Contract `I5` dataset collection/deduplication and domain-grouped 70/30 splitting (`collect.py`), BeautifulSoup HTML snapshot signal extraction (`snapshot.py`), Allowlist ON vs. OFF evaluation with ROC/confusion-matrix plots (`run_eval.py`), and a dev-only Logistic Regression baseline (`ml.py`).

---

## Repository Directory Map

```text
LinkShield/
├── extension/              # MV3 extension: manifest.json, background.js, content.js, blocage.js,
│                           # lib/urlFeatures.js, popup/ (HTML/CSS/JS), icons/
├── backend/                # Local Flask API & shared phishcore library
│   ├── app.py              # Flask server, SSRF/CORS/rate-limit middleware & dashboard endpoints
│   ├── templates/          # dashboard.html (zero-CDN live monitoring console)
│   └── phishcore/          # Shared Contract I4 engine (url, content, brand, whois_age, tls_check, cache)
│       └── scoring/        # Contract I3 engine: rules.py, indicators.json, weights.json
├── data/                   # brands.json, allowlist.txt
├── testvectors/            # url_features.json (shared Python + JS Contract I6 parity vectors)
├── tests/                  # pytest suite + Node JS parity tests (test_url_js.mjs)
├── eval/                   # collect.py, snapshot.py, run_eval.py, ml.py (+ datasets/, snapshots/, results/)
├── docs/                   # Architecture, deliverables, dissection, UML diagrams, contracts (I1–I6)
├── requirements.txt        # Unified Python runtime, test, and eval dependencies
└── README.md
```

---

## Clean Installation

### Windows (PowerShell)

```powershell
uv venv .venv
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt
```

Using standard `python` / `pip` instead of `uv`:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## Running the Backend & Dashboard

Start the local Flask server from the repository root using either entrypoint:

```powershell
python backend/app.py
# or
python -m backend.app
```

The server listens on `http://127.0.0.1:5000` and exposes:

| Method & Path | Purpose |
| --- | --- |
| `GET /health` | Liveness check (`{"status": "ok"}`) used by the extension and monitor |
| `POST /api/v1/analyze` | Analyzes `{"url": "...", "content": {...}}` and returns Contract `I1` JSON (append `?debug=1` for diagnostic metadata) |
| `GET /dashboard` | Serves the live monitoring & telemetry web console |
| `GET /api/v1/dashboard-data` | Returns recent scan history, latency/cache KPIs, and `eval/results/` JSON summaries |
| `GET /api/v1/eval-asset/<filename>` | Safely serves `.png` plots from `eval/results/` |

---

## Loading the Browser Extension

1. Open `edge://extensions` (Microsoft Edge) or `chrome://extensions` (Google Chrome).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `extension/` folder.
4. Browse any `http://` or `https://` page with the backend running, or open the extension popup and switch **View Mode** to any of the 5 **Replay Demo Mode** fixtures (`Low Risk`, `Suspicious`, `Likely Phishing`, `Partial / Unknown`, `Backend Offline`) without needing a live phishing site or running server.
5. Use the popup toggle to enable or disable the automatic high-risk (`score >= 80`) block overlay (`blocage.js`); when blocked, **Ignore & Proceed** / **Continue Anyway** bypasses that tab for the current browser session.

---

## Running Tests & Offline Evaluation

### Automated Tests (Python + JavaScript)

```powershell
pytest -v
node tests/test_url_js.mjs
# (also works via Node's test runner: node --test tests/test_url_js.mjs)
```

Optional JS syntax check across all extension scripts (Node.js):

```powershell
Get-ChildItem -Recurse extension -Filter *.js | ForEach-Object { node --check $_.FullName }
```

### Offline Evaluation Pipeline (`eval/`)

```powershell
# 1. Build the deterministic offline sample dataset (or pass --fetch / --phish-file + --legit-file)
python eval/collect.py --sample

# 2. (Optional) Extract Contract I2 signals from saved HTML snapshots safely offline
python eval/snapshot.py --dataset eval/datasets/all.jsonl --out eval/snapshots/snapshots.jsonl

# 3. Run offline evaluation (Allowlist ON vs OFF, metrics.json, ROC & confusion matrix PNGs)
python eval/run_eval.py --dataset eval/datasets/all.jsonl --split dev

# 4. (Optional) Train & cross-validate the Logistic Regression baseline strictly on dev
python eval/ml.py --dataset eval/datasets/dev.jsonl
```

Generated dataset files (`eval/datasets/*.jsonl`, `*.csv`), saved snapshot HTML (`eval/snapshots/*.html`), and PNG plots (`eval/results/*.png`) are gitignored by default while `eval/*.py` and JSON/markdown reports remain trackable.

---

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Plain-English guide to how the subsystems fit together
- [`docs/DELIVERABLES.md`](docs/DELIVERABLES.md) — Student A/B/C tasks, milestones (`M1–M4`), and *soutenance* checklist
- [`docs/FUNCTIONAL_DISSECTION.md`](docs/FUNCTIONAL_DISSECTION.md) — Detailed technical walkthrough of modules, thresholds, and execution flows
- [`docs/UML_DIAGRAMS.md`](docs/UML_DIAGRAMS.md) — System & sequence diagrams
- [`docs/decisions.md`](docs/decisions.md) — Architecture Decision Records (ADRs)
- [`docs/interfaces/README.md`](docs/interfaces/README.md) — Frozen data contracts (`I1–I6`)
