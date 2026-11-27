# LinkShield

LinkShield is a browser extension that checks the website you are visiting and warns you if it looks like a fake (phishing) login page. A local Python server scores the risk (`0–100`) and explains the warning in plain English.

## Architecture Summary

All scoring rules live in **one shared Python library** (`backend/phishcore/`) used by both the live extension and offline accuracy tests:

1. **Browser Extension (`extension/` — Student A):** Reads safe page clues (`content.js`, never typed passwords), shows quick URL hints, and displays the risk score and plain-English reasons in the popup.
2. **Backend API & Lookups (`backend/` — Student B):** Local Flask server (`app.py` + `GET /dashboard` monitor) that checks URL safety first, runs URL/domain-age/TLS checks, and coordinates `phishcore.analyze()`.
3. **Scoring Brain, Brand Data & Evaluation (`backend/phishcore/scoring/`, `data/`, `eval/` — Student C):** Owns the scoring engine (`rules.py`, `indicators.json`, `weights.json`), brand/safe-site lists, and offline accuracy evaluation.

## Repository Directory Map

```text
LinkShield/
├── extension/              # Student A: Chrome/Edge MV3 popup, content.js, background.js, lib/urlFeatures.js
├── backend/                # Student B: Flask API (/health, /api/v1/analyze, /dashboard) + phishcore core
│   ├── app.py              # Local web server & safety checks
│   ├── templates/          # dashboard.html (live scan monitor)
│   └── phishcore/          # Shared analysis engine (features/url, whois_age, tls_check [B], content [A], brand [C])
│       └── scoring/        # Student C: rules.py, indicators.json, weights.json (I3)
├── testvectors/            # Student B: url_features.json (>= 40 shared Python + JS test URLs, I6)
├── data/                   # Student C: brands.json, allowlist.txt
├── tests/                  # Automated tests (A: content/JS, B: url/whois_tls/api_security, C: test_scoring.py)
├── eval/                   # Student C: collect.py, snapshot.py, run_eval.py, ml.py
└── docs/                   # Architecture, deliverables, frozen contracts (I1–I6), walkthroughs
```

## Quick Start (Windows PowerShell)

```powershell
uv venv .venv
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt

python backend/app.py                # Starts API (:5000/health) and live monitor (:5000/dashboard)
pytest -v                            # Runs Python unit, scoring, and security tests
node --test tests/test_url_js.mjs    # Runs JS URL parity tests
```

- **Load Extension (Microsoft Edge):** Open `edge://extensions` → enable **Developer mode** → **Load unpacked** → select `extension/`.

## Documentation

- [`docs/LinkShield_Walkthrough.html`](docs/LinkShield_Walkthrough.html) — Interactive offline studio (open in Edge or Firefox)
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Plain-English guide to how everything works and who owns each file
- [`docs/DELIVERABLES.md`](docs/DELIVERABLES.md) — Student A/B/C tasks, weekly milestones (`M1–M4`), and *soutenance* checklist
- [`docs/interfaces/README.md`](docs/interfaces/README.md) — Frozen data contracts (`I1–I6`)
- [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md) — Beginner domain crash course, step-by-step commands, and AI prompt guardrails
