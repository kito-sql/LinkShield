# LinkShield

[![CI](https://github.com/kito-sql/LinkShield/actions/workflows/ci.yml/badge.svg)](https://github.com/kito-sql/LinkShield/actions/workflows/ci.yml)

A Chrome and Edge extension that detects phishing pages. It gives each page a risk score from 0 to 100 and explains every alert in plain English.

The analysis runs on a small Python server on your own computer.

| Low risk | Suspicious | Likely phishing | Unknown |
|:---:|:---:|:---:|:---:|
| <img src="docs/screenshots/score_low.png" alt="Popup showing a low risk score" width="190"> | <img src="docs/screenshots/score_suspicious.png" alt="Popup showing a suspicious score" width="190"> | <img src="docs/screenshots/score_likely_phishing.png" alt="Popup showing a likely phishing score" width="190"> | <img src="docs/screenshots/score_unknown.png" alt="Popup showing an unknown result" width="190"> |

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Usage](#usage)
- [API](#api)
- [Tests](#tests)
- [Offline evaluation](#offline-evaluation)
- [Project structure](#project-structure)
- [Documentation](#documentation)
- [Contributors](#contributors)

## Features

- **Explained scores:** the popup shows the risk level and the top three reasons.
- **Several checks:** suspicious URLs, lookalike characters, brand impersonation, domain age and TLS certificates.
- **Privacy-safe:** never reads typed passwords, input values or browsing history.
- **Optional blocking:** can cover high-risk pages (score of 80 or more) with a warning.
- **Dashboard:** shows live scan history, performance and a manual test area.
- **Demo mode:** five saved examples work without a server or a live phishing site.

## How it works

```mermaid
graph LR
    A[Browser extension] -- "URL and page signals" --> B[Local Flask server]
    B --> C[phishcore scoring engine]
    B --> D[Domain age and TLS checks]
    D --> C
    C -- "Score and reasons" --> A
```

Live protection and offline evaluation share one scoring engine, `backend/phishcore/`, so they use the same rules.

<details>
<summary><b>Browser extension details</b></summary>

- **`content.js`** collects structural signals: password fields, external form targets, title and brand hints, hidden iframes and the share of off-domain links.
- **`lib/urlFeatures.js`** previews URL features in the popup. It never computes a competing score.
- **`background.js`** handles requests, with a 4-second timeout, protection against tab race conditions and toolbar badges (`OK`, `!`, `!!`, `?`, `...`, `OFF`).
- **`blocage.js`** shows the optional block screen in a closed Shadow DOM.

</details>

<details>
<summary><b>Server details</b></summary>

- **Request limits:** 120 requests per 60 seconds, 64 KB bodies and 2,048-character URLs.
- **Access control:** only the extension and localhost pass the CORS allowlist.
- **SSRF protection:** rejects private, loopback and link-local addresses, unusual IPv4 formats and DNS rebinding.
- **Network checks:** domain age (RDAP, then WHOIS) and TLS checks run in parallel with a 3-second timeout.
- **Cache:** results are kept in SQLite for 24 hours. Unknown results are never cached.

</details>

<details>
<summary><b>Scoring details</b></summary>

- 19 weighted indicators, defined in `indicators.json` and `weights.json`.
- A 15-point bonus for risky combinations, with a maximum score of 100.
- Allowlisted domains are capped at 10, unless a form sends data to a third party.
- Brand checks decode Punycode and catch lookalike characters and close misspellings.

</details>

## Installation

You need Python 3.12 or newer and Chrome or Edge. Node.js is needed only for the JavaScript tests.

**Windows (PowerShell)**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

If you use `uv`, run `uv venv .venv` and `uv pip install -r requirements.txt` instead.

## Usage

**1. Start the server** from the repository root:

```bash
python backend/app.py
```

**2. Load the extension:**

1. Open `chrome://extensions` or `edge://extensions`.
2. Turn on **Developer mode**.
3. Click **Load unpacked** and select the `extension/` folder.

**3. Browse** any `http://` or `https://` page and open the popup to see its score.

- **Dashboard:** open <http://127.0.0.1:5000/dashboard>.
- **Demo mode:** choose one of the saved examples in the popup.
- **Blocking:** turn it on or off in the popup. **Continue Anyway** allows a blocked tab for the current session.

## API

The server listens on `http://127.0.0.1:5000`.

| Method and path | Purpose |
|---|---|
| `GET /health` | Checks that the server is running |
| `POST /api/v1/analyze` | Scores `{"url": "...", "content": {...}}`; add `?debug=1` for diagnostics |
| `GET /dashboard` | Opens the dashboard |
| `GET /api/v1/dashboard-data` | Returns scan history, statistics and evaluation results |
| `GET /api/v1/eval-asset/<filename>` | Serves saved evaluation charts |

## Tests

```bash
pytest -v
node tests/test_url_js.mjs
```

## Offline evaluation

```bash
# 1. Build the sample dataset
python eval/collect.py --sample

# 2. Optional: extract signals from saved HTML pages
python eval/snapshot.py --dataset eval/datasets/all.jsonl --out eval/snapshots/snapshots.jsonl

# 3. Measure results with the allowlist on and off
python eval/run_eval.py --dataset eval/datasets/all.jsonl --split dev

# 4. Optional: train the logistic regression baseline
python eval/ml.py --dataset eval/datasets/dev.jsonl
```

Git ignores generated datasets, saved pages and charts.

## Project structure

```text
.
├── extension/        # Browser extension (Manifest V3)
├── backend/
│   ├── app.py        # Flask server
│   ├── templates/    # Dashboard
│   └── phishcore/    # Shared scoring engine and checks
├── data/             # Brand list and allowlist
├── eval/             # Offline evaluation
├── tests/            # Python and JavaScript tests
├── testvectors/      # Shared URL test cases
└── docs/             # Architecture, data formats and screenshots
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md): how the parts fit together
- [Data formats](docs/interfaces/README.md): contracts between the extension, server and evaluation tools
- [Testing extension states](docs/TESTING_EXTENSION_STATES.md): how to check each popup state

## Contributors

- [kito-sql](https://github.com/kito-sql)
- [mohamed-hassan-gazzeh](https://github.com/mohamed-hassan-gazzeh)
