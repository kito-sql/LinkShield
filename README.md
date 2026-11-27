# LinkShield — Browser Phishing Detector

LinkShield is an introductory cybersecurity engineering project (2nd-year engineering cycle, 2–3 students, 3–4 weeks) that analyzes visited web pages in real time, computes an explainable phishing risk score (`0–100`), and displays human-readable warnings in a browser extension backed by a Python/Flask analysis engine.

> **Source Specifications:** Derived from [`Sujet-1-Cybersécurité-Détecteur-de-pages-de-phishing.pdf`](Sujet-1-Cybers%C3%A9curit%C3%A9-D%C3%A9tecteur-de-pages-de-phishing.pdf) and [`Phishing_Detector_Refined_Architecture_and_Student_Plan.pdf`](Phishing_Detector_Refined_Architecture_and_Student_Plan.pdf).

---

## Documentation Hub

| Document | Purpose | Audience |
| --- | --- | --- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System diagram, component ownership, `phishcore`, 19 indicators, Frozen Interfaces `I1–I6`, SSRF/privacy boundaries, 2-part UI | All teammates (read before coding) |
| [`docs/DELIVERABLES.md`](docs/DELIVERABLES.md) | Full task breakdown (`A1–A9`, `B1–B10`, `C1–C9`), milestone gates (`M1–M4`), scope priority, eval protocol, *soutenance* checklist | All teammates & project tracking |
| [`docs/interfaces/README.md`](docs/interfaces/README.md) | Frozen JSON schemas & specs for `I1–I6` | Cross-team contract reference |
| [`docs/decisions.md`](docs/decisions.md) | Architecture Decision Records (ADRs) & interface change log | All teammates |
| [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md) | Beginner domain crash course, step-by-step PowerShell build guide, vibe-coding guardrails & prompts | Beginners / fast-track onboarding |
| [`docs/LinkShield_Walkthrough.html`](docs/LinkShield_Walkthrough.html) | Offline interactive studio (URL dissector, 19-indicator simulator, popup simulator, checklists) | Open locally in Edge/Firefox |

---

## Architecture Summary

LinkShield keeps **one single scoring authority** (`backend/phishcore/`) shared by both the live browser extension API and the offline evaluation suite:

1. **Browser Extension (`extension/`, MV3 — Student A):**
   - `content.js` inspects strictly permitted DOM structure (`I2` signals — never user-typed form values or browsing history).
   - `background.js` runs quick local URL checks (`lib/urlFeatures.js`), sends `POST /api/v1/analyze` (`I1`) with a ~4s timeout, caches per tab, and sets the toolbar badge.
   - `popup/` renders risk level in words, numeric score (`0–100`), Top 3 plain-language reasons, a Details accordion, explicit `unknown`/`offline` states, and a **Replay Demo Mode**.
2. **Backend API & Shared Core (`backend/`, Python/Flask — Student B):**
   - `backend/app.py` exposes `GET /health`, `POST /api/v1/analyze`, and a lightweight Flask-served monitoring console (`GET /dashboard`), enforcing scheme, SSRF IP/DNS, payload size, and CORS checks before outbound lookups.
   - `backend/phishcore/` (`I4`) runs URL checks, Student A's content rules, Student C's brand matcher, and parallel RDAP-first/WHOIS + port-443 TLS checks (3s timeout, 24h SQLite cache, fail-honest `unknown` handling) using weights from `weights.json` and descriptions from `indicators.json` (`I3`).
3. **Reference Data & Offline Evaluation (`data/`, `eval/` — Student C):**
   - `data/brands.json` (20–30 brands) + `data/allowlist` + `eval/collect.py` (PhishTank/OpenPhish + Tranco + real login/deep URLs, deduped and domain-grouped 70/30 split) + offline snapshots + `eval/run_eval.py` calling `phishcore` directly (no HTTP) to produce confusion matrix, Recall, FPR, Precision, F1, ROC/AUC, median `took_ms`, and Allowlist ON vs OFF comparisons.

---

## Repository Directory Map

```text
LinkShield/
├── extension/                    # Student A: Chrome/Edge MV3 browser extension
│   ├── manifest.json             # MV3 manifest (minimal permissions)
│   ├── background.js             # Service worker: tab events, 4s fetch timeout, cache, badge
│   ├── content.js                # Privacy-safe DOM extractor (Contract I2)
│   ├── lib/urlFeatures.js        # Quick JS URL checks (verified against I6)
│   └── popup/                    # Alert popup UI + Replay Demo Mode
├── backend/                      # Student B: Flask API + shared analysis library
│   ├── app.py                    # GET /health, POST /api/v1/analyze, GET /dashboard
│   ├── templates/                # Flask-served live telemetry & eval console (dashboard.html)
│   └── phishcore/                # Single scoring authority (I4)
│       ├── features/             # url.py, content.py (A), brand.py (C), whois_age.py, tls_check.py
│       └── scoring/              # rules.py, indicators.json, weights.json (I3)
├── data/                         # Student C: brands.json, popular-domain allowlist
├── testvectors/                  # Student B: url_features.json (>= 40 shared Python/JS cases, I6)
├── tests/                        # Automated pytest + Node tests (unit, I1-I6 contracts, SSRF)
├── eval/                         # Student C: collect.py, run_eval.py, datasets/, snapshots/, results/
├── docs/                         # Architecture, deliverables, frozen I1-I6 specs, ADRs, walkthroughs
├── requirements.txt              # Python dependencies
└── .gitignore                    # Excludes .venv/, *.sqlite*, heavy datasets/snapshots/plots
```

---

## Quick Start (Windows PowerShell)

> **Local Environment Notes:** Tested with **Python 3.14**, **`uv`**, **Node 24**, and **Microsoft Edge** (Chromium MV3 — Google Chrome is not required; Firefox support is optional).

### 1. Create Python Virtual Environment & Install Dependencies

```powershell
cd C:\Users\kito\Desktop\LinkShield
uv venv .venv
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt
```

### 2. Start the Flask Backend & Live Monitor

```powershell
.\.venv\Scripts\Activate.ps1
python backend/app.py
```

- Health check: `http://127.0.0.1:5000/health`
- Analysis endpoint: `POST http://127.0.0.1:5000/api/v1/analyze`
- Monitoring & telemetry console: `http://127.0.0.1:5000/dashboard`

### 3. Load the MV3 Extension in Microsoft Edge

1. Open `edge://extensions` in Microsoft Edge.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `C:\Users\kito\Desktop\LinkShield\extension`.

### 4. Run Automated Tests & Offline Evaluation

```powershell
.\.venv\Scripts\Activate.ps1
pytest -v
node --test tests/test_url_js.mjs
python eval/run_eval.py --split dev --compare-allowlist
```

*(Run the frozen held-out test set **once** at the end after all weights and code are finalized: `python eval/run_eval.py --split heldout --compare-allowlist`.)*

---

## Collaborator Git Sync & Workflow Rules

> [!CAUTION]
> **Isolated Repo Guard (`C:\Users\kito\.git`):**
> `C:\Users\kito` contains an empty parent `.git` folder. **NEVER** run `git add` or `git commit` from `C:\Users\kito`. Always `cd C:\Users\kito\Desktop\LinkShield` or pass `git -C "C:\Users\kito\Desktop\LinkShield" ...`.

1. **Protected `main` Branch:** Never develop features directly on `main`. Always pull latest `main` before branching:
   ```powershell
   git -C "C:\Users\kito\Desktop\LinkShield" checkout main
   git -C "C:\Users\kito\Desktop\LinkShield" pull origin main
   ```
2. **Branch Naming Convention:** Name branches by student owner and task ID (`A1..A9`, `B1..B10`, `C1..C9`), e.g.:
   - `feat/student-a-A3-content-signals`
   - `feat/student-b-B6-scoring`
   - `feat/student-c-C6-eval`
   *(Short aliases like `a/A3-content-signals` are acceptable if agreed, but `feat/student-<a|b|c>-<task>` is the project standard.)*
3. **Cross-Review Rotation (One PR per Task):**
   - Include the task ID in the PR title (e.g., `[B6] Implement weighted scoring engine`).
   - **Student A** reviews **Student C**'s PRs.
   - **Student B** reviews **Student A**'s PRs.
   - **Student C** reviews **Student B**'s PRs.
   - Reviewers must **pull, run the code, and execute tests** — not just read the diff.
4. **Interface & Split Freeze Rules (`I1–I6` & `70/30` Split):**
   - `I1–I5` freeze by the end of **Week 1**; `I6` completes by mid-**Week 2**.
   - Never rename or alter an agreed field casually. Propose changes in [`docs/decisions.md`](docs/decisions.md), explain why, and get sign-off from every affected teammate before merging.
   - Once `eval/datasets/` 70/30 dev/held-out split is frozen in **Week 2**, **never** tune weights or thresholds against the 30% held-out test set.
5. **Definition of Done:** Code committed → automated test/fixture passes → interface contracts intact → docs/README updated if needed → peer-reviewed and executed by another student.
6. **Sync Cadence:** Short daily check-in (*completed / next / blockers*) + 30-minute end-of-week milestone demo (**M1–M4**).

---

## Safety, Privacy & Ethics Policy

- **Public Datasets Only:** Test URLs must come exclusively from approved public datasets (PhishTank, OpenPhish, Tranco) or safe synthetic fixtures. **Never create, host, or publish a phishing page.**
- **Isolated Inspection:** Live phishing URLs (e.g., for `C5` snapshots) may only be fetched inside an isolated VM/container with short timeouts, no personal accounts, no real credentials, and no file downloads.
- **Strict Privacy:** `content.js` only extracts structural Contract `I2` signals — never user-entered input `.value`, passwords, cookies, or general browsing history.
- **Fail-Honest Security:** Failed/timed-out RDAP, WHOIS, or TLS checks must return `unknown`, never `safe`. Live demos during *soutenance* use safe websites + legitimate login pages + Extension **Replay Demo Mode**.
