# LinkShield

Browser phishing detector combining a Chrome/Edge Manifest V3 extension, a Python/Flask `phishcore` scoring engine, and a reproducible offline evaluation pipeline.

## Repository Layout & Ownership

```text
LinkShield/
├── extension/          # Student A — MV3 popup, content.js (I2), background.js, lib/urlFeatures.js
├── backend/            # Student B — Flask API (/health, /api/v1/analyze, /dashboard) + phishcore (I4)
├── testvectors/        # Student B — url_features.json (>= 40 Python + JS parity vectors, I6)
├── data/               # Student C — brands.json, popular-domain allowlist
├── eval/               # Student C — collect.py, snapshot.py, run_eval.py, datasets/, snapshots/, results/
├── tests/              # Automated pytest + Node unit & security tests
└── docs/               # Architecture, deliverables, frozen contracts (I1-I6), walkthroughs
```

## Quick Start (Windows PowerShell)

```powershell
git clone https://github.com/kito-sql/LinkShield.git
cd LinkShield

uv venv .venv
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt

python backend/app.py                # API (:5000/health) + live monitor (:5000/dashboard)
pytest -v                            # Python unit, contract & SSRF tests
node --test tests/test_url_js.mjs    # JS URL feature parity tests
```

- **Load Extension (Microsoft Edge):** Open `edge://extensions` → enable **Developer mode** → **Load unpacked** → select `extension/`.

## Team Collaboration Rules

- **Branches & PRs:** Use `feat/student-<a|b|c>-<task>` (never commit directly to `main`); cross-review (`A→C`, `B→A`, `C→B`) and run tests before merging.
- **Frozen Contracts:** Keep `docs/interfaces/` (`I1–I6`) and the 70/30 `dev`/`heldout` split intact; log any interface proposal in [`docs/decisions.md`](docs/decisions.md).
- **Hygiene & Safety:** Never commit `.venv/`, raw datasets/snapshots, secrets, or keys; public feeds only (never host phishing pages or read form input `.value`).
- **Git Guard:** Always run `git` inside `LinkShield/` (or via `git -C`); never touch the parent `C:\Users\kito\.git`.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System diagrams, `phishcore`, 19 indicators, SSRF/privacy rules, and 2-part UI
- [`docs/DELIVERABLES.md`](docs/DELIVERABLES.md) — Student A/B/C tasks (`A1–A9`, `B1–B10`, `C1–C9`), milestones (`M1–M4`), and *soutenance* checklist
- [`docs/interfaces/README.md`](docs/interfaces/README.md) — Frozen interface specs (`I1–I6`)
- [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md) — Beginner domain crash course, step-by-step build guide, and vibe-coding prompts
- [`docs/LinkShield_Walkthrough.html`](docs/LinkShield_Walkthrough.html) — Offline interactive walkthrough & simulator (open in Edge/Firefox)
