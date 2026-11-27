# LinkShield

LinkShield is a browser extension that checks the website you are visiting and warns you if it looks like a fake (phishing) login page. A small Python server calculates a risk score from 0 to 100 and explains the warning in plain English.

## Who Does What

- **Student A — Browser Extension:** Builds the popup, badge, and webpage signal reader inside Edge/Chrome.
- **Student B — Python Backend & Scoring:** Builds the local server, URL/domain/certificate checks, and main scoring engine.
- **Student C — Brand Data & Testing:** Builds the brand list, safe website list, test datasets, and accuracy checks.

## How to Start

1. Open [`docs/LinkShield_Walkthrough.html`](docs/LinkShield_Walkthrough.html) in Edge or Firefox for an interactive visual overview.
2. Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) to find your exact files (each file already has a friendly guide comment at the top).
3. Check [`docs/DELIVERABLES.md`](docs/DELIVERABLES.md) for your weekly tasks and team milestones.

## Run Locally (Windows PowerShell)

```powershell
uv venv .venv
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt
python backend/app.py
```
