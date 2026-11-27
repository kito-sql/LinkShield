# LinkShield — Collaborator Deliverables & Synchronization Plan

> Canonical team execution handbook extracted from `Phishing_Detector_Refined_Architecture_and_Student_Plan.pdf` (pp. 7–25) and `Sujet-1-Cybersécurité-Détecteur-de-pages-de-phishing.pdf` (pp. 1–2).

---

## 1. Per-Student Ownership & Task Breakdown

### Student A — Browser Extension, Content Rules & Usability

- **Owns:** `extension/manifest.json`, `extension/content.js`, `extension/background.js`, `extension/popup/`, `extension/lib/urlFeatures.js`, `backend/phishcore/features/content.py`, Contract `I2`, extension packaging, alert wording review, usability test.
- **Does NOT own:** Main Flask API, RDAP/WHOIS/TLS modules, brand reference dataset, final evaluation reports.
- **Report Sections (PDF p. 10):** Extension architecture, content indicators, popup/alert design, usability results, privacy and browser permissions.

| Task ID | Title | Owned Files / Deliverable | Dependencies (`Needs`) | Acceptance Criteria ("Done When") |
| --- | --- | --- | --- | --- |
| **A1** | Create basic extension | `extension/manifest.json` (MV3), minimal `popup/` + load guide *(Edge/Chrome first; Firefox optional)* | None | Extension loads cleanly in `edge://extensions` and popup opens without errors. |
| **A2** | Build mock mode for popup | 5 fixture states (`low`, `suspicious`, `high`, `unknown`, `offline`) selectable in background/popup | `A1` | All 5 states switch cleanly without a running backend; `unknown`/`error` never looks safe. |
| **A3** | Agree on `I2` & collect page signals | `extension/content.js` + sample `I2` JSONs (`has_password_field`, `form_action_domains`, `title`, `brand_hits`, `hidden_iframes`, `offdomain_link_ratio`) | `A1`, `I2` agreement | Runs on `>= 20` ordinary websites without breaking pages; never reads input `.value`; matches `I2`. |
| **A4** | Turn content signals into indicators | `backend/phishcore/features/content.py` + `tests/test_content.py` | `I2`, `I3` catalogue (`B`) | Separate clear rules for password, 3rd-party form, brand mismatch, hidden iframe, off-domain links; each has `>= 1` positive & `>= 1` negative test returning agreed IDs. |
| **A5** | Mirror simple URL checks in JS | `extension/lib/urlFeatures.js` + `tests/test_url_js.mjs` | `I6` (`B2`) | Every `testvectors/url_features.json` case passes in JS; JS does **not** implement an independent/competing score. |
| **A6** | Connect extension to backend | `extension/background.js` navigation listener, grey checking badge, `POST /api/v1/analyze`, ~4s timeout, tab cache | `I1`, `I2`, `B1`/`B7` | Normal page shows live result; stopping Flask shows visible `offline`/`unknown` state instead of hanging. |
| **A7** | Finish popup & warning design | Polished `extension/popup/` (word level + numeric score + Top 3 reasons + Details drawer + symbol&color + `unknown` banner) | `A2`, `A6` | A classmate can explain *why* a page was flagged using only the popup. *(Full-page interstitial is Optional.)* |
| **A8** | Test extension with users | Usability findings table + improved wording before/after record | `A7` | **5 classmates × 3 safe/replayed cases** tested; confusing terms recorded and fixed. |
| **A9** | Package & document extension | Install steps, mock vs live toggle, **Replay Demo Mode** using saved responses | `A6`, `A7` | A teammate who did not write the extension can install it on a fresh machine and run the demo. |

---

### Student B — Backend API, Core Lookups, Security & Live Monitor

- **Owns:** `requirements.txt`, `backend/__init__.py`, `backend/app.py`, `backend/templates/dashboard.html`, `backend/phishcore/__init__.py`, `backend/phishcore/cache.py`, `backend/phishcore/features/{__init__.py,url.py,whois_age.py,tls_check.py}`, `testvectors/url_features.json`, `tests/{test_url.py,test_whois_tls.py,test_api_security.py}`, Contracts `I1`, `I4`, `I6`, API security & latency measurement.
- **Does NOT own:** Browser extension UI, `backend/phishcore/scoring/` & `tests/test_scoring.py` *(reassigned from `B6` to Student C as `C2b` for workload balance)*, dataset collection, brand reference list, final evaluation analysis.
- **Report Sections (PDF p. 14):** Backend architecture, URL/domain/certificate indicators, API design, security controls and performance.

| Task ID | Title | Owned Files / Deliverable | Dependencies (`Needs`) | Acceptance Criteria ("Done When") |
| --- | --- | --- | --- | --- |
| **B1** | Define API & dummy Flask server | `backend/app.py` (`GET /health`, dummy `POST /api/v1/analyze`), `requirements.txt`, `I1` sample JSON | `I1` agreement | `A` can send sample `I1` request and get valid `I1` JSON response; `/health` returns `ok`. |
| **B2** | Create shared URL test vectors (`I6`) | `testvectors/url_features.json` (`>= 40` URLs) + `tests/test_url.py` loader | URL feature list | Contains `>= 40` normal + edge-case URLs (IPv4/v6, `.co.uk`, `@`, Punycode, deep subdomains); Python tests load it cleanly. |
| **B3** | Implement URL feature checks | `backend/phishcore/features/url.py` (PSL `registered_domain`, IP, Punycode/mixed-script, `@`, `>3` subdomains, words, `>75` chars, suspicious TLD, brand-in-subdomain via `C2`) | `B2` (and `C2` when ready) | All `I6` Python tests pass, including edge cases. |
| **B4** | Check domain registration age | `backend/phishcore/features/whois_age.py` + mocked `tests/test_whois_tls.py` | PSL domain parser | RDAP-first then WHOIS fallback, 3s timeout; `<30d`, `30–180d`, `>180d`, and `unknown` on timeout/redaction; mocked tests pass offline. |
| **B5** | Check TLS certs & add cache | `backend/phishcore/features/tls_check.py` + `cache.py` (24h SQLite by `registered_domain`) | `B4` | Port 443 cert validity/hostname/age `<14d`; runs parallel with RDAP; cache-hit, timeout, and failure tests pass. |
| **B7** | Connect modules & secure API | `phishcore.analyze(url, signals, options)` (`I4`) + hardened `backend/app.py` + `GET /dashboard` + `tests/test_api_security.py` | `A4`, `B3–B5`, `C2`, `C2b` | HTTP/HTTPS only; rejects private/loopback/link-local IPs & DNS rebinding before outbound lookups; payload limit + strict CORS tested. |
| **B8** | Offline snapshot support & speed | `options={"offline": True}` in `phishcore` + latency measurement | `B7`, `C5` | `eval/run_eval.py` evaluates saved snapshots with zero network calls; median `took_ms` and slow steps recorded. |
| **B9** | Optional ML integration | Config-flagged `model_proba` loader in `phishcore` *(Optional)* | `B8`, `C8` | Only started after rules + tests pass; when flag is off, rule-only outputs are bit-for-bit unchanged. |
| **B10** | Document & freeze backend | Backend section of `README.md`, config docs, clean-env test | `B7`, `B8` | Another teammate starts the server and runs all tests on a clean setup using only the docs. |

---

### Student C — Scoring Engine, Reference Data, Brand Matching & Evaluation

- **Owns:** `data/brands.json`, `data/allowlist.txt`, `backend/phishcore/features/brand.py`, `backend/phishcore/scoring/{__init__.py,rules.py,indicators.json,weights.json}`, `tests/test_scoring.py`, `eval/` (`collect.py`, `snapshot.py`, `run_eval.py`, `datasets/`, `snapshots/`, `results/`), Contracts `I3` & `I5`, optional `ml.py`, final report assembly.
- **Does NOT own:** Browser extension, Flask API (`app.py`, `/dashboard`), core URL/domain/TLS implementation.
- **Report Sections (PDF p. 18):** State of the art, scoring method, dataset & collection process, evaluation protocol, results, error analysis, ablation, limitations and future work.

| Task ID | Title | Owned Files / Deliverable | Dependencies (`Needs`) | Acceptance Criteria ("Done When") |
| --- | --- | --- | --- | --- |
| **C1** | Research phishing indicators | State-of-the-art summary + source-backed indicator table (8–10 sources) | None | Every indicator in `indicators.json` links to a source or is marked as an experimental project choice; weak clues flagged. |
| **C2** | Brand reference list & matcher | `data/brands.json` (20–30 brands) + `brand.py` + unit tests + `data/allowlist.txt` | None | Early basic version delivered end of Week 1; tests cover official domains, unrelated names, and misspellings/typos. |
| **C2b** *(formerly B6)* | Build scoring engine | `backend/phishcore/scoring/{__init__.py,rules.py,indicators.json,weights.json}` + `tests/test_scoring.py` | `I3`, `C2` | Reads `weights.json`, `indicators.json`, and `data/allowlist.txt`; applies `+15` combo bonus, allowlist cap `<=10` (bypassed on 3rd-party forms), cap `100`, ordered reasons; deterministic tests pass. |
| **C3** | Collect & label URL examples | `eval/collect.py` + raw labelled dataset (`I5`: URL, label, source, date) | `I5` agreement | Combines PhishTank/OpenPhish + Tranco + real bank/mail/uni login/deep pages; deduped; aims `>= 500`/class (reports actual count honestly). |
| **C4** | Create & freeze 70/30 split | `eval/datasets/dev.jsonl` (70%) + `heldout_test.jsonl` (30%) + split note | `C3` | Deduped; grouped by `registered_domain` so domains never cross splits; test set committed and frozen untouched. |
| **C5** | Collect safe page snapshots | `eval/snapshot.py` + `eval/snapshots/` (`I5` signal + domain/TLS facts) | `A3`, `B4`, `B5`, `C4` | Extracted in isolated VM/container (short timeouts, no creds); unreachable URLs counted honestly, never silently deleted. |
| **C6** | Build evaluation program | `eval/run_eval.py` + `eval/results/` (metrics JSON, confusion matrix, ROC PNG) | `B8`, `C2b`, `C5` | Calls `phishcore.analyze()` directly (no HTTP); reports Confusion Matrix, Recall, FPR, Precision, F1, AUC, median `took_ms`, **Allowlist ON vs OFF**; 1-command reproducible. |
| **C7** | Study mistakes & tune weights | `weights.json` v1 + `eval/results/tuning_log.md` | `C6` | Error analysis on `dev` only (FP/FN grouped by cause); every weight change has a logged reason and measured dev delta; held-out untouched. |
| **C8** | Optional ML experiment | `eval/ml.py` + dev cross-validation comparison table (`LogReg` / `RF`) *(Optional)* | `C6`, `C7` | Trains only on `dev`; compares against rule baseline with identical metrics; honestly reports if ML does not improve results. |
| **C9** | Final held-out eval & report | Final `heldout` metrics (run **once**), figures, assembled report | `A`, `B`, `C7` freeze | Held-out test run once after freeze; all report sections (`A`, `B`, `C`) reviewed; every reported number reproducible from a fresh clone. |

---

## 2. Milestone-by-Milestone Synchronization Matrix (`M1–M4`)

| Milestone / Week | Student A | Student B | Student C | Blocking Handoffs | Gate ("Must Be True Before Moving On") |
| --- | --- | --- | --- | --- | --- |
| **M1 — Week 1** *(Foundations)* | `A1` skeleton, `A2` 5-state mock popup, start `I2` | `B1` dummy Flask API (`/health`, `/analyze`), agree `I1`/`I4`, start `I6` | `C1` research, `C2` v1 `brands.json` + `brand.py`, agree `I3`, start `C3` URL collection | **All freeze `I1–I5` examples**; `C2` unblocks `B3`/`A4` | `I1–I5` sample JSONs committed; mock popup & dummy Flask run; v1 brand module works; collection started. |
| **M2 — Week 2** *(First Working System)* | Finish `A3` (`I2`), `A4` `content.py`, `A5` JS URL checks, start `A6` | Finish `B2`/`B3` (`url.py` + `I6`), implement `B4`/`B5` (RDAP/TLS+cache) | Finish `C2`/`C3`, start `C2b` (`rules.py` + `indicators.json`), `C4` **freeze 70/30 split**, start `C5` snapshots | `B2` (`I6`) unblocks `A5`; `B1`+`A3` unblock `A6`; `C4` freezes `heldout_test` | Extension calls live API; URL/content unit tests & `I6` Python+JS vectors pass; dataset v1 & 70/30 split recorded. |
| **M3 — Week 3** *(Eval & Hardening)* | Finish `A6`/`A7` popup, test normal & offline/unknown states, help validate `C5` | Finish `B7`/`B8`, integrate `C2b`, harden SSRF/CORS, `GET /dashboard`, offline mode | Finish `C2b` (`rules.py`+`indicators.json`+`weights.json`+`test_scoring.py`), `C5`/`C6`/`C7`, run dev eval, tune `weights.json` on **dev only** | **`C2b` unblocks `B7`**; `B8` unblocks `C6`; `C7` freezes `weights.json` | Offline eval runs in 1 command; reproducible dev metrics + Allowlist ON/OFF logged; API rejects unsafe SSRF URLs. |
| **M4 — Week 4** *(Finish & Soutenance)* | `A8` usability test (`5×3`), `A9` packaging & **Replay Demo Mode** | `B9` *(optional ML)*, `B10` docs & clean-setup backend freeze | `C8` *(optional ML)*, `C9` **1× held-out run** & report assembly | Freeze code + weights BEFORE `C9` final held-out run | Held-out eval done once; report reviewed by A/B/C; fresh-clone install passes; demo + Replay backup rehearsed. |

> **Schedule Adjustment Rule (Refined Plan p. 19):** If behind schedule, always protect a working rule-based extension + hardened API + `phishcore` + clean held-out evaluation. **Drop optional ML (`B9`/`C8`) before sacrificing tests or the held-out protocol.**

---

## 3. Priority Triage (`Must-Have` vs `Should-Have` vs `Optional`)

| Priority | Deliverable / Feature | Decision |
| --- | --- | --- |
| **MUST-HAVE** | MV3 extension loads, badge updates, popup displays readable level + score + reasons | Required (`A1, A2, A6, A7`) |
| **MUST-HAVE** | Privacy-safe `I2` content extraction + URL checks verified by `I6` (`>= 40` vectors) | Required (`A3–A5, B2–B3`) |
| **MUST-HAVE** | Flask API + single shared `phishcore.analyze()` + scoring engine + SSRF/scheme/CORS/size hardening | Required (`B1, B7, C2b`) |
| **MUST-HAVE** | Safe `unknown` / `offline` handling (missing info never presented as safe) | Required (`A2, A6, B4, B5`) |
| **MUST-HAVE** | Labelled dataset (deduped, domain-grouped 70/30 split) + reproducible `eval/run_eval.py` | Required (`C3, C4, C6`) |
| **SHOULD-HAVE** | Parallel RDAP/WHOIS + TLS port 443 checks with 3s timeout & 24h SQLite cache | Include (`B4, B5`) |
| **SHOULD-HAVE** | Curated `brands.json` (20–30 brands) + `brand.py` + `data/allowlist.txt` ON/OFF comparison | Include (`C2, C6`) |
| **SHOULD-HAVE** | Offline feature snapshots (`C5`), Popup Replay Mode (`A9`), Flask `GET /dashboard` monitor | Strongly recommended for reproducible eval & safe *soutenance* |
| **OPTIONAL** | `scikit-learn` classifier (`LogReg` / `RF`) behind `model_proba` flag (`B9, C8`) | Only after rule-based baseline & eval pass |
| **OPTIONAL** | Full-page blocking warning interstitial | Popup + badge suffices for v1 |
| **OPTIONAL** | Firefox packaging (`web-ext`) | Target Chromium/Edge MV3 first |

---

## 4. Evaluation Protocol & Final Course Deliverables Checklist

### Required Evaluation Outputs (`C6`, `C7`, `C9`)
- **Metrics:** Confusion Matrix (`TP`, `FN`, `FP`, `TN`), Detection Rate / **Recall** (`TP/(TP+FN)`), **False-Positive Rate** (`FP/(FP+TN)`, target `<= 2%` to investigate and explain if higher), **Precision**, **F1**, **ROC Curve & AUC**, and median `took_ms`.
- **Mandatory Integrity Disclosures:**
  - Dataset sources, collection dates, exact class counts, deduplication & domain-grouped 70/30 split method.
  - Count of unreachable URLs (never silently dropped).
  - Side-by-side **Allowlist ON vs. Allowlist OFF** comparison (proves Tranco test samples aren't masking false positives).
  - Ablation / error analysis on `dev` (`C7`) and honest comparison if optional ML (`C8`) was tested.

### Final Course Submission & *Soutenance* Checklist (`Sujet-1` p. 2 & Refined Plan p. 25)
- [ ] **Git Repository (`kito-sql/LinkShield`):** Complete source code (`extension/`, `backend/`, `data/`, `tests/`, `testvectors/`, `eval/`), clean `.gitignore`, `README.md` verified on a fresh clone.
- [ ] **Technical Report:** Co-authored by Students A, B, and C covering problem, architecture, 19 indicators, scoring, privacy/security boundaries, usability findings (`5×3`), evaluation protocol, TP/FP/Recall/FPR/Allowlist ON-OFF results, ablation, and limitations.
- [ ] **Presentation Slides:** Concise summary of architecture, key decisions, results, and honest limitations.
- [ ] **Rehearsed 4-Step Live Demo (*Soutenance*):**
  1. Trusted website → `low` risk badge/popup.
  2. Legitimate login page (bank/mail/university) → password field alone does not trigger phishing.
  3. **Replay Demo Mode** saved phishing example → `likely_phishing`, Top 3 plain-English reasons + Flask `GET /dashboard` telemetry & eval charts *(zero live malicious sites opened!)*.
  4. Stop Flask backend → extension visibly reports `offline` / unavailable (never green/safe).
