# LinkShield — How Everything Fits Together (Beginner Guide)

Welcome to **LinkShield**! This guide explains how the whole project works in plain, everyday English so you never feel lost.

> **Good news before you start:** Every starter file in this repository already has a friendly comment at the top telling you who owns it, what it does, what files it connects to, and the main rule to watch out for.

---

## 1. The Big Picture (In Plain Words)

Imagine a friend looking over your shoulder while you browse the web:

1. You open a webpage in Microsoft Edge or Chrome.
2. Our **browser extension** (built by **Student A**) peeks at a few safe clues on the page—like whether there is a password box—without ever reading what you type.
3. The extension sends the web address (URL) and those safe clues to a **local Python server** running on your own computer (built by **Student B**).
4. The Python server checks the web address, how old the website domain is, and whether its security certificate is valid, while using brand lists and the scoring engine built by **Student C**.
5. The server adds up risk points (`0` to `100`) and sends back a simple label (**Low**, **Suspicious**, or **Likely Phishing**) plus plain-English reasons (like *"Your password form sends data to a different website"*).
6. Later, an **offline testing script** runs the exact same Python brain on hundreds of saved examples to measure how accurate our detector is.

### One Golden Rule: One Brain (`phishcore`)

All scoring rules live in **one shared Python folder** called `backend/phishcore/`.
- The live server uses `phishcore`.
- The offline testing script uses the exact same `phishcore`.
Why? So you never end up testing one set of rules while the browser runs a different set!

---

## 2. Quick Glossary (No Confusing Jargon)

Whenever you see one of these terms in the code, here is what it actually means:

| Term | Plain-English Meaning |
| --- | --- |
| **MV3 (Manifest V3)** | The modern rulebook that Chrome and Edge require for browser extensions. |
| **DOM** | The live structure of a webpage (its forms, links, buttons, and titles) that JavaScript can read inside the browser. |
| **JSON** | A simple text format (like `{ "score": 25 }`) used by JavaScript and Python to send data to each other. |
| **Public Suffix List (PSL)** | A master list of real domain endings like `.com`, `.co.uk`, and `.gouv.fr`. It stops our code from mistaking `co.uk` for the main website name in `login.paypal.co.uk` (the real registered domain is `paypal.co.uk`). |
| **Punycode (`xn--`)** | A way to write non-English letters in web addresses. Attackers sometimes swap in look-alike letters (like a Cyrillic `а` instead of Latin `a`), which turns the domain into `xn--...`. |
| **RDAP / WHOIS** | Public phonebooks that tell you *when* a website domain was created. Scammers often use brand-new domains (`< 30` days old). **RDAP** is the newer JSON version; **WHOIS** is the older text version. |
| **TLS / HTTPS Certificate** | The digital ID card that encrypts your connection (the browser padlock). **Important:** Scammers can get free certificates in 30 seconds, so a padlock means *encrypted*, NOT *safe*! We only flag broken, mismatched, or brand-new certificates. |
| **CORS** | A browser safety rule that blocks random webpages from calling local servers unless the server says *"this extension is allowed to talk to me."* |
| **SSRF** | A security bug where someone tricks your Python server into connecting to private local addresses (like `127.0.0.1` or `192.168.1.1`) instead of real public websites. |
| **Allowlist** | A list of well-known popular websites (like `google.com` or `wikipedia.org`) used to avoid false alarms—unless a form tries to send passwords to another domain. |
| **70/30 Split** | Splitting our saved dataset into **70% practice examples** (for tuning points) and **30% locked exam examples** (used only once at the very end for an honest final grade). |

---

## 3. How Data Moves Through LinkShield

```mermaid
flowchart LR
    subgraph Browser["1. In Your Browser (Student A)"]
        Page["Visited Webpage"] -->|"Reads safe clues only"| CS["extension/content.js"]
        CS -->|"Page clues"| BG["extension/background.js"]
        JSURL["extension/lib/urlFeatures.js<br/>(Quick local hint)"] --> BG
        BG <-->|"Shows result"| POP["extension/popup/<br/>(Score + Top 3 reasons)"]
    end

    subgraph Server["2. On Your Computer (Student B — Server & Lookups)"]
        API["backend/app.py<br/>(Checks safety rules first)"] --> CORE["backend/phishcore/<br/>(The ONE scoring brain)"]
        API --> DASH["backend/templates/dashboard.html<br/>(Live monitor at /dashboard)"]
        CORE --> URL["features/url.py (B)"]
        CORE --> CON["features/content.py (A)"]
        CORE --> BRD["features/brand.py (C)"]
        CORE --> NET["whois_age.py + tls_check.py (B)<br/>(3s limit + 24h cache)"]
        URL & CON & BRD & NET --> RULES["scoring/rules.py (C)<br/>(Adds points & writes reasons)"]
    end

    subgraph Testing["3. Scoring, Data & Offline Check (Student C)"]
        DATA["data/brands.json<br/>data/allowlist.txt<br/>scoring/weights.json + indicators.json"] --> BRD & RULES
        EVAL["eval/run_eval.py<br/>(Calls phishcore directly)"] --> CORE
    end

    BG -->|"Sends URL + clues (4s max wait)"| API
```

### Step-by-Step Flow

1. **Visit & Collect:** You open a webpage. `content.js` checks if there is a password box, where forms send data, the page title, hidden frames, and external links.
2. **Send:** `background.js` sends the URL + clues to `http://127.0.0.1:5000/api/v1/analyze` and waits at most **4 seconds**.
3. **Safety Check First:** `app.py` makes sure the URL starts with `http://` or `https://` and does **not** point to your own computer or private Wi-Fi network (SSRF protection).
4. **Analyze:** `phishcore` runs Student B's URL checks, Student A's content rules, Student C's brand checks, and (if not already saved in our 24-hour SQLite cache) checks domain age and the TLS certificate in parallel with a **3-second** time limit.
5. **Score & Explain:** Student C's `scoring/rules.py` adds up the points from `weights.json`, looks up friendly sentences from `indicators.json`, and returns the score + Top 3 reasons.
6. **Display:** The popup shows the risk level in words, the score, and the reasons. If the server is off or a lookup timed out, it tells you honestly (**Offline** or **Unknown**)—never pretending the page is safe.

---

## 4. Complete File-by-File Guide (By Student)

Every single code file in LinkShield belongs to one main student. Open your files in order—each file already has a guide comment at the top!

### Student A — Browser Extension & Page Clues

*You build what runs inside Edge/Chrome, reads safe page clues, and turns those clues into Python indicators.*

| File | What It Does (In Plain Words) | Connects With |
| --- | --- | --- |
| `extension/manifest.json` | The extension's ID card. Tells Edge/Chrome its name, permissions, popup, and scripts. | Browser loads `background.js`, `content.js`, `popup.html` |
| `extension/content.js` | Runs inside the webpage to check if a password box, external form, hidden frame, or off-domain links exist. **Never** reads what you type! | Sends `I2` clues to `background.js` |
| `extension/lib/urlFeatures.js` | JavaScript copy of simple URL checks for instant hints while waiting on Python. Must match Python on test cases, and **never** creates a competing score. | Called by `background.js`; tested by `tests/test_url_js.mjs` |
| `extension/background.js` | The traffic controller. Listens for new tabs, gets clues from `content.js`, calls Flask with a 4-second timeout, saves tab results, and sets the badge icon. | Calls `POST /api/v1/analyze`; talks to `popup.js` |
| `extension/popup/popup.html` | The layout of the small window that opens when you click the LinkShield icon (score, level, Top 3 reasons, Details drawer, Replay Demo button). | Styled by `popup.css`; powered by `popup.js` |
| `extension/popup/popup.css` | Colors, badges, symbols, and clean spacing so warnings are easy to read even for color-blind users. | Styles `popup.html` |
| `extension/popup/popup.js` | Asks `background.js` for the current tab's result, fills in the score and Top 3 reasons, and handles Replay Demo mode + Offline warnings. | Talks to `background.js` |
| `backend/phishcore/features/content.py` | Python rules that turn Student A's page clues (password box, 3rd-party form, brand mismatch, hidden frames, >50% external links) into indicator IDs. | Called by `phishcore/__init__.py`; tested by `tests/test_content.py` |
| `tests/test_content.py` | Automated tests checking your `content.py` rules with fake page clue examples (no browser needed). | Tests `features/content.py` |
| `tests/test_url_js.mjs` | Node test runner checking that `urlFeatures.js` gets the exact same answers as Python on the 40+ shared test URLs. | Reads `testvectors/url_features.json`; tests `lib/urlFeatures.js` |

### Student B — Python Backend, Core Lookups, Security & Live Monitor

*You build the Flask server, the `phishcore` coordinator, URL/domain-age/certificate checks, caching, and the live monitoring page.*

| File | What It Does (In Plain Words) | Connects With |
| --- | --- | --- |
| `requirements.txt` | The shopping list of Python packages (`Flask`, `tldextract`, `python-whois`, `pytest`, etc.) installed into `.venv`. | Used by `uv pip install -r requirements.txt` |
| `backend/__init__.py` | Tells Python that `backend/` is an importable folder ("package"), so scripts can load files from inside it cleanly. | Marks `backend/` package |
| `backend/app.py` | The local Flask web server (`GET /health`, `POST /api/v1/analyze`, `GET /dashboard`). Checks URL safety (SSRF/CORS/size limits) before calling `phishcore`. | Called by `background.js`; calls `phishcore.analyze()` |
| `backend/templates/dashboard.html` | A single-page live monitoring screen (`http://127.0.0.1:5000/dashboard`) showing recent scans, speed (`took_ms`), cache hits, `unknown` counts, and eval charts—no React/Vite needed! | Served by `backend/app.py` |
| `backend/phishcore/__init__.py` | The main `analyze(url, signals, options)` function (and package marker for `phishcore/`). Coordinates Student B's URL/age/TLS checks, Student A's content rules, and Student C's brand & scoring modules. | Called by `app.py` and `eval/run_eval.py` |
| `backend/phishcore/cache.py` | A small local SQLite file that remembers domain age and TLS results for **24 hours** so repeated visits stay fast. | Used by `whois_age.py` / `tls_check.py` / `__init__.py` |
| `backend/phishcore/features/__init__.py` | Tells Python that `features/` is an importable subfolder so `phishcore` can import `url.py`, `content.py`, `brand.py`, `whois_age.py`, and `tls_check.py`. | Marks `features/` package |
| `backend/phishcore/features/url.py` | Reads the URL carefully using the Public Suffix List (`tldextract`) to spot raw IP addresses, `@` traps, `xn--` look-alike names, deep subdomains, long URLs, lure words, and risky endings. | Called by `phishcore`; tested by `tests/test_url.py` |
| `backend/phishcore/features/whois_age.py` | Looks up when a domain was registered (RDAP first, WHOIS backup, 3-second limit). If the lookup fails or is hidden, returns `unknown`—never "safe". | Called by `phishcore`; tested by `tests/test_whois_tls.py` |
| `backend/phishcore/features/tls_check.py` | Connects to port 443 in parallel with the domain-age check (3-second limit) to catch missing, expired, self-signed, mismatched, or brand-new (`<14` days) HTTPS certificates. | Called by `phishcore`; tested by `tests/test_whois_tls.py` |
| `testvectors/url_features.json` | At least 40 example URLs (normal + tricky edge cases) with their expected answers so Python and JavaScript agree 100%. | Tested by `tests/test_url.py` & `tests/test_url_js.mjs` |
| `tests/test_url.py` | Checks `url.py` against all 40+ URLs in `testvectors/url_features.json`. | Tests `features/url.py` |
| `tests/test_whois_tls.py` | Uses fake/mocked network replies (so tests work offline in `< 1s`) to check young domains, old domains, expired certs, cache hits, and timeouts → `unknown`. | Tests `whois_age.py`, `tls_check.py`, `cache.py` |
| `tests/test_api_security.py` | Tries dangerous URLs (`127.0.0.1`, `192.168.1.1`, `169.254.169.254`, `file://`, huge JSON) to prove `app.py` blocks them before making any network calls. | Tests `backend/app.py` |

### Student C — Scoring Engine, Reference Data, Brand Clues & Testing

*You own the scoring engine (`scoring/`), brand & safe-website lists, labelled datasets, honest accuracy evaluation, and point-weight tuning.*

| File | What It Does (In Plain Words) | Connects With |
| --- | --- | --- |
| `data/brands.json` | Curated list of 20–30 well-known brands (banks, email, payment sites, university portal) with their official domains and keywords. | Read by `features/brand.py` |
| `data/allowlist.txt` | Plain list of popular trusted domains (e.g., from Tranco) used for the `<= 10` safeguard cap. | Read by `scoring/rules.py` |
| `backend/phishcore/features/brand.py` | Checks if a page title or URL mentions a brand from `brands.json` (including small typos) while hosted on a different domain. | Called by `phishcore` (`url.py` / `__init__.py`) |
| `backend/phishcore/scoring/__init__.py` | Tells Python that `scoring/` is an importable subfolder so `phishcore` can import `rules.py`. | Marks `scoring/` package |
| `backend/phishcore/scoring/rules.py` | Reads point values from `weights.json`, adds the `+15` combo bonus, applies the allowlist cap (`<=10`), caps total at `100`, picks the risk level, and sorts the Top reasons. | Called by `phishcore/__init__.py`; reads `indicators.json`, `weights.json`, `data/allowlist.txt`; tested by `tests/test_scoring.py` |
| `backend/phishcore/scoring/indicators.json` | Master list of the 19 indicator IDs and the plain-English sentences shown to users in the popup. | Read by `rules.py` and `content.py` |
| `backend/phishcore/scoring/weights.json` | Stores the point value for every indicator ID so weights can be tuned in one place without rewriting code. | Read by `scoring/rules.py` |
| `tests/test_scoring.py` | Checks score math, `+15` combo bonus, allowlist cap (`<=10`, bypassed on 3rd-party forms), `100` cap, and risk level names. | Tests `scoring/rules.py` |
| `eval/collect.py` | Downloads public phishing URLs (PhishTank/OpenPhish) and real legitimate URLs (including real login pages!), removes duplicates, and creates the domain-grouped **70% dev / 30% held-out test** split. | Saves to `eval/datasets/` |
| `eval/snapshot.py` | Safely saves page clues, domain age, and TLS facts once (inside an isolated VM/container) so we can still test phishing URLs after they go offline, and counts unreachable pages honestly. | Saves to `eval/snapshots/` |
| `eval/run_eval.py` | Runs `phishcore.analyze(..., options={"offline": True})` on saved snapshots and prints Confusion Matrix, Recall, False-Positive Rate, Precision, F1, ROC/AUC, speed, and **Allowlist ON vs OFF**. | Calls `phishcore`; writes to `eval/results/` |
| `eval/ml.py` | *(Optional — only if rule-based eval is finished)* Trains a simple scikit-learn model on the 70% dev data to see if ML improves on the rules. | Saves optional model used behind flag in `phishcore` |

---

## 5. The 19 Starting Clues & How the Score Works

Each clue adds points when triggered. **No single weak clue** (like having a password box or a long URL) makes a page "phishing" on its own.

### Starting Points Table

| Group | What We Check | Points | Plain-English Meaning |
| --- | --- | --- | --- |
| **Web Address (URL)** | IP address instead of name | `+25` | Address looks like `http://192.0.2.5/login` instead of a domain |
| | Punycode (`xn--`) or mixed alphabets | `+20` | Look-alike characters trying to imitate a real site |
| | Brand name in subdomain/path only | `+20` | e.g., `paypal.com.evil.example` |
| | `@` symbol in the address | `+10` | Browser ignores everything before `@` and goes to the host after `@` |
| | More than 3 subdomain levels | `+8` | Unusually deep address like `a.b.c.d.evil.com` |
| | Lure words (`login`, `verify`, `update`) | `+5` | Common words in phishing links (weak clue alone) |
| | URL longer than 75 characters | `+5` | Very long web address (weak clue alone) |
| | Risky domain ending (TLD) | `+5` | Domain suffix on a maintained suspicious ending list |
| **Connection** | Uses `http://` instead of `https://` | `+10` | Unencrypted page *(valid HTTPS gives `0`, never minus points)* |
| **Domain Age** | Registered `< 30` days ago | `+25` | Brand-new website (strong phishing clue) |
| | Registered `30–180` days ago | `+10` | Fairly young domain |
| | WHOIS/RDAP failed or hidden | `+5` | Could not verify age (`unknown`—never treated as safe!) |
| **Certificate (TLS)** | Missing, expired, self-signed, or wrong name | `+15` | Broken or mismatched HTTPS certificate |
| | Certificate issued `< 14` days ago | `+5` | Very recent certificate (weak clue—real sites renew too) |
| **Page Content** | Password field exists | `+10` | Page asks for a password (normal login pages do too!) |
| | Form sends data to another domain | `+25` | Typed password goes to a completely different website |
| | Page claims a brand on the wrong domain | `+25` | Title/text says "ExampleBank" on an unrelated site |
| | Hidden iframe | `+5` | Invisible embedded frame |
| | Over 50% of links leave this domain | `+5` | Most links point elsewhere |

### Combining Points into a Risk Level

1. **Add points** for all clues that fired (using `weights.json`).
2. **Danger Combo (`+15`):** Add `+15` extra points if a **password field** appears together with either a **domain `< 30` days old** OR a **brand mismatch**.
3. **Popular Website Safeguard (`<= 10`):** If the main registered domain is on `data/allowlist.txt` **AND** no form sends data to a third-party domain, cap the score at `10`.
4. **Max Score (`100`):** Cap the final score at `100`.
5. **Risk Levels:**
   - `0–29` → **Low Risk** (`"low"`)
   - `30–59` → **Suspicious** (`"suspicious"`)
   - `60–100` → **Likely Phishing** (`"likely_phishing"`)

---

## 6. Shared Agreements (`I1–I6`), Safety & UI Rules

Before writing code, all three students agree on six fixed formats saved in [`docs/interfaces/README.md`](interfaces/README.md):
- **`I1`**: What the extension sends to Flask (`url` + `content`) and what Flask sends back (`score`, `level`, `reasons`, `unknown`, `model_proba`, `took_ms`).
- **`I2`**: Exact 6 fields `content.js` extracts from the webpage (`has_password_field`, `form_action_domains`, `title`, `brand_hits`, `hidden_iframes`, `offdomain_link_ratio`).
- **`I3`**: Stable clue IDs (`indicators.json`) + tunable point numbers (`weights.json`).
- **`I4`**: `phishcore.analyze(url, signals, options)` function used by both Flask and offline evaluation.
- **`I5`**: Saved dataset row format (URL, label, source, date, saved page/domain/TLS facts).
- **`I6`**: Shared `testvectors/url_features.json` (`>= 40` URLs) that both Python and JavaScript must pass.

### Non-Negotiable Safety, Privacy & UI Rules

- **No password spying:** `content.js` never reads `<input>.value`, keystrokes, cookies, or browsing history.
- **No fake phishing pages:** Test only public dataset URLs (PhishTank/OpenPhish/Tranco). Never build or host a phishing page.
- **Keep `app.py` safe (SSRF guard):** Reject non-`http`/`https` links and private/loopback IPs (`127.0.0.1`, `192.168.x.x`, `169.254.169.254`) *before* making any network lookup.
- **Two lightweight UIs (no React/Vite needed):**
  1. **Extension Popup + Badge:** Shows risk words + symbol & color + numeric score + Top 3 plain-English reasons + Details drawer + honest Offline/Unknown states + **Replay Demo Mode** for safe live *soutenance* demos.
  2. **Flask Monitor (`GET /dashboard`):** Single HTML page served by Flask showing recent scans, speed (`took_ms`), cache hit rate, `unknown` rate, and evaluation charts.
