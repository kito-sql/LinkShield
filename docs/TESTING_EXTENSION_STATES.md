# Testing LinkShield Extension States & Page Blocking

This guide explains how to safely view all **4 phishing risk states** in the LinkShield extension popup and how to test **automatic page blocking (`score >= 80`)** without visiting real phishing websites.

---

## 1. Viewing the 4 Extension Popup States (`?demo=` Fixtures)

[popup.js](../extension/popup/popup.js) includes built-in safe fixtures (`DEMO_FIXTURES`) triggered by the `?demo=` query parameter. These make **zero network requests** and render the final score immediately.

### Available States

| State | Query Parameter | Score | Risk Badge | Screenshot |
| --- | --- | --- | --- | --- |
| **Low Risk** | `?demo=low` | `10 / 100` | `✓ Low Risk` (Green) | [score_low.png](screenshots/score_low.png) |
| **Suspicious** | `?demo=suspicious` | `40 / 100` | `! Suspicious` (Amber) | [score_suspicious.png](screenshots/score_suspicious.png) |
| **Likely Phishing** | `?demo=likely_phishing` | `100 / 100` | `✕ Likely Phishing` (Red) | [score_likely_phishing.png](screenshots/score_likely_phishing.png) |
| **Partial / Unknown** | `?demo=unknown` | `20 / 100` | `✓ Low Risk` + `Verification Incomplete` | [score_unknown.png](screenshots/score_unknown.png) |

*(An additional `?demo=offline` state is also available to preview the **Backend Unavailable** banner.)*

### Option A: Open via a Local Static Server (Recommended for Screenshots)

1. Start a temporary HTTP server serving `extension/`:

   ```powershell
   .\.venv\Scripts\python.exe -m http.server 8765 --bind 127.0.0.1 --directory extension
   ```

2. Open any of the 4 states in Microsoft Edge or Google Chrome:

   - `http://127.0.0.1:8765/popup/popup.html?demo=low`
   - `http://127.0.0.1:8765/popup/popup.html?demo=suspicious`
   - `http://127.0.0.1:8765/popup/popup.html?demo=likely_phishing`
   - `http://127.0.0.1:8765/popup/popup.html?demo=unknown`

3. *(Optional)* Open DevTools (`F12`) → **Toggle device toolbar** and set width to `372px` to match the exact extension popup width.

4. Stop the server with `Ctrl + C` when finished.

### Option B: Open Directly Inside the Installed Extension

1. Go to `chrome://extensions` or `edge://extensions`, enable **Developer mode**, click **Load unpacked**, and select `extension/`.
2. Copy the **Extension ID** shown on the LinkShield card.
3. Open `chrome-extension://<EXTENSION_ID>/popup/popup.html?demo=likely_phishing` (or replace `likely_phishing` with `low`, `suspicious`, or `unknown`).

---

## 2. Testing Live URL Scoring Safely (No Malicious Sites)

### Via the Extension's **Scan URL** Tab

1. Start the Flask backend:

   ```powershell
   .\.venv\Scripts\python.exe -m backend.app
   ```

2. Click the LinkShield toolbar icon and switch to the **Scan URL** tab.
3. Enter a harmless, non-existent/reserved URL that triggers URL-level indicators:
   - **High-risk test URL:** `http://paypal.com.login-verify.tk/auth/update-your-account-credentials-now`
   - **Low-risk test URL:** `https://example.org`

### Via the Monitoring Dashboard (`/dashboard`)

1. Open `http://127.0.0.1:5000/dashboard`.
2. Under **Quick URL Test**, click any of the one-click presets:
   - **Safe Login** (`score: 0–10`, Low)
   - **Phishing Sample** (offline snapshot replay)
   - **SSRF Guard** (`http://127.0.0.1:5000/admin` — verifies HTTP `400` SSRF protection)

---

## 3. Testing Automatic Page Blocking (`score >= 80`)

In [background.js](../extension/background.js), automatic page blocking triggers when:
- **Auto-block overlay** is enabled (`blockEnabled`, on by default), **and**
- `result.level === "likely_phishing"` and `result.score >= 80`.

When triggered, [blocage.js](../extension/blocage.js) disables all form inputs (`input`, `textarea`, `select`, `button`) and displays a full-screen red `<linkshield-block>` Shadow DOM overlay.

### Method 1: Trigger Blocking Directly via Service Worker DevTools (Fastest)

1. Load the unpacked extension and open a normal `https://` page in your browser (for example, `https://example.com`).
2. On `chrome://extensions` or `edge://extensions`, click **Inspect views: service worker** under **LinkShield**.
3. In the Service Worker **Console**, paste and run:

   ```js
   chrome.tabs.query({ active: true, windowType: "normal" }, (tabs) => {
     const tab = tabs[0];
     if (!tab) return console.error("No open normal browser tab found.");
     chrome.tabs.sendMessage(tab.id, {
       type: "BLOCK_PAGE",
       result: {
         score: 95,
         level: "likely_phishing",
         reasons: [
           {
             id: "test_block",
             points: 95,
             text: "Simulated high-risk page (>= 80)."
           }
         ]
       }
     });
   });
   ```

   > **Note:** `windowType: "normal"` is required so the query targets your browser tab instead of the focused DevTools window. If you have multiple browser windows open, you can target a specific tab with `{ url: "*://example.com/*" }`.

4. **Verify:**
   - The full-screen red **LinkShield** warning overlay covers `https://example.com`.
   - All page inputs/buttons are locked (`disabled = true`).
   - Clicking **Ignore & Proceed** in the popup (or toggling **Auto-block overlay** off) sends `UNBLOCK_PAGE` and restores the page.

### Method 2: Full End-to-End Backend-Triggered Block

Because [app.py](../backend/app.py) blocks `127.0.0.1` and `localhost` via SSRF protection, test the full `backend → background.js → blocage.js` chain against a harmless public URL:

1. Start the backend (`.\.venv\Scripts\python.exe -m backend.app`).
2. Temporarily modify `analyze()` in [backend/phishcore/__init__.py](../backend/phishcore/__init__.py) to return `"score": 90, "level": "likely_phishing"` for `https://example.com`.
3. Visit `https://example.com` in the browser—`background.js` will automatically call `POST /api/v1/analyze`, update the badge, and lock the page via `blocage.js`.
4. Revert the temporary change in `backend/phishcore/__init__.py` when finished.
