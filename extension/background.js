/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * What this file does:
 *   This is the "background service worker" — a helper script that runs quietly
 *   behind the scenes in Microsoft Edge or Chrome even when the popup is closed.
 *   When you open a webpage, it collects the URL and page signals, asks the local
 *   Python server for a risk score, saves the answer for that tab, and updates the
 *   extension's toolbar badge color and short text.
 *
 * Connects with / Outputs:
 *   - Receives page clues from: extension/content.js (Contract I2)
 *   - Uses quick local URL checks from: extension/lib/urlFeatures.js
 *   - Sends JSON to: POST http://127.0.0.1:5000/api/v1/analyze (Contract I1)
 *   - Sends the finished result (or offline/mock fixture) to: extension/popup/popup.js
 *
 * Key beginner rule:
 *   Set a short request timeout (around 4 seconds). If the Python backend is turned
 *   off or unreachable, NEVER show green or pretend the page is safe — show an
 *   honest "offline" or "unknown" status instead.
 */
