/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * What this file does:
 *   This is a "content script" — a small script that runs inside the webpage you are
 *   visiting so it can inspect the page's HTML structure (called the DOM).
 *   It checks safe technical clues like whether a password box exists, where forms
 *   send their data, the page title, hidden frames (iframes), and how many links
 *   point to other websites.
 *
 * Connects with / Outputs:
 *   - Reads the current webpage's structure (DOM).
 *   - Sends a small JSON object matching Contract I2 (docs/interfaces/I2_content_signals.json)
 *     to extension/background.js, which forwards it to the Python backend.
 *
 * Key beginner rule (Privacy):
 *   NEVER read what a user types into a form (never access input.value, passwords,
 *   or keystrokes), and NEVER send full page text or save browsing history.
 *   Always fall back to safe default values if a webpage has missing or unusual HTML.
 */
