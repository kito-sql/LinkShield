/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * What this file does:
 *   This script runs when the user clicks the extension icon to open the popup.
 *   It asks background.js for the current tab's result (or lets the user switch
 *   between saved mock/replay examples), displays the risk level and numeric score,
 *   lists the top 3 reasons first, and hides extra details inside a toggle button.
 *
 * Connects with / Outputs:
 *   - Reads state from: extension/background.js (or built-in Replay/Mock fixtures)
 *   - Updates HTML elements inside: extension/popup/popup.html
 *   - Expects response fields matching Contract I1 (score, level, reasons, unknown)
 *
 * Key beginner rule:
 *   Build Mock Mode / Replay Mode first so you can test all 5 popup states
 *   (low, suspicious, likely_phishing, unknown, offline) even before Student B's
 *   Flask server is running — and reuse Replay Mode for a safe live defense demo.
 */
