/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * What this file does:
 *   This file checks simple clues directly inside a website address (URL) using
 *   JavaScript — for example: whether the address is a raw IP number, uses an "@"
 *   symbol, has Punycode ("xn--") look-alike letters, is over 75 characters long,
 *   or has too many subdomains. It lets the extension show a quick hint right away
 *   while waiting for the Python backend.
 *
 * Connects with / Outputs:
 *   - Called by: extension/background.js (for quick local browser hints)
 *   - Tested against: testvectors/url_features.json (Contract I6, written by Student B)
 *     via tests/test_url_js.mjs so JavaScript and Python agree on every URL.
 *
 * Key beginner rule:
 *   NEVER create a second, separate risk score here. The Python backend (phishcore)
 *   is the ONLY final scoring authority. Do not use a naive ".split('.')" to guess
 *   the main domain name because multi-part endings like ".co.uk" will break.
 */
