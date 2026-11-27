"""
Owner: Student B (Backend & Core)

What this file does:
    Inspects the HTTPS security certificate on port 443 of a public website to
    check whether the certificate is valid, matches the visited hostname, or
    was issued very recently (< 14 days ago). It runs in parallel with
    `whois_age.py` with a short ~3-second timeout.

Inputs / Outputs:
    - Inputs: A public `host` (already cleared by the SSRF private-IP guard)
      and scheme, or saved `offline_facts` when `options["offline"]` is `True`
      (Contract I4).
    - Outputs: Certificate status/age and triggered Contract I3 indicators
      (`tls_invalid_or_mismatch`, `tls_cert_lt_14d`), or `"tls"` added to
      `unknown[]` if the check times out or cannot connect.

Important beginner rule / pitfall:
    A valid HTTPS padlock does NOT mean a site is safe! Phishing sites easily
    get free HTTPS certificates (for example from Let's Encrypt), so a valid
    certificate gives 0 bonus/minus points—only broken/mismatched or brand-new
    (< 14d) certificates add points. Never treat a timed-out TLS check as safe
    (`unknown`), and never open a socket to a private or loopback IP (SSRF).
"""
