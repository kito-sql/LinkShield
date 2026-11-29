"""
Owner: Student C (Data, Brands & Evaluation)

What this file does:
    Builds safe, reproducible Contract I5 offline snapshots from saved HTML
    pages (or optional isolated live fetches). Extracts Contract I2 page signals
    using BeautifulSoup without ever reading input values, and records domain
    age / TLS facts so `eval/run_eval.py` can run 100% offline.

Connects with / Outputs:
    - Reads URLs from: eval/datasets/*.jsonl
    - Uses: backend/phishcore/features/brand.py for brand keyword detection
    - Writes saved snapshots and summary to: eval/snapshots/

Key beginner rule (Safety & Honesty):
    Only visit approved public dataset URLs inside an isolated VM or container with
    short timeouts, no real passwords, and no downloads. Count and report URLs that
    could not be reached instead of silently deleting them.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.phishcore.features.brand import load_brands
from eval.collect import extract_registered_domain, load_jsonl, save_jsonl

DEFAULT_SNAPSHOTS_DIR = Path(__file__).resolve().parent / "snapshots"


def _is_hidden_style(style: str) -> bool:
    s = (style or "").lower()
    if re.search(r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)\b", s):
        return True
    if re.search(r"(?:^|;)\s*opacity\s*:\s*0(?:\.0+)?(?:\s*!important)?\s*(?:;|$)", s):
        return True
    for match in re.finditer(
        r"(?:^|;)\s*(?:width|height)\s*:\s*(\d+)(?:\.\d+)?\s*(?:px)?(?:\s*!important)?\s*(?:;|$)",
        s,
    ):
        if int(match.group(1)) <= 2:
            return True
    return False


def _is_tiny_dimension(raw: Any) -> bool:
    val = str(raw or "").strip().lower()
    if val.endswith("px"):
        val = val[:-2].strip()
    return val.isdigit() and int(val) <= 2


def _resolve_url(raw: str, base_url: str) -> str:
    if base_url:
        return urljoin(base_url, raw)
    if raw.startswith("//"):
        return f"https:{raw}"
    return raw


def extract_signals_from_html(html: str, page_url: str) -> dict[str, Any]:
    """Extract Contract I2 DOM signals from raw HTML safely (never reads input values)."""
    soup = BeautifulSoup(html or "", "html.parser")
    page_reg = extract_registered_domain(page_url)

    # 1. has_password_field (only inspects type/autocomplete attributes, never value)
    has_password = False
    for inp in soup.find_all("input"):
        input_type = str(inp.get("type") or "").strip().lower()
        autocomplete = str(inp.get("autocomplete") or "").strip().lower()
        ac_tokens = set(autocomplete.split())
        if input_type == "password" or bool(ac_tokens & {"current-password", "new-password"}):
            has_password = True
            break

    # 2. form_action_domains (unique third-party registered domains)
    form_domains: set[str] = set()
    for form in soup.find_all("form"):
        action = str(form.get("action") or "").strip()
        if (
            not action
            or action.startswith("#")
            or action.lower().startswith(("javascript:", "mailto:", "tel:", "data:"))
        ):
            continue
        resolved_action = _resolve_url(action, page_url)
        parsed_action = urlparse(resolved_action)
        if parsed_action.scheme.lower() in ("http", "https") and parsed_action.hostname:
            action_reg = extract_registered_domain(resolved_action)
            if action_reg and (not page_reg or action_reg != page_reg):
                form_domains.add(action_reg)

    # 3. title
    title_tag = soup.find("title")
    title = title_tag.get_text(" ", strip=True)[:200] if title_tag else ""

    # 4. brand_hits from title + visible text
    body_text = soup.get_text(" ", strip=True)[:4000].lower()
    inspect_text = f"{title.lower()} {body_text}"
    brand_hits: list[str] = []
    for brand in load_brands():
        name = brand["name"]
        for kw in brand.get("keywords", ()):
            if len(kw) >= 4 and kw in inspect_text:
                brand_hits.append(name)
                break

    # 5. hidden_iframes (dimensions <= 2px match content.js / content.py)
    hidden_iframes = 0
    for iframe in soup.find_all("iframe"):
        style = str(iframe.get("style") or "")
        if (
            _is_hidden_style(style)
            or iframe.has_attr("hidden")
            or _is_tiny_dimension(iframe.get("width"))
            or _is_tiny_dimension(iframe.get("height"))
        ):
            hidden_iframes += 1

    # 6. offdomain_link_ratio (resolve relative and protocol-relative links against page_url)
    total_http_links = 0
    offdomain_links = 0
    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href") or "").strip()
        if (
            not href
            or href.startswith("#")
            or href.lower().startswith(("javascript:", "mailto:", "tel:", "data:"))
        ):
            continue
        resolved_href = _resolve_url(href, page_url)
        parsed_href = urlparse(resolved_href)
        if parsed_href.scheme.lower() not in ("http", "https") or not parsed_href.hostname:
            continue
        total_http_links += 1
        link_reg = extract_registered_domain(resolved_href)
        if link_reg and page_reg and link_reg != page_reg:
            offdomain_links += 1

    ratio = round(offdomain_links / total_http_links, 4) if total_http_links > 0 else 0.0

    return {
        "has_password_field": has_password,
        "form_action_domains": sorted(form_domains),
        "title": title,
        "brand_hits": sorted(set(brand_hits)),
        "hidden_iframes": hidden_iframes,
        "offdomain_link_ratio": ratio,
    }


def _is_safe_public_url(url: str) -> bool:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.strip().lower()
    if host in ("localhost", "localhost.localdomain"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return True


def snapshot_records(
    records: list[dict[str, Any]],
    *,
    html_dir: Path | None = None,
    html_map: dict[str, str] | None = None,
    live: bool = False,
    timeout: float = 4.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Populate Contract I5 signals/offline_facts from local HTML or isolated live fetch.

    Unreachable URLs are ALWAYS preserved with ``reachable=False`` and counted honestly.
    """
    updated: list[dict[str, Any]] = []
    html_lookup = dict(html_map or {})

    for idx, rec in enumerate(records):
        item = dict(rec)
        url = item["url"]

        html_content: str | None = html_lookup.get(url)
        if html_content is None and html_dir is not None:
            candidate = html_dir / f"{idx}.html"
            if candidate.exists():
                html_content = candidate.read_text(encoding="utf-8", errors="replace")

        if html_content is not None:
            item["reachable"] = True
            item["signals"] = extract_signals_from_html(html_content, url)
            if not item.get("offline_facts"):
                is_https = urlparse(url).scheme.lower() == "https"
                item["offline_facts"] = {
                    "domain_age_days": None,
                    "whois_status": "unknown",
                    "tls_valid": True if is_https else False,
                    "tls_age_days": None,
                    "tls_status": "ok" if is_https else "missing",
                }
        elif live:
            if not _is_safe_public_url(url):
                item["reachable"] = False
                item["signals"] = None
            else:
                import requests

                try:
                    resp = requests.get(url, timeout=timeout, allow_redirects=True)
                    if resp.status_code < 400 and resp.text:
                        item["reachable"] = True
                        item["signals"] = extract_signals_from_html(resp.text, url)
                    else:
                        item["reachable"] = False
                        item["signals"] = None
                except Exception:
                    item["reachable"] = False
                    item["signals"] = None

        updated.append(item)

    total = len(updated)
    reachable_count = sum(1 for r in updated if r.get("reachable", False))
    unreachable_count = total - reachable_count
    summary = {
        "total": total,
        "reachable_count": reachable_count,
        "unreachable_count": unreachable_count,
        "unreachable_rate": round(unreachable_count / total, 4) if total else 0.0,
    }
    return updated, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Contract I5 offline feature snapshots.")
    parser.add_argument("--dataset", type=Path, required=True, help="Input Contract I5 .jsonl dataset.")
    parser.add_argument("--out", type=Path, default=DEFAULT_SNAPSHOTS_DIR / "snapshots.jsonl", help="Output .jsonl path.")
    parser.add_argument("--html-dir", type=Path, default=None, help="Directory of saved <index>.html files.")
    parser.add_argument("--live", action="store_true", help="Fetch live pages (isolated environment only).")
    parser.add_argument("--timeout", type=float, default=4.0, help="HTTP timeout in seconds for --live.")
    args = parser.parse_args(argv)

    records = load_jsonl(args.dataset)
    updated, summary = snapshot_records(
        records,
        html_dir=args.html_dir,
        live=args.live,
        timeout=args.timeout,
    )
    save_jsonl(updated, args.out)
    summary_path = args.out.with_suffix(".summary.json")
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({"out": str(args.out), **summary}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
