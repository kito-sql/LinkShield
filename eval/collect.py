"""
Owner: Student C (Data, Brands & Evaluation)

What this file does:
    Downloads or ingests labelled phishing URLs (e.g. OpenPhish/PhishTank) and
    legitimate URLs (Tranco + real bank, email, and university login pages),
    normalizes and deduplicates them, and creates a domain-grouped 70% dev /
    30% held-out test split following Contract I5.

Connects with / Outputs:
    - Outputs JSON Lines (.jsonl) dataset files into: eval/datasets/
    - Every saved record follows Contract I5 (docs/interfaces/I5_dataset_record.json)
    - Consumed next by: eval/snapshot.py and eval/run_eval.py

Key beginner rule (Avoid Dataset Leakage):
    Remove duplicates FIRST, group URLs by their registered domain so related links
    never appear in both splits, include legitimate login/deep pages (not just
    homepages), and FREEZE the 30% held-out test set so you never tune rules on it.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import random
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import tldextract

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_DATASETS_DIR = Path(__file__).resolve().parent / "datasets"
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def extract_registered_domain(url: str) -> str:
    """Return PSL-extracted registered domain (or IP literal) for a URL."""
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        ext = _EXTRACTOR(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
        return host


def normalize_url(url: str) -> str:
    """Canonicalize URL for deduplication (lowercase scheme/host, strip fragment)."""
    raw = url.strip()
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "https").lower()
    netloc = (parsed.netloc or "").lower()
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))


def make_record(
    url: str,
    label: int,
    source: str,
    *,
    collected_at: str | None = None,
    split: str = "dev",
    reachable: bool = True,
    signals: dict[str, Any] | None = None,
    offline_facts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a Contract I5 dataset record."""
    if label not in (0, 1):
        raise ValueError(f"label must be 0 or 1, got {label!r}")
    if split not in ("dev", "heldout"):
        raise ValueError(f"split must be 'dev' or 'heldout', got {split!r}")

    clean_url = url.strip()
    ts = collected_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    facts = offline_facts or {
        "domain_age_days": None,
        "whois_status": "unknown",
        "tls_valid": None,
        "tls_age_days": None,
        "tls_status": "unknown",
    }
    return {
        "url": clean_url,
        "registered_domain": extract_registered_domain(clean_url),
        "label": int(label),
        "source": source,
        "collected_at": ts,
        "split": split,
        "reachable": bool(reachable),
        "signals": signals,
        "offline_facts": facts,
    }


def deduplicate_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Remove exact and near-identical duplicate URLs before splitting."""
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for rec in records:
        norm = normalize_url(rec["url"])
        if norm in seen:
            continue
        seen.add(norm)
        unique.append(rec)
    return unique


def domain_grouped_split(
    records: list[dict[str, Any]],
    dev_ratio: float = 0.7,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split records into 70% dev / 30% heldout grouped by registered_domain."""
    by_domain: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        dom = rec.get("registered_domain") or extract_registered_domain(rec["url"])
        by_domain[dom].append(dict(rec))

    # Stratify domain groups by majority label so both splits remain balanced
    pos_domains: list[str] = []
    neg_domains: list[str] = []
    for dom in sorted(by_domain):
        labels = [r["label"] for r in by_domain[dom]]
        if sum(labels) >= len(labels) / 2:
            pos_domains.append(dom)
        else:
            neg_domains.append(dom)

    rng = random.Random(seed)
    rng.shuffle(pos_domains)
    rng.shuffle(neg_domains)

    def _partition(doms: list[str]) -> tuple[list[str], list[str]]:
        if len(doms) <= 1:
            return doms, []
        n_dev = max(1, min(len(doms) - 1, round(len(doms) * dev_ratio)))
        return doms[:n_dev], doms[n_dev:]

    pos_dev, pos_hold = _partition(pos_domains)
    neg_dev, neg_hold = _partition(neg_domains)

    dev_set = set(pos_dev) | set(neg_dev)
    hold_set = set(pos_hold) | set(neg_hold)

    dev_records: list[dict[str, Any]] = []
    heldout_records: list[dict[str, Any]] = []

    for dom, items in by_domain.items():
        target_split = "dev" if dom in dev_set else "heldout"
        for item in items:
            item["split"] = target_split
            if target_split == "dev":
                dev_records.append(item)
            else:
                heldout_records.append(item)

    assert not (dev_set & hold_set), "Domain leakage detected across dev and heldout splits"
    return dev_records, heldout_records


def load_jsonl(path: Path | str) -> list[dict[str, Any]]:
    """Read Contract I5 records from a .jsonl file."""
    p = Path(path)
    records: list[dict[str, Any]] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def save_jsonl(records: list[dict[str, Any]], path: Path | str) -> Path:
    """Write Contract I5 records to a .jsonl file."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return p


def build_sample_dataset(seed: int = 42) -> list[dict[str, Any]]:
    """Build a deterministic, offline-safe Contract I5 sample dataset (RFC 2606 / TEST-NET)."""
    ts = "2026-11-28T12:00:00Z"
    raw_items: list[dict[str, Any]] = [
        # --- Phishing samples (label=1) ---
        {
            "url": "http://198.51.100.10/login",
            "label": 1,
            "source": "sample_openphish",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Login",
                "brand_hits": [],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.0,
            },
            "offline_facts": {
                "domain_age_days": None,
                "whois_status": "unknown",
                "tls_valid": False,
                "tls_age_days": None,
                "tls_status": "missing",
            },
        },
        {
            "url": "https://paypal.com.verify-account-now.tk/signin/update",
            "label": 1,
            "source": "sample_openphish",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": ["collector.test"],
                "title": "Log in to your PayPal account",
                "brand_hits": ["paypal"],
                "hidden_iframes": 1,
                "offdomain_link_ratio": 0.75,
            },
            "offline_facts": {
                "domain_age_days": 5,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 3,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://login.microsoftonline.com@evil-auth.xyz/oauth/login",
            "label": 1,
            "source": "sample_phishtank",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": ["dropzone.test"],
                "title": "Sign in to Microsoft 365",
                "brand_hits": ["microsoft"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.6,
            },
            "offline_facts": {
                "domain_age_days": 11,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 4,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://paypa1-secure-update.top/auth/verify?session=1234567890abcdef1234567890",
            "label": 1,
            "source": "sample_openphish",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "PayPal Security Center",
                "brand_hits": ["paypal"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.2,
            },
            "offline_facts": {
                "domain_age_days": 14,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 10,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://a.b.c.d.examplebank-alert.test/verify",
            "label": 1,
            "source": "sample_phishtank",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "ExampleBank Urgent Verification",
                "brand_hits": ["examplebank"],
                "hidden_iframes": 1,
                "offdomain_link_ratio": 0.65,
            },
            "offline_facts": {
                "domain_age_days": 9,
                "whois_status": "ok",
                "tls_valid": False,
                "tls_age_days": None,
                "tls_status": "invalid",
            },
        },
        {
            "url": "https://xn--pple-43d.test/icloud/signin",
            "label": 1,
            "source": "sample_openphish",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": ["exfil.test"],
                "title": "Apple ID - Sign in",
                "brand_hits": ["apple"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.4,
            },
            "offline_facts": {
                "domain_age_days": 18,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 6,
                "tls_status": "ok",
            },
        },
        {
            "url": "http://chase-billing-confirm.xyz/account/login",
            "label": 1,
            "source": "sample_phishtank",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Chase Online Banking",
                "brand_hits": ["chase"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.1,
            },
            "offline_facts": {
                "domain_age_days": 22,
                "whois_status": "ok",
                "tls_valid": False,
                "tls_age_days": None,
                "tls_status": "missing",
            },
        },
        {
            "url": "https://dhl-parcel-redelivery.top/tracking/confirm",
            "label": 1,
            "source": "sample_openphish",
            "reachable": True,
            "signals": {
                "has_password_field": False,
                "form_action_domains": ["collect-cards.test"],
                "title": "DHL Express Delivery Confirmation",
                "brand_hits": ["dhl"],
                "hidden_iframes": 1,
                "offdomain_link_ratio": 0.8,
            },
            "offline_facts": {
                "domain_age_days": 7,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 2,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://amaz0n-prime-refund.click/signin",
            "label": 1,
            "source": "sample_openphish",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Amazon Sign-In",
                "brand_hits": ["amazon"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.3,
            },
            "offline_facts": {
                "domain_age_days": 12,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 5,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://coinbase-wallet-restore.icu/verify",
            "label": 1,
            "source": "sample_phishtank",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": ["vault-drain.test"],
                "title": "Coinbase Wallet Verification",
                "brand_hits": ["coinbase"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.55,
            },
            "offline_facts": {
                "domain_age_days": 3,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 1,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://netf1ix-billing-update.buzz/login",
            "label": 1,
            "source": "sample_openphish",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Netflix Membership Update",
                "brand_hits": ["netflix"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.25,
            },
            "offline_facts": {
                "domain_age_days": None,
                "whois_status": "redacted",
                "tls_valid": True,
                "tls_age_days": 4,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://dead-phish-example.tk/verify",
            "label": 1,
            "source": "sample_phishtank",
            "reachable": False,
            "signals": None,
            "offline_facts": {
                "domain_age_days": None,
                "whois_status": "unknown",
                "tls_valid": None,
                "tls_age_days": None,
                "tls_status": "unknown",
            },
        },
        # --- Legitimate samples (label=0), including real login pages & deep URLs ---
        {
            "url": "https://accounts.examplebank.com/signin",
            "label": 0,
            "source": "curated_login",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Sign in - ExampleBank",
                "brand_hits": ["examplebank"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.05,
            },
            "offline_facts": {
                "domain_age_days": 5400,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 45,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://www.paypal.com/signin",
            "label": 0,
            "source": "curated_login",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Log in to your PayPal account",
                "brand_hits": ["paypal"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.08,
            },
            "offline_facts": {
                "domain_age_days": 9500,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 60,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://github.com/login",
            "label": 0,
            "source": "curated_login",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Sign in to GitHub",
                "brand_hits": ["github"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.1,
            },
            "offline_facts": {
                "domain_age_days": 6500,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 90,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://en.wikipedia.org/wiki/Phishing",
            "label": 0,
            "source": "sample_tranco",
            "reachable": True,
            "signals": {
                "has_password_field": False,
                "form_action_domains": [],
                "title": "Phishing - Wikipedia",
                "brand_hits": [],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.18,
            },
            "offline_facts": {
                "domain_age_days": 9000,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 40,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://docs.python.org/3/library/urllib.parse.html",
            "label": 0,
            "source": "sample_tranco",
            "reachable": True,
            "signals": {
                "has_password_field": False,
                "form_action_domains": [],
                "title": "urllib.parse — Parse URLs into components",
                "brand_hits": [],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.12,
            },
            "offline_facts": {
                "domain_age_days": 10200,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 30,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://portal.univ-lyon-example.edu/cas/login",
            "label": 0,
            "source": "curated_login",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "University Central Authentication Service",
                "brand_hits": [],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.05,
            },
            "offline_facts": {
                "domain_age_days": 4200,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 75,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://mail.smallcompany-example.org/roundcube/login",
            "label": 0,
            "source": "curated_login",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Roundcube Webmail :: Welcome",
                "brand_hits": [],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.0,
            },
            "offline_facts": {
                "domain_age_days": 2100,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 35,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://regional-credit-union.example.org/online-banking/auth",
            "label": 0,
            "source": "curated_login",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Member Portal Sign In",
                "brand_hits": [],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.02,
            },
            "offline_facts": {
                "domain_age_days": 3600,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 50,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://www.bbc.co.uk/news/technology",
            "label": 0,
            "source": "sample_tranco",
            "reachable": True,
            "signals": {
                "has_password_field": False,
                "form_action_domains": [],
                "title": "Technology - BBC News",
                "brand_hits": [],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.22,
            },
            "offline_facts": {
                "domain_age_days": 10500,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 28,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://developer.mozilla.org/en-US/docs/Web/Security",
            "label": 0,
            "source": "sample_tranco",
            "reachable": True,
            "signals": {
                "has_password_field": False,
                "form_action_domains": [],
                "title": "Web security | MDN",
                "brand_hits": [],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.15,
            },
            "offline_facts": {
                "domain_age_days": 9800,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 42,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://open-research-lab.example.net/papers/2026/phishing-study",
            "label": 0,
            "source": "curated_deep",
            "reachable": True,
            "signals": {
                "has_password_field": False,
                "form_action_domains": [],
                "title": "2026 Phishing Study - Open Research Lab",
                "brand_hits": [],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.25,
            },
            "offline_facts": {
                "domain_age_days": 1450,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 60,
                "tls_status": "ok",
            },
        },
        {
            "url": "https://accounts.google.com/ServiceLogin",
            "label": 0,
            "source": "curated_login",
            "reachable": True,
            "signals": {
                "has_password_field": True,
                "form_action_domains": [],
                "title": "Sign in - Google Accounts",
                "brand_hits": ["google"],
                "hidden_iframes": 0,
                "offdomain_link_ratio": 0.04,
            },
            "offline_facts": {
                "domain_age_days": 10600,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 20,
                "tls_status": "ok",
            },
        },
    ]

    records = [
        make_record(
            item["url"],
            label=item["label"],
            source=item["source"],
            collected_at=ts,
            reachable=item["reachable"],
            signals=item["signals"],
            offline_facts=item["offline_facts"],
        )
        for item in raw_items
    ]
    _ = seed
    return records


def fetch_public_feeds(
    openphish_limit: int = 200,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    """Fetch public OpenPhish URLs (live collection only; never called in offline mode)."""
    import requests

    resp = requests.get("https://openphish.com/feed.txt", timeout=timeout)
    resp.raise_for_status()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    records: list[dict[str, Any]] = []
    for line in resp.text.splitlines():
        u = line.strip()
        if u.startswith(("http://", "https://")):
            records.append(make_record(u, label=1, source="openphish", collected_at=ts))
            if len(records) >= openphish_limit:
                break
    return records


def _load_url_list(path: Path, label: int, source: str) -> list[dict[str, Any]]:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        u = line.split("#", 1)[0].strip()
        if u.startswith(("http://", "https://")):
            records.append(make_record(u, label=label, source=source, collected_at=ts))
    return records


def run_collect(
    records: list[dict[str, Any]],
    out_dir: Path | str = DEFAULT_DATASETS_DIR,
    *,
    dev_ratio: float = 0.7,
    seed: int = 42,
) -> dict[str, Any]:
    """Deduplicate records, run domain-grouped 70/30 split, and save Contract I5 JSONL files."""
    deduped = deduplicate_records(records)
    dev_records, heldout_records = domain_grouped_split(deduped, dev_ratio=dev_ratio, seed=seed)

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    dev_path = save_jsonl(dev_records, out_path / "dev.jsonl")
    heldout_path = save_jsonl(heldout_records, out_path / "heldout_test.jsonl")
    all_path = save_jsonl(dev_records + heldout_records, out_path / "all.jsonl")

    summary = {
        "total_raw": len(records),
        "total_deduped": len(deduped),
        "dev_count": len(dev_records),
        "heldout_count": len(heldout_records),
        "dev_pos": sum(1 for r in dev_records if r["label"] == 1),
        "dev_neg": sum(1 for r in dev_records if r["label"] == 0),
        "heldout_pos": sum(1 for r in heldout_records if r["label"] == 1),
        "heldout_neg": sum(1 for r in heldout_records if r["label"] == 0),
        "dev_domains": len({r["registered_domain"] for r in dev_records}),
        "heldout_domains": len({r["registered_domain"] for r in heldout_records}),
        "domain_overlap": len(
            {r["registered_domain"] for r in dev_records}
            & {r["registered_domain"] for r in heldout_records}
        ),
        "files": {
            "dev": str(dev_path),
            "heldout": str(heldout_path),
            "all": str(all_path),
        },
    }
    (out_path / "split_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect, normalize, and split Contract I5 URL datasets.")
    parser.add_argument("--sample", action="store_true", help="Build offline-safe sample Contract I5 dataset.")
    parser.add_argument("--fetch", action="store_true", help="Fetch live OpenPhish feed (requires network).")
    parser.add_argument("--phish-file", type=Path, help="Local text file of phishing URLs (1 per line).")
    parser.add_argument("--legit-file", type=Path, help="Local text file of legitimate URLs (1 per line).")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_DATASETS_DIR, help="Output directory for JSONL files.")
    parser.add_argument("--dev-ratio", type=float, default=0.7, help="Fraction of domain groups for dev split.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for domain-grouped splitting.")
    args = parser.parse_args(argv)

    records: list[dict[str, Any]] = []
    if args.sample:
        records.extend(build_sample_dataset(seed=args.seed))
    if args.fetch:
        records.extend(fetch_public_feeds())
    if args.phish_file:
        records.extend(_load_url_list(args.phish_file, label=1, source="local_phish"))
    if args.legit_file:
        records.extend(_load_url_list(args.legit_file, label=0, source="local_legit"))

    if not records:
        parser.error("Provide --sample, --fetch, or --phish-file / --legit-file.")

    summary = run_collect(records, out_dir=args.out_dir, dev_ratio=args.dev_ratio, seed=args.seed)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
