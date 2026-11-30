"""
Owner: Student C (Scoring, Data & Evaluation)

What this file does:
    Automated tests (`pytest tests/test_scoring.py`) for `scoring/rules.py`,
    `scoring/indicators.json`, `scoring/weights.json`, `features/brand.py`,
    `data/brands.json`, `data/allowlist.txt`, the `eval/` offline pipeline, and
    Contract I4 `phishcore.analyze()` shape/offline checks.

Inputs / Outputs:
    - Inputs: Synthetic indicator sets, `data/allowlist.txt` cases, brand
      look-alike cases, Contract I5 sample records, and Contract I4 `options`.
    - Outputs: Deterministic pass/fail assertions in `pytest`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend import phishcore
from backend.phishcore.features.brand import (
    check_brand,
    check_content_brand,
    check_url_brand,
    load_brands,
)
from backend.phishcore.scoring.rules import (
    determine_level,
    is_allowlisted,
    load_allowlist,
    load_indicators,
    load_weights,
    score_indicators,
)
from eval.collect import (
    build_sample_dataset,
    deduplicate_records,
    domain_grouped_split,
    run_collect,
)
from eval.ml import load_model, predict_proba, save_model, train_and_cv
from eval.run_eval import run_evaluation
from eval.snapshot import extract_signals_from_html, snapshot_records


EXPECTED_19_INDICATORS = {
    "ip_host",
    "punycode_mixed_script",
    "brand_in_subdomain_or_path",
    "at_symbol_in_url",
    "deep_subdomains_gt3",
    "suspicious_keywords",
    "url_length_gt75",
    "suspicious_tld",
    "http_no_https",
    "domain_age_lt_30d",
    "domain_age_30_180d",
    "whois_unavailable_or_redacted",
    "tls_invalid_or_mismatch",
    "tls_cert_lt_14d",
    "has_password_field",
    "form_third_party",
    "brand_mismatch_content",
    "hidden_iframe_or_trick",
    "offdomain_links_gt_50pct",
}


def test_indicators_and_weights_match_contract_i3() -> None:
    indicators = load_indicators()
    weights = load_weights()

    assert set(indicators.keys()) == EXPECTED_19_INDICATORS
    assert set(weights["indicators"].keys()) == EXPECTED_19_INDICATORS

    for ind_id, meta in indicators.items():
        assert meta["group"] in {"url", "transport", "domain", "certificate", "content"}
        assert isinstance(meta["label"], str) and len(meta["label"]) > 3
        assert isinstance(meta["text"], str) and len(meta["text"]) > 10
        assert isinstance(weights["indicators"][ind_id], int)
        assert weights["indicators"][ind_id] > 0

    assert weights["combo_bonus"] == 15
    assert weights["allowlist_cap"] == 10
    assert weights["max_score"] == 100
    assert weights["thresholds"] == {"suspicious": 30, "likely_phishing": 60}


def test_brands_and_allowlist_data_quality() -> None:
    brands = load_brands()
    assert len(brands) >= 20
    names = {b["name"] for b in brands}
    assert {"examplebank", "paypal", "google", "microsoft", "apple"}.issubset(names)
    for b in brands:
        assert b["official_domains"], f"Brand {b['name']} missing official_domains"
        assert b["keywords"], f"Brand {b['name']} missing keywords"

    allowlist = load_allowlist()
    assert len(allowlist) >= 50
    assert "examplebank.com" in allowlist
    assert "google.com" in allowlist
    assert "paypal.com" in allowlist
    for dom in allowlist:
        assert "://" not in dom and "/" not in dom


def test_score_math_and_risk_level_boundaries() -> None:
    # Empty -> 0 low
    empty = score_indicators([])
    assert empty["score"] == 0
    assert empty["level"] == "low"
    assert empty["reasons"] == []

    # 29 boundary -> low (10 + 10 + 5 + 4? use exact weights: 20 + 5 + 5 = 30 vs 25 + 0 = 25)
    assert determine_level(0) == "low"
    assert determine_level(29) == "low"
    assert determine_level(30) == "suspicious"
    assert determine_level(59) == "suspicious"
    assert determine_level(60) == "likely_phishing"
    assert determine_level(100) == "likely_phishing"

    # Exact sum: ip_host (25) + suspicious_keywords (5) = 30 -> suspicious
    s30 = score_indicators(["ip_host", "suspicious_keywords"], registered_domain="198.51.100.10")
    assert s30["score"] == 30
    assert s30["level"] == "suspicious"
    assert s30["combo_bonus_applied"] is False

    # Deduplication: repeating ip_host must not double-count
    s_dedup = score_indicators(["ip_host", "ip_host"], registered_domain="198.51.100.10")
    assert s_dedup["score"] == 25

    # Reasons sorted descending by points
    s_sorted = score_indicators(
        ["suspicious_keywords", "ip_host", "tls_invalid_or_mismatch"],
        registered_domain="198.51.100.10",
    )
    points_list = [r["points"] for r in s_sorted["reasons"]]
    assert points_list == sorted(points_list, reverse=True)
    assert s_sorted["reasons"][0]["id"] == "ip_host"


def test_combo_bonus_rules() -> None:
    # Password alone -> 10, no combo bonus
    pw_only = score_indicators(["has_password_field"], registered_domain="small-login.test")
    assert pw_only["score"] == 10
    assert pw_only["level"] == "low"
    assert pw_only["combo_bonus_applied"] is False

    # Password + 30-180d domain -> 10 + 10 = 20, NO combo bonus
    pw_mid = score_indicators(
        ["has_password_field", "domain_age_30_180d"],
        registered_domain="midage.test",
    )
    assert pw_mid["score"] == 20
    assert pw_mid["combo_bonus_applied"] is False

    # Password + <30d domain -> 10 + 25 + 15(combo) = 50 -> suspicious
    pw_new = score_indicators(
        ["has_password_field", "domain_age_lt_30d"],
        registered_domain="brandnew.test",
    )
    assert pw_new["score"] == 50
    assert pw_new["level"] == "suspicious"
    assert pw_new["combo_bonus_applied"] is True
    assert any(r["id"] == "combo_bonus" and r["points"] == 15 for r in pw_new["reasons"])

    # Password + brand_mismatch_content -> 10 + 25 + 15(combo) = 50 -> suspicious
    pw_brand = score_indicators(
        ["has_password_field", "brand_mismatch_content"],
        registered_domain="fakebank.test",
    )
    assert pw_brand["score"] == 50
    assert pw_brand["combo_bonus_applied"] is True


def test_allowlist_cap_and_third_party_bypass() -> None:
    assert is_allowlisted("paypal.com") is True
    assert is_allowlisted("evil-paypal.test") is False

    # Allowlisted domain with multiple weak/moderate clues (no form_third_party) -> capped <= 10
    capped = score_indicators(
        ["has_password_field", "url_length_gt75", "tls_cert_lt_14d"],
        registered_domain="paypal.com",
        use_allowlist=True,
    )
    assert capped["score"] == 10
    assert capped["level"] == "low"
    assert capped["allowlist_applied"] is True

    # Same clues with use_allowlist=False -> uncapped (10 + 5 + 5 = 20)
    uncapped = score_indicators(
        ["has_password_field", "url_length_gt75", "tls_cert_lt_14d"],
        registered_domain="paypal.com",
        use_allowlist=False,
    )
    assert uncapped["score"] == 20
    assert uncapped["allowlist_applied"] is False

    # CRITICAL: form_third_party BYPASSES the allowlist cap!
    bypassed = score_indicators(
        ["has_password_field", "form_third_party", "brand_mismatch_content"],
        registered_domain="examplebank.com",
        use_allowlist=True,
    )
    assert bypassed["allowlist_applied"] is False
    # 10 + 25 + 25 + 15(combo) = 75 -> likely_phishing
    assert bypassed["score"] == 75
    assert bypassed["level"] == "likely_phishing"


def test_hard_cap_100() -> None:
    many = [
        "ip_host",
        "punycode_mixed_script",
        "brand_in_subdomain_or_path",
        "domain_age_lt_30d",
        "has_password_field",
        "form_third_party",
        "brand_mismatch_content",
    ]
    res = score_indicators(many, registered_domain="198.51.100.10")
    assert res["score"] == 100
    assert res["level"] == "likely_phishing"


def test_brand_detection_official_vs_impersonation() -> None:
    # Official domains must NOT trigger
    assert check_brand("https://www.paypal.com/signin", {"title": "Log in to PayPal", "brand_hits": ["paypal"]})["indicators"] == []
    assert check_brand("https://accounts.google.com/ServiceLogin", {"title": "Sign in - Google Accounts", "brand_hits": ["google"]})["indicators"] == []
    assert check_brand("https://accounts.examplebank.com/signin", {"title": "Sign in - ExampleBank", "brand_hits": ["examplebank"]})["indicators"] == []

    # Subdomain & path brand impersonation must trigger brand_in_subdomain_or_path
    sub = check_url_brand("https://paypal.com.evil-verify.tk/signin")
    assert sub["brand_in_subdomain_or_path"] is True
    assert "brand_in_subdomain_or_path" in sub["indicators"]
    assert "paypal" in sub["matched_brands"]

    path_hit = check_url_brand("https://evil.test/microsoft/login")
    assert path_hit["brand_in_subdomain_or_path"] is True
    assert "microsoft" in path_hit["matched_brands"]

    # Look-alike / leetspeak typosquatting must trigger
    typo1 = check_url_brand("https://paypa1-secure.test/login")
    assert typo1["brand_in_subdomain_or_path"] is True
    assert "paypal" in typo1["matched_brands"]

    typo2 = check_url_brand("https://rnicrosoft-auth.test/signin")
    assert typo2["brand_in_subdomain_or_path"] is True
    assert "microsoft" in typo2["matched_brands"]

    typo3 = check_url_brand("https://examp1ebank.test/signin")
    assert typo3["brand_in_subdomain_or_path"] is True
    assert "examplebank" in typo3["matched_brands"]

    # Punycode / Cyrillic homoglyph PayPal
    homo_puny = check_url_brand("https://xn--ypal-43d9g.com/home")
    assert homo_puny["brand_in_subdomain_or_path"] is True
    assert "paypal" in homo_puny["matched_brands"]

    homo_uni = check_url_brand("https://\u0440\u0430ypal.com/home")
    assert homo_uni["brand_in_subdomain_or_path"] is True
    assert "paypal" in homo_uni["matched_brands"]

    # Unrelated safe words containing short brand substrings ("ups" in "setup"/"backups", "meta" in "metadata")
    assert check_url_brand("https://setup-guide.org/backups")["indicators"] == []
    assert check_url_brand("https://metadata-lab.org/docs")["indicators"] == []

    # Content brand mismatch (title and brand_hits)
    c_mismatch = check_content_brand(
        "evil-host.test",
        {"title": "Sign in to your PayPal account", "brand_hits": []},
    )
    assert c_mismatch["brand_mismatch_content"] is True
    assert "brand_mismatch_content" in c_mismatch["indicators"]

    c_unlisted = check_content_brand(
        "evil-host.test",
        {"title": "Portal", "brand_hits": ["acmecorp"]},
    )
    assert c_unlisted["brand_mismatch_content"] is True


def test_brand_regression_no_false_positives_and_official_allowlists() -> None:
    """Verify mail/apply/stream/chase FP fixes, office365 parity, multi-domain & ccTLD allowlists."""
    # Must NOT false-positive on common words in host/path/title
    assert check_url_brand("https://mail.smallcompany-example.org/roundcube/login")["indicators"] == []
    assert check_url_brand("https://jobs.example.org/apply")["indicators"] == []
    assert check_url_brand("https://apply.example.org/jobs")["indicators"] == []
    assert check_url_brand("https://video.example.org/stream/live")["indicators"] == []
    assert check_url_brand("https://stream.example.org/live")["indicators"] == []
    assert check_url_brand("https://shop.example.org/purchase/checkout")["indicators"] == []
    assert check_url_brand("https://pineapple.org/recipes")["indicators"] == []
    assert check_content_brand(
        "smallcompany-example.org",
        {"title": "Apply for Stream Mail Purchase", "brand_hits": []},
    )["indicators"] == []

    # Official multi-domain allowlists and safe 2-letter ccTLDs must NOT flag
    for official_url in (
        "https://login.microsoftonline.com/common/oauth2/authorize",
        "https://aadcdn.msauth.net/ests/2.1/content",
        "https://www.paypalobjects.com/webstatic/en_US/i/buttons/PP_logo.png",
        "https://scontent.fbcdn.net/v/t1.0-9/img.jpg",
        "https://about.meta.com/company-info/",
        "https://www.amazon.fr/gp/cart/view.html",
        "https://www.paypal.de/signin",
    ):
        assert check_url_brand(official_url)["indicators"] == [], f"Unexpected flag for {official_url}"

    # Risky 2-letter TLDs (.tk) must NOT be treated as official ccTLDs
    risky_cctld = check_url_brand("https://paypal.tk/signin")
    assert risky_cctld["brand_in_subdomain_or_path"] is True
    assert "paypal" in risky_cctld["matched_brands"]

    # office365 vs "office 365" canonical normalization
    assert check_brand(
        "https://login.microsoftonline.com/",
        {"title": "Sign in to Office 365", "brand_hits": ["office365"]},
    )["indicators"] == []
    assert check_brand(
        "https://www.microsoft.com/",
        {"title": "Microsoft Office365", "brand_hits": ["office 365"]},
    )["indicators"] == []
    evil_o365 = check_brand(
        "https://evil-o365-login.test/office365",
        {"title": "Office365 Login", "brand_hits": ["office365"]},
    )
    assert set(evil_o365["indicators"]) == {"brand_in_subdomain_or_path", "brand_mismatch_content"}
    assert "microsoft" in evil_o365["matched_brands"]

    # Meta / Facebook sister domains & Messenger brand hit stay low-risk
    fb_res = check_brand(
        "https://www.facebook.com/",
        {"title": "Facebook - log in or sign up", "brand_hits": ["facebook", "messenger"]},
    )
    assert fb_res["indicators"] == []


def test_eval_pipeline_end_to_end_offline(tmp_path: Path) -> None:
    # 1. Collection, deduplication & domain-grouped 70/30 split
    raw = build_sample_dataset(seed=42)
    # Add duplicate with trailing slash to verify deduplication
    dup = dict(raw[0])
    dup["url"] = raw[0]["url"] + "/"
    deduped = deduplicate_records(raw + [dup])
    assert len(deduped) == len(raw)

    dev_recs, heldout_recs = domain_grouped_split(deduped, dev_ratio=0.7, seed=42)
    assert dev_recs and heldout_recs
    assert {r["registered_domain"] for r in dev_recs}.isdisjoint(
        {r["registered_domain"] for r in heldout_recs}
    )

    datasets_dir = tmp_path / "datasets"
    collect_summary = run_collect(raw, out_dir=datasets_dir, seed=42)
    assert collect_summary["domain_overlap"] == 0
    assert (datasets_dir / "dev.jsonl").exists()
    assert (datasets_dir / "heldout_test.jsonl").exists()

    # 2. Snapshot extraction from offline HTML (never reads input values)
    html = """
    <html>
      <head><title>PayPal Security Check</title></head>
      <body>
        <form action="https://collector.test/steal" method="post">
          <input type="password" name="pw" value="SECRET_MUST_NOT_BE_READ" />
        </form>
        <iframe src="https://tracker.test/x" style="display: none"></iframe>
        <a href="https://outside1.test/a">A</a>
        <a href="https://outside2.test/b">B</a>
      </body>
    </html>
    """
    sig = extract_signals_from_html(html, "https://phish-demo.test/login")
    assert sig["has_password_field"] is True
    assert sig["form_action_domains"] == ["collector.test"]
    assert sig["hidden_iframes"] == 1
    assert sig["offdomain_link_ratio"] == 1.0
    assert "paypal" in sig["brand_hits"]
    assert "SECRET_MUST_NOT_BE_READ" not in json.dumps(sig)

    updated, snap_summary = snapshot_records(
        dev_recs,
        html_map={dev_recs[0]["url"]: html},
        live=False,
    )
    assert snap_summary["total"] == len(dev_recs)
    assert snap_summary["unreachable_count"] == sum(1 for r in dev_recs if not r["reachable"])

    # 3. Evaluation runner (calls phishcore.analyze offline, Allowlist ON vs OFF, plots)
    results_dir = tmp_path / "results"
    report = run_evaluation(datasets_dir / "all.jsonl", out_dir=results_dir)
    assert (results_dir / "metrics.json").exists()
    assert (results_dir / "roc_curve.png").exists()
    assert (results_dir / "confusion_matrix.png").exists()
    assert report["integrity"]["unreachable_count"] >= 1
    assert "allowlist_on" in report and "allowlist_off" in report

    # 4. ML baseline on dev split
    model, ml_report = train_and_cv(dev_recs, k_folds=4)
    model_path = save_model(model, results_dir / "ml_model.json")
    loaded = load_model(model_path)
    assert loaded is not None
    prob = predict_proba(dev_recs[0], loaded)
    assert 0.0 <= prob <= 1.0
    assert "cv_metrics_threshold_0_5" in ml_report


def test_phishcore_analyze_contract_i4_offline_shape() -> None:
    res = phishcore.analyze(
        "https://accounts.examplebank.com/signin",
        signals={
            "has_password_field": True,
            "form_action_domains": [],
            "title": "Sign in - ExampleBank",
            "brand_hits": ["examplebank"],
            "hidden_iframes": 0,
            "offdomain_link_ratio": 0.0,
        },
        options={
            "offline": True,
            "offline_facts": {
                "domain_age_days": 5400,
                "whois_status": "ok",
                "tls_valid": True,
                "tls_age_days": 45,
                "tls_status": "ok",
            },
            "use_allowlist": True,
        },
    )
    assert set(res.keys()) == {"score", "level", "reasons", "unknown", "model_proba", "took_ms"}
    assert 0 <= res["score"] <= 100
    assert res["level"] in {"low", "suspicious", "likely_phishing"}
    assert isinstance(res["reasons"], list)
    assert isinstance(res["unknown"], list)
    assert res["model_proba"] is None
    assert isinstance(res["took_ms"], int) and res["took_ms"] >= 0
