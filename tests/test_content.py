"""
Owner: Student A (Browser Extension & Page Signals)

What this file does:
    Automated tests for backend/phishcore/features/content.py checking all Contract
    I2 signal normalization rules and Contract I3 content indicators
    (has_password_field, form_third_party, hidden_iframe_or_trick,
    offdomain_links_gt_50pct), plus offline HTML extraction and malformed inputs.
"""

from __future__ import annotations

import math

import pytest

from backend.phishcore.features.content import (
    extract_content_indicators,
    extract_signals_from_html,
    has_third_party_form,
    normalize_signals,
)


class TestNormalizeSignals:
    def test_defaults_on_none_and_non_dict(self):
        expected = {
            "has_password_field": False,
            "form_action_domains": [],
            "title": "",
            "brand_hits": [],
            "hidden_iframes": 0,
            "offdomain_link_ratio": 0.0,
        }
        assert normalize_signals(None) == expected
        assert normalize_signals({}) == expected
        assert normalize_signals("malformed") == expected  # type: ignore[arg-type]
        assert normalize_signals(["not", "a", "dict"]) == expected  # type: ignore[arg-type]

    def test_sanitizes_malformed_field_types(self):
        norm = normalize_signals(
            {
                "has_password_field": "yes",
                "form_action_domains": [
                    "https://Collector.Example:8443/submit",
                    "collector.example",
                    123,
                    "",
                ],
                "title": "  Sign in  ",
                "brand_hits": ["PayPal", "paypal", None, "  "],
                "hidden_iframes": -4,
                "offdomain_link_ratio": math.nan,
            }
        )
        assert norm["has_password_field"] is True
        assert norm["form_action_domains"] == ["collector.example"]
        assert norm["title"] == "Sign in"
        assert norm["brand_hits"] == ["paypal"]
        assert norm["hidden_iframes"] == 0
        assert norm["offdomain_link_ratio"] == 0.0

    def test_clamps_ratio_and_ignores_bool_for_counts(self):
        norm = normalize_signals(
            {
                "hidden_iframes": True,
                "offdomain_link_ratio": 1.8,
            }
        )
        assert norm["hidden_iframes"] == 0
        assert norm["offdomain_link_ratio"] == 1.0


class TestContentIndicators:
    def test_password_field_positive_and_negative(self):
        assert "has_password_field" in extract_content_indicators(
            {"has_password_field": True},
            registered_domain="example.com",
        )
        assert "has_password_field" not in extract_content_indicators(
            {"has_password_field": False},
            registered_domain="example.com",
        )

    def test_form_third_party_positive_different_domain(self):
        indicators = extract_content_indicators(
            {"form_action_domains": ["collector.example"]},
            registered_domain="example-login.test",
        )
        assert "form_third_party" in indicators

    def test_form_third_party_negative_same_registered_domain_subdomain(self):
        # auth.paypal.co.uk and login.paypal.co.uk share registered_domain paypal.co.uk
        assert (
            has_third_party_form(
                ["auth.paypal.co.uk"],
                registered_domain="paypal.co.uk",
            )
            is False
        )
        assert "form_third_party" not in extract_content_indicators(
            {"form_action_domains": ["auth.paypal.co.uk"]},
            registered_domain="paypal.co.uk",
        )

    def test_form_third_party_negative_empty_actions(self):
        assert "form_third_party" not in extract_content_indicators(
            {"form_action_domains": []},
            registered_domain="example.com",
        )

    def test_form_third_party_negative_same_brand_ecosystem(self):
        # Meta sister domains (messenger.com, fbsbx.com, meta.com) are first-party on facebook.com
        assert (
            has_third_party_form(
                ["messenger.com", "upload.fbsbx.com", "www.meta.com"],
                registered_domain="facebook.com",
            )
            is False
        )
        # Unrelated external form target on facebook.com still triggers form_third_party
        assert (
            has_third_party_form(
                ["evil-collector.test"],
                registered_domain="facebook.com",
            )
            is True
        )

    def test_hidden_iframe_positive_and_negative(self):
        assert "hidden_iframe_or_trick" in extract_content_indicators(
            {"hidden_iframes": 1},
            registered_domain="example.com",
        )
        assert "hidden_iframe_or_trick" not in extract_content_indicators(
            {"hidden_iframes": 0},
            registered_domain="example.com",
        )

    def test_optional_dom_tricks_trigger_hidden_iframe_or_trick(self):
        assert "hidden_iframe_or_trick" in extract_content_indicators(
            {"hidden_iframes": 0, "meta_refresh": True}
        )
        assert "hidden_iframe_or_trick" in extract_content_indicators(
            {"hidden_iframes": 0, "right_click_blocked": True}
        )
        assert "hidden_iframe_or_trick" in extract_content_indicators(
            {"hidden_iframes": 0, "has_hidden_iframe": True}
        )

    def test_offdomain_links_boundary_50pct(self):
        # Strictly > 0.50 triggers; == 0.50 does NOT trigger
        assert "offdomain_links_gt_50pct" not in extract_content_indicators(
            {"offdomain_link_ratio": 0.50}
        )
        assert "offdomain_links_gt_50pct" in extract_content_indicators(
            {"offdomain_link_ratio": 0.51}
        )

    def test_full_phishing_content_signals_example_from_i2(self):
        i2_example = {
            "has_password_field": True,
            "form_action_domains": ["collector.example"],
            "title": "Sign in to your account",
            "brand_hits": ["examplebank"],
            "hidden_iframes": 1,
            "offdomain_link_ratio": 0.62,
        }
        indicators = extract_content_indicators(
            i2_example,
            page_url="https://example-login.test/verify",
        )
        assert set(indicators) == {
            "has_password_field",
            "form_third_party",
            "hidden_iframe_or_trick",
            "offdomain_links_gt_50pct",
        }

    def test_safe_page_triggers_no_content_indicators(self):
        safe_signals = {
            "has_password_field": False,
            "form_action_domains": [],
            "title": "Example Documentation",
            "brand_hits": [],
            "hidden_iframes": 0,
            "offdomain_link_ratio": 0.15,
        }
        assert (
            extract_content_indicators(safe_signals, registered_domain="example.com")
            == []
        )


class TestHtmlSignalExtraction:
    def test_extracts_signals_from_html_safely(self):
        html = """
        <html>
          <head><title>  Verify Your Account </title></head>
          <body>
            <form action="https://stealer.evil.test/collect" method="post">
              <input type="password" name="pw" value="should_never_be_read" />
            </form>
            <iframe src="https://tracker.test" style="display: none;"></iframe>
            <a href="https://external1.test/a">A</a>
            <a href="https://external2.test/b">B</a>
            <a href="/local">Local</a>
          </body>
        </html>
        """
        signals = extract_signals_from_html(
            html, page_url="https://login.example-site.test/auth"
        )
        assert signals["has_password_field"] is True
        assert signals["form_action_domains"] == ["stealer.evil.test"]
        assert signals["title"] == "Verify Your Account"
        assert signals["hidden_iframes"] == 1
        assert signals["offdomain_link_ratio"] == pytest.approx(2 / 3, abs=1e-3)
