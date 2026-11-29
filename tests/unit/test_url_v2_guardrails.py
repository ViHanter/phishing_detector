import json
from pathlib import Path

import pytest

from core import pipeline
from kb.top_domains import clear_cache
from ml.url_v2 import (
    FIRST_PARTY_AUTH_HOSTS,
    extract_url_v2_features,
    has_actionable_ml_risk,
    has_structural_risk,
    trusted_host_source,
)
from scripts.evaluate_url_regression import evaluate

ROOT = Path(__file__).resolve().parents[2]
REGRESSION_SET = ROOT / "tests" / "data" / "popular_urls_regression.jsonl"

# The four observed false positives plus the neutral control from the report.
LEGIT_AUTH_URLS = (
    "https://outlook.live.com/",
    "https://account.mail.ru/",
    "https://login.live.com/",
    "https://login.yahoo.com/",
    "https://example.com/",
)


def test_has_structural_risk_requires_explicit_signal():
    assert not has_structural_risk(extract_url_v2_features("https://example.test/docs/stable/index"))
    assert has_structural_risk(extract_url_v2_features("https://example.test/login"))
    assert has_structural_risk(extract_url_v2_features("http://127.0.0.1/"))
    assert has_structural_risk(extract_url_v2_features("http://user:pass@example.test/"))


def test_first_party_auth_hosts_are_exact_hostnames():
    assert "login.live.com" in FIRST_PARTY_AUTH_HOSTS
    assert "outlook.live.com" in FIRST_PARTY_AUTH_HOSTS
    assert "account.mail.ru" in FIRST_PARTY_AUTH_HOSTS
    assert "login.yahoo.com" in FIRST_PARTY_AUTH_HOSTS

    # No suffix or substring matching: these hosts remain untrusted.
    for url in ("https://evil-login.live.com/", "https://login.live.com.evil.test/"):
        assert trusted_host_source(url) == ""


def test_has_actionable_ml_risk_suppresses_first_party_context():
    for url in LEGIT_AUTH_URLS:
        assert not has_actionable_ml_risk(extract_url_v2_features(url), url)

    # High-confidence facts stay actionable even on a first-party auth host.
    bad_auth = "http://user:pass@login.live.com/"
    assert has_actionable_ml_risk(extract_url_v2_features(bad_auth), bad_auth)

    attacker = "https://attacker.test/login"
    assert has_actionable_ml_risk(extract_url_v2_features(attacker), attacker)


@pytest.mark.parametrize("url", LEGIT_AUTH_URLS)
def test_pipeline_keeps_legitimate_auth_hosts_clean(url):
    result = pipeline.analyze_object(url.encode("utf-8"), filename="submitted-url.txt")
    assert result.verdict == "clean"
    assert "ML_URL_V2_SIGNAL" not in [reason.code for reason in result.reasons]
    ml = result.ml or {}
    assert ml.get("verdict") == "clean"
    assert ml.get("gate_reason") == "no_structural_risk"


def test_short_brand_matching_does_not_create_false_mismatch():
    # ``ok`` is only a substring of ``outlook``; it must not count as a brand.
    outlook = extract_url_v2_features("https://outlook.live.com/")
    assert outlook["brand_domain_mismatch"] == 0.0
    assert extract_url_v2_features("https://tiktok.com/")["brand_domain_mismatch"] == 0.0

    # Exact short brands remain trusted.
    assert trusted_host_source("https://ok.ru/") == "brand"
    assert trusted_host_source("https://id.vk.com/") == "brand"
    assert trusted_host_source("https://habr.com/") == "brand"

    # A short brand as a separate token on an attacker host is still detected.
    spoof = "https://ok-login.evil.test/"
    features = extract_url_v2_features(spoof)
    assert features["brand_domain_mismatch"] == 1.0
    assert trusted_host_source(spoof) == ""
    assert has_actionable_ml_risk(features, spoof)


def test_short_brand_spoof_still_reaches_suspicious():
    result = pipeline.analyze_object(
        b"https://ok-login.evil.test/", filename="submitted-url.txt"
    )
    assert result.verdict == "suspicious"
    assert "ML_URL_V2_SIGNAL" in [reason.code for reason in result.reasons]


def test_untrusted_login_host_reaches_suspicious_with_real_model():
    result = pipeline.analyze_object(
        b"https://attacker.test/login", filename="submitted-url.txt"
    )
    assert result.verdict == "suspicious"
    assert "ML_URL_V2_SIGNAL" in [reason.code for reason in result.reasons]


def test_top_domain_cap_covers_only_apex_and_www(monkeypatch, tmp_path):
    kb_file = tmp_path / "top_domains.txt"
    kb_file.write_text("1,popular-site.com\n", encoding="utf-8")
    monkeypatch.setenv("TOP_DOMAINS_FILE", str(kb_file))
    clear_cache()
    try:
        assert trusted_host_source("https://popular-site.com/login") == "top_domain"
        assert trusted_host_source("https://www.popular-site.com/login") == "top_domain"
        assert trusted_host_source("https://cdn.popular-site.com/login") == ""
    finally:
        clear_cache()


def test_pipeline_ignores_ml_without_structural_risk(monkeypatch):
    monkeypatch.setattr(pipeline, "ENABLE_EXPERIMENTAL_ML", True)
    monkeypatch.setattr(
        "ml.model_registry.predict_url_features",
        lambda features: {
            "model_family": "url_v2_classical",
            "verdict": "suspicious",
            "probability": 0.99,
            "explanation_ru": "statistical shortcut",
        },
    )
    result = pipeline.analyze_object(b"https://example.test/docs/stable/index")
    assert result.verdict == "clean"
    assert all(reason.code != "ML_URL_V2_SIGNAL" for reason in result.reasons)
    assert result.ml["verdict"] == "clean"
    assert result.ml["gate_reason"] == "no_structural_risk"


def test_pipeline_keeps_ml_signal_with_structural_risk(monkeypatch):
    monkeypatch.setattr(pipeline, "ENABLE_EXPERIMENTAL_ML", True)
    monkeypatch.setattr(
        "ml.model_registry.predict_url_features",
        lambda features: {
            "model_family": "url_v2_classical",
            "verdict": "suspicious",
            "probability": 0.99,
            "explanation_ru": "login token",
        },
    )
    result = pipeline.analyze_object(b"https://attacker.test/login")
    assert result.verdict == "suspicious"
    assert "ML_URL_V2_SIGNAL" in [reason.code for reason in result.reasons]


def test_popular_url_regression_set_is_bounded_and_benign():
    rows = [json.loads(line) for line in REGRESSION_SET.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert 100 <= len(rows) <= 500
    assert len({row["domain"] for row in rows}) >= 100
    assert all(row["label"] == 0 for row in rows)
    assert all(row["url"].startswith("https://") for row in rows)


def test_popular_url_regression_fpr_is_at_most_one_percent():
    metrics = evaluate(REGRESSION_SET, max_fp_rate=0.01, write_artifact=False)
    assert metrics["samples"] >= 100
    assert metrics["fpr_after_gate_and_cap"] <= 0.01
    assert metrics["pass"] is True
