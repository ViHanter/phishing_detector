import json
from pathlib import Path

from core import pipeline
from kb.top_domains import clear_cache
from ml.url_v2 import extract_url_v2_features, has_structural_risk, trusted_host_source

ROOT = Path(__file__).resolve().parents[2]


def test_has_structural_risk_requires_explicit_signal():
    assert not has_structural_risk(extract_url_v2_features("https://example.test/docs/stable/index"))
    assert has_structural_risk(extract_url_v2_features("https://example.test/login"))
    assert has_structural_risk(extract_url_v2_features("http://127.0.0.1/"))
    assert has_structural_risk(extract_url_v2_features("http://user:pass@example.test/"))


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
    path = ROOT / "tests" / "data" / "popular_urls_regression.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert 100 <= len(rows) <= 500
    assert len({row["domain"] for row in rows}) >= 100
    assert all(row["label"] == 0 for row in rows)
    assert all(row["url"].startswith("https://") for row in rows)
