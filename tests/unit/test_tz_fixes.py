"""Unit tests for TZ-compliance fixes: logging, leak-free splits, rules sync."""
import json
import logging

from core.logger import StageTimer, log_event, mask_sensitive_url
from rules.engine import evaluate_rules
from rules.export import build_rules
from scripts.import_corpus import count_group_leaks, group_aware_split


def test_mask_sensitive_url_redacts_tokens():
    masked = mask_sensitive_url("https://example.com/login?token=secret123456&page=1")
    assert "secret123456" not in masked
    assert "page=1" in masked


def test_stage_timer_and_log_event(caplog):
    with caplog.at_level(logging.INFO, logger="phishing_pipeline"):
        with StageTimer() as timer:
            _ = sum(range(100))
        assert timer.elapsed_ms >= 0.0
        log_event("unit_test_event", duration_ms=timer.elapsed_ms, status="ok")
    assert any("unit_test_event" in rec.message for rec in caplog.records)


def test_group_aware_split_has_zero_leaks():
    entries = []
    for g in range(10):
        for i in range(4):
            entries.append(
                {
                    "path": f"p_{g}_{i}.html",
                    "label": "phishing" if g % 2 == 0 else "clean",
                    "sha256": f"sha_{g}_{i}",
                    "group": f"dom_group_{g}",
                }
            )
    parts = group_aware_split(entries, seed=42)
    assert sum(len(v) for v in parts.values()) == len(entries)
    assert count_group_leaks(parts) == 0
    assert parts["train"] and parts["val"] and parts["test"]


def test_rules_engine_supports_all_exported_conditions(tmp_path):
    rules_path = tmp_path / "rules.json"
    payload = build_rules()
    rules_path.write_text(json.dumps(payload), encoding="utf-8")

    matched = evaluate_rules(
        {
            "has_javascript": True,
            "password_capture": True,
            "displayed_link_mismatch": True,
            "reply_to_domain_mismatch": True,
            "brand": {"detected_brand": "Сбер", "mismatch": True},
        },
        path=rules_path,
    )
    matched_ids = {rule["id"] for rule in matched}
    assert {
        "rule_pdf_javascript",
        "rule_html_password_capture",
        "rule_html_link_text_mismatch",
        "rule_eml_reply_to_mismatch",
        "rule_brand_domain_mismatch",
    } <= matched_ids


def test_rules_engine_matches_campaign_rule(tmp_path):
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "id": "rule_campaign_abc123",
                        "condition": "CAMPAIGN_abc123 == true",
                        "verdict": "suspicious",
                        "reason": "known_campaign",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert evaluate_rules({"campaign_id": "abc123"}, path=rules_path)[0]["id"] == "rule_campaign_abc123"
    assert evaluate_rules({"campaign_id": "other"}, path=rules_path) == []


def test_build_rules_filters_blocking_rules_firing_on_legit():
    legit_samples = [{"cross_domain_action": True}]
    payload = build_rules(legit_samples=legit_samples)
    ids = {rule["id"] for rule in payload["rules"]}
    assert "rule_html_steal" not in ids
    assert "rule_html_steal" in payload["provenance"]["filtered_rules"]
    assert payload["provenance"]["legit_checked_count"] == 1
