from rules.engine import evaluate_rules


def test_url_ip_rule_matches_feature():
    matched = evaluate_rules({"is_ip_host": True})
    assert any(rule["id"] == "rule_url_ip_host" for rule in matched)


def test_rules_engine_does_not_match_when_feature_absent():
    assert evaluate_rules({}) == []
