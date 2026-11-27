import json
from pathlib import Path
from rules.engine import evaluate_rules


def test_rule_engine_matches_allowlisted_condition(tmp_path):
    rules = {"rules": [{"id": "x", "condition": "URL_IP_HOST == true", "verdict": "suspicious"}]}
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")
    assert evaluate_rules({"is_ip_host": True}, path)[0]["id"] == "x"
    assert evaluate_rules({"is_ip_host": False}, path) == []
