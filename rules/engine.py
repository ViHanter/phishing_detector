"""Loads rule metadata without eval/exec; evaluation is allow-listed."""
import json
from pathlib import Path
from .registry import CONDITION_FEATURES

RULES_PATH = Path(__file__).with_name("rules.json")


def load_rules(path: Path = RULES_PATH) -> list[dict]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return payload.get("rules", [])


def evaluate_rules(features: dict, path: Path = RULES_PATH) -> list[dict]:
    matched = []
    for rule in load_rules(path):
        condition = rule.get("condition", "").split(" == ")[0]
        feature_name = CONDITION_FEATURES.get(condition)
        if feature_name and bool(features.get(feature_name)):
            matched.append(rule)
    return matched
