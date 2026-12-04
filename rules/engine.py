"""Loads rule metadata without eval/exec; evaluation is allow-listed."""
import json
from pathlib import Path
from .registry import CONDITION_FEATURES

RULES_PATH = Path(__file__).with_name("rules.json")


def load_rules(path: Path = RULES_PATH) -> list[dict]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return payload.get("rules", [])


def match_rule_condition(condition: str, features: dict) -> bool:
    """Safely evaluate a declarative ``CODE == true`` rule condition."""
    if not condition or not isinstance(features, dict):
        return False

    code = condition.split(" == ")[0].strip()

    if code.startswith("CAMPAIGN_"):
        campaign_id = code[len("CAMPAIGN_") :]
        if not campaign_id:
            return False
        if features.get("campaign_id") == campaign_id:
            return True
        return campaign_id in (features.get("campaign_ids") or [])

    if code == "BRAND_DOMAIN_MISMATCH":
        if bool(features.get("brand_domain_mismatch")):
            return True
        brand_info = features.get("brand")
        if isinstance(brand_info, dict) and bool(brand_info.get("mismatch")):
            return True
        return "BRAND_DOMAIN_MISMATCH" in (features.get("reason_codes") or [])

    if code == "SUSPICIOUS_JS":
        if bool(features.get("looks_obfuscated")):
            return True
        js = features.get("js")
        if isinstance(js, dict):
            return bool(js.get("looks_obfuscated") or js.get("posts_input_data"))
        return False

    if code == "EML_AUTH_FAIL":
        return "fail" in str(features.get("auth_results", "")).lower()

    if code == "QR_EMBEDDED_URL":
        return bool(features.get("qr_codes") or features.get("codes"))

    feature_name = CONDITION_FEATURES.get(code)
    if feature_name and bool(features.get(feature_name)):
        return True
    return code in (features.get("reason_codes") or [])


def evaluate_rules(features: dict, path: Path = RULES_PATH) -> list[dict]:
    matched = []
    for rule in load_rules(path):
        if match_rule_condition(rule.get("condition", ""), features):
            matched.append(rule)
    return matched
