import json
from pathlib import Path

from parsers.url_parser import parse_url

URL_SUSPICION_RULES = [
    ("is_ip_host", "ip_instead_of_domain"),
    ("shortener", "url_shortener"),
    ("has_credentials", "credentials_in_url"),
    ("is_idn", "idn_characters"),
    ("non_standard_port", "non_standard_port"),
]

RULES_FILE = Path(__file__).resolve().parent.parent / "rules" / "rules.json"
LLM_RULES_FILE = Path(__file__).resolve().parent.parent / "rules" / "llm_rules.json"

RULE_CODE_TO_FLAG = {
    "URL_IP_HOST": "is_ip_host",
    "URL_SHORTENER": "shortener",
    "URL_CREDENTIALS": "has_credentials",
    "URL_IDN": "is_idn",
    "URL_PORT": "non_standard_port",
}


def load_static_rules(rules_file: Path = RULES_FILE) -> list[dict[str, object]]:
    rules: list[dict[str, object]] = []
    for source in (rules_file, LLM_RULES_FILE):
        if not source.exists():
            continue
        with open(source, encoding="utf-8") as fh:
            pack = json.load(fh)
        rules.extend(
            rule
            for rule in pack.get("rules", [])
            if isinstance(rule, dict)
            and str(rule.get("condition", "")).split(" == ")[0] in RULE_CODE_TO_FLAG
        )
    return rules


def static_rule_verdict(
    url: str, rules: list[dict[str, object]]
) -> dict[str, object] | None:
    if not rules:
        return None
    features = parse_url(url)
    for rule in rules:
        flag = RULE_CODE_TO_FLAG[str(rule.get("condition", "")).split(" == ")[0]]
        if getattr(features, flag, False):
            return {
                "verdict": "suspect",
                "reason": rule.get("reason") or rule.get("condition"),
                "confidence": rule.get("weight", 0.8),
            }
    return None


def url_verdict(url: str, rules_file: Path = RULES_FILE) -> dict[str, object] | None:
    rule_verdict = static_rule_verdict(url, load_static_rules(rules_file))
    if rule_verdict is not None:
        return rule_verdict
    features = parse_url(url)
    for flag, reason in URL_SUSPICION_RULES:
        if getattr(features, flag, False):
            return {"verdict": "suspect", "reason": reason, "confidence": 0.8}
    return None
