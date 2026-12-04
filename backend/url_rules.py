import json
from pathlib import Path

from core.brand_match import official_brand_for_domain
from parsers.url_parser import parse_url

URL_SUSPICION_RULES = [
    ("is_ip_host", "ip_instead_of_domain"),
    ("shortener", "url_shortener"),
    ("has_credentials", "credentials_in_url"),
    ("is_idn", "idn_characters"),
    ("non_standard_port", "non_standard_port"),
]


def _official_shortener(value: str) -> bool:
    """Official brand domains that are also shorteners are legitimate."""
    return bool(value) and official_brand_for_domain(value) is not None

RULES_FILE = Path(__file__).resolve().parent.parent / "rules" / "rules.json"
LLM_RULES_FILE = Path(__file__).resolve().parent.parent / "rules" / "llm_rules.json"

RULE_CODE_TO_FLAG = {
    "URL_IP_HOST": "is_ip_host",
    "URL_SHORTENER": "shortener",
    "URL_CREDENTIALS": "has_credentials",
    "URL_IDN": "is_idn",
    "URL_PORT": "non_standard_port",
    "HTML_CROSS_DOMAIN_ACTION": "cross_domain_action",
    "HTML_PASSWORD_CAPTURE": "password_capture",
    "HTML_LINK_MISMATCH": "displayed_link_mismatch",
    "BRAND_DOMAIN_MISMATCH": "brand_domain_mismatch",
    "OFFICE_MACROS": "has_macros",
    "ARCHIVE_PATH_TRAVERSAL": "has_path_traversal",
    "PDF_JS": "has_javascript",
    "EML_REPLY_TO_MISMATCH": "reply_to_domain_mismatch",
    "SUSPICIOUS_JS": "looks_obfuscated",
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
        if flag == "shortener" and _official_shortener(getattr(features, "shortener", "")):
            continue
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
        if flag == "shortener" and _official_shortener(features.shortener):
            continue
        if getattr(features, flag, False):
            return {"verdict": "suspect", "reason": reason, "confidence": 0.8}
    return None


def evaluate_feature_rules(
    features: dict, rules_file: Path = RULES_FILE
) -> dict[str, object] | None:
    """Apply every exported rule (URL, HTML, Office, Archive, JS) to a feature dict.

    This is the entry point for the "light" anti-spam module: it uses the same
    ``rules.json`` pack as the full detector instead of only URL rules.
    """
    for rule in load_static_rules(rules_file):
        condition = str(rule.get("condition", "")).split(" == ")[0]
        flag = RULE_CODE_TO_FLAG.get(condition)
        if flag == "shortener" and _official_shortener(str(features.get("shortener") or "")):
            continue
        if flag and features.get(flag):
            return {
                "verdict": rule.get("verdict", "suspicious"),
                "reason": rule.get("reason") or condition,
                "confidence": rule.get("weight", 0.8),
            }
    return None
