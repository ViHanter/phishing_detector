"""Export rule artifacts (JSON + YARA) with versioning and provenance.

Rules are derived from the deterministic reason codes and, optionally, from
objects stored in the knowledge base.  The JSON format targets the Customer's
anti-spam engine, while YARA signatures cover attachment-level indicators.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from core.logger import log_event
from .engine import match_rule_condition

RULES_DIR = Path(__file__).parent
OUTPUT_FILE = RULES_DIR / "rules.json"
YARA_FILE = RULES_DIR / "rules.yar"

GENERATOR_VERSION = "1.1"
GENERATED_BY = "Phishing Intelligence Pipeline"


def _base_rules() -> list[dict]:
    return [
        {
            "id": "rule_url_ip_host",
            "description": "URL указывает напрямую на IP-адрес",
            "condition": "URL_IP_HOST == true",
            "verdict": "suspicious",
            "reason": "ip_instead_of_domain",
            "weight": 0.8,
        },
        {
            "id": "rule_url_shortener",
            "description": "URL — домен сокращателя ссылок",
            "condition": "URL_SHORTENER == true",
            "verdict": "suspicious",
            "reason": "url_shortener",
            "weight": 0.8,
        },
        {
            "id": "rule_url_credentials",
            "description": "Логин/пароль прямо в URL",
            "condition": "URL_CREDENTIALS == true",
            "verdict": "suspicious",
            "reason": "credentials_in_url",
            "weight": 0.8,
        },
        {
            "id": "rule_url_idn",
            "description": "Punycode/IDN в домене (визуальные двойники)",
            "condition": "URL_IDN == true",
            "verdict": "suspicious",
            "reason": "idn_characters",
            "weight": 0.8,
        },
        {
            "id": "rule_url_port",
            "description": "Нестандартный порт в URL",
            "condition": "URL_PORT == true",
            "verdict": "suspicious",
            "reason": "non_standard_port",
            "weight": 0.6,
        },
        {
            "id": "rule_html_steal",
            "description": "Форма отправляет данные на чужой домен",
            "condition": "HTML_CROSS_DOMAIN_ACTION == true",
            "verdict": "phishing",
            "reason": "cross_domain_form_action",
            "weight": 1.0,
        },
        {
            "id": "rule_html_password_capture",
            "description": "Страница содержит поле пароля",
            "condition": "HTML_PASSWORD_CAPTURE == true",
            "verdict": "suspicious",
            "reason": "password_capture",
            "weight": 0.6,
        },
        {
            "id": "rule_html_link_text_mismatch",
            "description": "Отображаемый текст ссылки не совпадает с фактическим адресом",
            "condition": "HTML_LINK_MISMATCH == true",
            "verdict": "suspicious",
            "reason": "displayed_link_mismatch",
            "weight": 0.6,
        },
        {
            "id": "rule_brand_domain_mismatch",
            "description": "Бренд на странице не соответствует домену",
            "condition": "BRAND_DOMAIN_MISMATCH == true",
            "verdict": "suspicious",
            "reason": "brand_domain_mismatch",
            "weight": 0.9,
        },
        {
            "id": "rule_office_macros",
            "description": "В Office-документе есть макросы",
            "condition": "OFFICE_MACROS == true",
            "verdict": "phishing",
            "reason": "office_macros",
            "weight": 0.9,
        },
        {
            "id": "rule_path_traversal",
            "description": "Архив содержит path traversal",
            "condition": "ARCHIVE_PATH_TRAVERSAL == true",
            "verdict": "phishing",
            "reason": "archive_path_traversal",
            "weight": 1.0,
        },
        {
            "id": "rule_pdf_javascript",
            "description": "PDF содержит JavaScript",
            "condition": "PDF_JS == true",
            "verdict": "phishing",
            "reason": "pdf_javascript",
            "weight": 1.0,
        },
        {
            "id": "rule_eml_reply_to_mismatch",
            "description": "Reply-To не совпадает с доменом From",
            "condition": "EML_REPLY_TO_MISMATCH == true",
            "verdict": "suspicious",
            "reason": "reply_to_mismatch",
            "weight": 0.6,
        },
        {
            "id": "rule_suspicious_js",
            "description": "Подозрительный JS (eval, редирект)",
            "condition": "SUSPICIOUS_JS == true",
            "verdict": "suspicious",
            "reason": "suspicious_js",
            "weight": 0.5,
        },
    ]


def _kb_rules(limit: int = 200) -> list[dict]:
    """Derive campaign-level rules from the knowledge base, if available."""
    try:
        from kb.db import get_db, init_db
    except Exception:
        return []

    try:
        init_db()
        with get_db() as conn:
            rows = conn.execute(
                "SELECT id, brand_name, dom_hash, object_count FROM campaigns "
                "ORDER BY COALESCE(last_seen, created_at) DESC LIMIT ?",
                (limit,),
            ).fetchall()
    except Exception:
        return []

    rules = []
    for row in rows:
        rules.append(
            {
                "id": f"rule_campaign_{row['id']}",
                "description": (
                    f"Кампания {row['id']} (бренд: {row['brand_name'] or 'не указан'}, "
                    f"объектов: {row['object_count'] or 0})"
                ),
                "condition": f"CAMPAIGN_{row['id']} == true",
                "verdict": "suspicious",
                "reason": "known_campaign",
                "weight": 0.7,
                "provenance": {
                    "campaign_id": row["id"],
                    "dom_hash": row["dom_hash"],
                    "brand_name": row["brand_name"],
                },
            }
        )
    return rules


def _filter_rules_on_legit(
    rules: list[dict], legit_samples: list[dict] | None
) -> tuple[list[dict], list[str]]:
    """Drop blocking rules that fire on known legitimate samples (TZ p. 4.1.7)."""
    if not legit_samples:
        return rules, []

    kept: list[dict] = []
    filtered_ids: list[str] = []
    for rule in rules:
        if rule.get("verdict") == "phishing":
            cond = rule.get("condition", "")
            if any(match_rule_condition(cond, sample) for sample in legit_samples):
                filtered_ids.append(str(rule.get("id", "")))
                continue
        kept.append(rule)
    return kept, filtered_ids


def build_rules(
    from_kb: bool = False,
    legit_samples: list[dict] | None = None,
) -> dict:
    rules = _base_rules()
    for rule in rules:
        if "provenance" not in rule:
            code = str(rule.get("condition", "")).split(" == ")[0].strip()
            rule["provenance"] = {
                "reason_code": code,
                "source": "docs/reason-codes.yaml",
            }
    if from_kb:
        rules.extend(_kb_rules())
    rules, filtered_ids = _filter_rules_on_legit(rules, legit_samples)
    return {
        "version": GENERATOR_VERSION,
        "generated_by": GENERATED_BY,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": "rules/export.py",
        "provenance": {
            "generator_version": GENERATOR_VERSION,
            "reason_codes": "docs/reason-codes.yaml",
            "knowledge_base": "kb/phishing.db" if from_kb else None,
            "from_kb": from_kb,
            "legit_checked_count": len(legit_samples) if legit_samples else 0,
            "filtered_rules": filtered_ids,
        },
        "rules": rules,
    }


def build_yara() -> str:
    generated_at = datetime.now(timezone.utc).isoformat()
    return f"""/*
  Phishing Intelligence Pipeline - YARA signatures
  version: {GENERATOR_VERSION}
  generated_at: {generated_at}
  generator: {GENERATED_BY} (rules/export.py)
  provenance: docs/reason-codes.yaml -> attachment indicators
*/

rule Office_Macros_MVP
{{
    meta:
        description = "Office document with VBA macros"
        author = "{GENERATED_BY}"
        version = "{GENERATOR_VERSION}"
        reason_code = "OFFICE_MACROS"
    strings:
        $zip = {{ 50 4B 03 04 }}
        $vba = "vbaProject.bin" ascii nocase
    condition:
        $zip at 0 and $vba
}}

rule Pdf_JavaScript_MVP
{{
    meta:
        description = "PDF document with embedded JavaScript"
        author = "{GENERATED_BY}"
        version = "{GENERATOR_VERSION}"
        reason_code = "PDF_JS"
    strings:
        $pdf = "%PDF-"
        $js1 = "/JavaScript" ascii nocase
        $js2 = "/JS" ascii nocase
    condition:
        $pdf at 0 and any of ($js*)
}}

rule Archive_Path_Traversal_MVP
{{
    meta:
        description = "Archive entries attempting path traversal"
        author = "{GENERATED_BY}"
        version = "{GENERATOR_VERSION}"
        reason_code = "ARCHIVE_PATH_TRAVERSAL"
    strings:
        $zip = {{ 50 4B 03 04 }}
        $trav = "../" ascii
        $trav2 = "..\\\\" ascii
    condition:
        $zip at 0 and 2 of them
}}

rule Obfuscated_JavaScript_MVP
{{
    meta:
        description = "JavaScript using eval/atob-style obfuscation"
        author = "{GENERATED_BY}"
        version = "{GENERATOR_VERSION}"
        reason_code = "SUSPICIOUS_JS"
    strings:
        $eval = "eval(" ascii
        $atob = "atob(" ascii
        $fromcharcode = "fromCharCode" ascii
    condition:
        $eval and 1 of ($atob, $fromchar*)
}}
"""


def export_rules(
    from_kb: bool = False,
    legit_samples: list[dict] | None = None,
) -> dict:
    """Write ``rules.json`` and ``rules.yar`` and return the JSON payload."""
    payload = build_rules(from_kb=from_kb, legit_samples=legit_samples)
    OUTPUT_FILE.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    YARA_FILE.write_text(build_yara(), encoding="utf-8")
    log_event(
        "rules_exported",
        version=payload["version"],
        from_kb=from_kb,
        rules_count=len(payload["rules"]),
        legit_checked=payload["provenance"]["legit_checked_count"],
        filtered_count=len(payload["provenance"]["filtered_rules"]),
    )
    print(f"[+] Правила экспортированы: {OUTPUT_FILE}")
    print(f"[+] YARA-сигнатуры экспортированы: {YARA_FILE}")
    print(f"Всего правил: {len(payload['rules'])}")
    return payload


if __name__ == "__main__":
    export_rules()
