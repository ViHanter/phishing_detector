import json
import re
from pathlib import Path
from typing import Callable

import yaml

from .client import LlmResult, LlmSettings, chat

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
REASON_CODES_FILE = Path(__file__).resolve().parent.parent / "docs" / "reason-codes.yaml"
LLM_RULES_FILE = RULES_DIR / "llm_rules.json"

SYSTEM_PROMPT = (
    "Ты модуль генерации правил антифишинговой системы. Ты получаешь текстовое "
    "описание угрозы и возвращаешь JSON со строгим форматом "
    '{"rules": [{"id": "rule_...", "description": "...", '
    '"condition": "<CODE> == true", "verdict": "phishing|suspect|clean", '
    '"weight": 0.0..1.0}]. '
    "CONDITION может быть ТОЛЬКО одним из кодов: {codes}. "
    "Никаких других условий и пояснений не возвращай — только JSON."
)


def available_codes() -> list[str]:
    with open(REASON_CODES_FILE, encoding="utf-8") as fh:
        pack = yaml.safe_load(fh)
    return [code["id"] for code in pack.get("codes", [])]


def _extract_json(text: str) -> dict[str, object] | None:
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        return None
    try:
        parsed = json.loads(match.group(0))
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def generate_rules(
    description: str,
    settings: LlmSettings | None = None,
    transport: Callable[[bytes, dict[str, str]], str] | None = None,
) -> LlmResult:
    result = LlmResult()
    codes = available_codes()
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT.replace("{codes}", ", ".join(codes))},
        {"role": "user", "content": description},
    ]
    raw = chat(messages, settings, transport)
    result.errors.extend(raw.errors)

    parsed = _extract_json(raw.text) if raw.text else None
    if parsed is None:
        result.errors.append("llm returned no valid json")
        return result

    valid_codes = set(codes)
    raw_rules = parsed.get("rules")
    rules = [
        {
            "id": rule["id"],
            "description": str(rule.get("description", "")),
            "condition": str(rule["condition"]),
            "verdict": str(rule.get("verdict", "suspect")),
            "weight": float(rule.get("weight", 0.8)),
            "source": "llm",
        }
        for rule in (raw_rules if isinstance(raw_rules, list) else [])
        if isinstance(rule, dict)
        and "id" in rule
        and "condition" in rule
        and str(rule["condition"]).split(" == ")[0] in valid_codes
    ]
    if not rules:
        result.errors.append("llm produced no rules with valid codes")
        return result

    for rule in rules:
        rule.setdefault("verdict", "suspect")
        rule.setdefault("weight", 0.8)
        rule.setdefault("source", "llm")

    result.text = json.dumps({"rules": rules}, ensure_ascii=False, indent=2)
    return result


def merge_into_rules(packet: str, out_file: Path = LLM_RULES_FILE) -> list[str]:
    parsed = json.loads(packet)
    existing: dict[str, dict] = {}
    if out_file.exists():
        existing = {
            rule["id"]: rule
            for rule in json.loads(out_file.read_text(encoding="utf-8"))["rules"]
        }
    for rule in parsed["rules"]:
        existing[rule["id"]] = rule
    merged = {
        "version": "1.1",
        "generated_by": "Phishing Intelligence Pipeline (LLM)",
        "rules": list(existing.values()),
    }
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(
        json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return [rule["id"] for rule in merged["rules"]]


if __name__ == "__main__":
    import sys

    args = sys.argv[1:]
    if not args:
        print(
            "usage: python -m llm.generate_rules <FILE.md или '-' для stdin>",
            file=sys.stderr,
        )
        print("env: LLM_BASE_URL, LLM_MODEL, LLM_API_KEY", file=sys.stderr)
        sys.exit(2)

    source = sys.stdin.read() if args[0] == "-" else Path(args[0]).read_text(encoding="utf-8")
    generated = generate_rules(source)
    if generated.errors:
        print(json.dumps({"errors": generated.errors}, ensure_ascii=False), file=sys.stderr)
        sys.exit(1)
    ids = merge_into_rules(generated.text)
    print(f"[+] правил в {LLM_RULES_FILE}: {len(ids)}")
    print(generated.text)
