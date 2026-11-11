import json
import os
from pathlib import Path
from typing import Callable

import yaml

from .client import LlmResult, LlmSettings, chat

REASON_CODES_FILE = Path(__file__).resolve().parent.parent / "docs" / "reason-codes.yaml"
EXPLAIN_PROMPT = (
    "Ты интерфейс антифишинговой системы. Тебе дан вердикт и коды причин. "
    "Напиши пользователю 2-4 предложения простым языком, почему объект безопасен "
    "или нет, упоминая только перечисленные причины. Без markdown, без списков."
)


def _static_meanings() -> dict[str, str]:
    with open(REASON_CODES_FILE, encoding="utf-8") as fh:
        pack = yaml.safe_load(fh)
    return {code["id"]: code.get("meaning", "") for code in pack.get("codes", [])}


def explain_fallback(verdict: str, reason_codes: list[str]) -> str:
    meanings = _static_meanings()
    if not reason_codes:
        return "Угроз не обнаружено: подозрительных признаков разбор не нашёл."
    bullets = "; ".join(meanings.get(code, code) for code in reason_codes)
    trait = {
        "phishing": "Объект классифицирован как фишинговый",
        "suspicious": "Объект вызывает подозрение",
        "clean": "Объект выглядит безопасным",
    }.get(verdict, "Вердикт" + verdict)
    return f"{trait}. Причины: {bullets}."


def explain(
    verdict: str,
    reason_codes: list[str],
    settings: LlmSettings | None = None,
    transport: Callable[[bytes, dict[str, str]], str] | None = None,
) -> LlmResult:
    settings = settings or LlmSettings.from_env()
    if os.environ.get("LLM_OFFLINE") == "1":
        llm = LlmResult()
        llm.text = explain_fallback(verdict, reason_codes)
        return llm

    if not reason_codes:
        llm = LlmResult()
        llm.text = explain_fallback(verdict, reason_codes)
        return llm

    messages = [
        {"role": "system", "content": EXPLAIN_PROMPT},
        {
            "role": "user",
            "content": f"Вердикт: {verdict}\nКоды причин: {', '.join(reason_codes)}",
        },
    ]
    llm = chat(messages, settings, transport)
    if llm.errors or not llm.text:
        llm.errors = []
        llm.text = explain_fallback(verdict, reason_codes)
    return llm


if __name__ == "__main__":
    import sys

    payload = json.load(sys.stdin)
    result = explain(
        payload.get("verdict", ""), payload.get("reasons", []),
        )
    print(result.text)
