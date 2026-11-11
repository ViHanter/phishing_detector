from pathlib import Path

from llm.client import LlmSettings, chat
from llm.explain import explain, explain_fallback
from llm.generate_rules import available_codes, generate_rules, merge_into_rules

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _fake_transport(payload: str):
    import json as _json

    def transport(data: bytes, headers: dict[str, str]) -> str:
        assert _json.loads(data.decode("utf-8"))["messages"]
        return _json.dumps({"choices": [{"message": {"content": payload}}]})

    return transport


def test_chat_transport_error_collected() -> None:
    def broken(data: bytes, headers: dict[str, str]) -> str:
        raise ConnectionError("no network")

    r = chat([{"role": "user", "content": "hi"}], LlmSettings("x", "m"), broken)

    assert r.text == ""
    assert any("llm call error" in e for e in r.errors)


def test_generate_rules_validates_codes() -> None:
    codes = available_codes()
    good_code = next(c for c in codes if c.startswith("URL_"))
    payload = (
        '{"rules": [{"id": "rule_x", "description": "d", "condition": "'
        + good_code
        + ' == true", "verdict": "phishing", "weight": 0.9}, '
        '{"id": "rule_bad", "condition": "MADE_UP_CODE == true"}]}'
    )

    r = generate_rules("описание", settings=LlmSettings("x", "m"), transport=_fake_transport(payload))

    assert r.errors == []
    rules = __import__("json").loads(r.text)["rules"]
    assert [x["id"] for x in rules] == ["rule_x"]


def test_generate_rules_no_json() -> None:
    r = generate_rules("d", settings=LlmSettings("x", "m"), transport=_fake_transport("не json"))

    assert r.errors == ["llm returned no valid json"]


def test_merge_into_rules(tmp_path: Path) -> None:
    out = tmp_path / "llm_rules.json"
    import json as _json

    packet = _json.dumps(
        {"rules": [{"id": "n1", "condition": "URL_IP_HOST == true"}]}, ensure_ascii=False
    )
    ids = merge_into_rules(packet, out_file=out)
    second = merge_into_rules(
        _json.dumps({"rules": [{"id": "n1", "condition": "URL_IP_HOST == true", "weight": 0.5}, {"id": "n2"}]}),
        out_file=out,
    )

    assert set(second) == {"n1", "n2"}
    merged = _json.loads(out.read_text(encoding="utf-8"))
    assert len(merged["rules"]) == 2
    weights = {r["id"]: r.get("weight") for r in merged["rules"]}
    assert weights["n1"] == 0.5


def test_explain_offline_fallback() -> None:
    r = explain("suspicious", ["URL_IP_HOST"], settings=LlmSettings("x", "m"), transport=_fake_transport("x"))

    r2 = explain("suspicious", ["URL_IP_HOST"], settings=LlmSettings("x", "m"), transport=_fake_transport("объяснение"))
    assert r2.errors == []
    assert r2.text == "объяснение"
    result = explain("suspicious", ["URL_IP_HOST"])
    assert result.errors == []
    assert "IP" in result.text


def test_explain_no_reasons() -> None:
    r = explain("clean", [])

    assert r.errors == []
    assert "безопас" in r.text or "Чисто" in r.text or "не обнаружено" in r.text


def test_explain_fallback_text() -> None:
    text = explain_fallback("phishing", ["HTML_CROSS_DOMAIN_ACTION"])

    assert "фишинговый" in text
    assert "чужой домен" in text
