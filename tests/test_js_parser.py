from pathlib import Path

from parsers.js_parser import JsFeatures, parse_js

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_obfuscated_script() -> None:
    source = (FIXTURES / "obfuscated.js").read_text(encoding="utf-8")
    f = parse_js(source)

    assert isinstance(f, JsFeatures)
    assert f.errors == []

    # 1 слой: блоб, исполнение строк, сетевой вызов, таймер
    assert f.blob_count == 1
    assert f.eval_count == 2
    assert f.network_call_count == 1
    assert f.timer_count == 1
    assert f.dom_write_count == 1

    # энтропия выше порога из-за блоба
    assert f.entropy > 5.2

    # группа: обработчики событий и url-литералы
    assert f.event_handlers == ["submit", "beforeunload"]
    assert f.urls == ["https://evil.ru/c"]

    # 2 слой: все фишинг-признаки сработали
    assert f.looks_obfuscated is True
    assert f.writes_dom is True
    assert f.defers_load is True
    assert f.posts_input_data is True
    assert f.checks_antibot is True


def test_benign_script() -> None:
    source = (FIXTURES / "benign.js").read_text(encoding="utf-8")
    f = parse_js(source)

    assert f.errors == []
    assert f.blob_count == 0
    assert f.eval_count == 0
    assert f.storage_call_count == 1
    assert f.dom_build_count == 1

    # 2 слой: ничего подозрительного
    assert f.looks_obfuscated is False
    assert f.defers_load is False
    assert f.posts_input_data is False
    assert f.checks_antibot is False

    # признак: обычный скрипт тоже пишет DOM - это факт, а не фишинг-вердикт
    assert f.writes_dom is True

    # url-литералы в коде вытащены
    assert "https://example.com/help" in f.urls


def test_eval_with_blob_is_obfuscated() -> None:
    # блоб + исполнение строки - обфускация даже при невысокой энтропии
    blob = "A" * 200
    source = f"var a = '{blob}'; eval(decode(a));"

    f = parse_js(source)

    assert f.blob_count == 1
    assert f.eval_count == 1
    assert f.looks_obfuscated is True


def test_input_data_without_network_is_clean() -> None:
    # обработчик ввода есть, но отправки данных нет - не признак
    source = 'document.addEventListener("submit", function (e) { e.target.reset(); });'

    f = parse_js(source)

    assert f.posts_input_data is False
    assert f.event_handlers == ["submit"]


def test_empty_script() -> None:
    f = parse_js("")

    assert f.errors == ["empty script"]
    assert f.entropy == 0.0
    assert f.sha256 == ""
    assert f.raw_size == 0


def test_whitespace_only() -> None:
    f = parse_js("   \n\t  ")

    assert f.errors == ["empty script"]
