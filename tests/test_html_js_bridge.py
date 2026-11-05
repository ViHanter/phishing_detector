from pathlib import Path

from parsers.html_parser import parse_html

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_inline_js_flags_come_from_js_parser() -> None:
    html = (FIXTURES / "phish_inline_js.html").read_text(encoding="utf-8")
    f = parse_html(html, base_url="https://bank.example/login")

    assert f.errors == []
    assert f.scripts_inline_count == 1
    assert len(f.inline_scripts) == 1

    js = f.js
    assert js.looks_obfuscated is True
    assert js.blob_count == 1
    assert js.eval_count >= 1
    assert js.posts_input_data is True
    assert js.checks_antibot is True
    assert js.defers_load is True
    assert "https://evil.ru/collect" in js.urls

    assert f.forms[0].action_resolved == "https://evil.ru/pay"
    assert f.password_capture is True


def test_benign_page_html_js_clean() -> None:
    html = (FIXTURES / "benign.js").read_text(encoding="utf-8")
    page = f"<html><body><h1>hi</h1><script>document.body.className='light'\
</script></body></html>"
    f = parse_html(page)

    assert f.errors == []
    assert f.js.looks_obfuscated is False
    assert f.js.posts_input_data is False
    assert f.js.checks_antibot is False
