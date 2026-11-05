import hashlib
from pathlib import Path

from parsers.html_parser import parse_html
from render.renderer import RenderFeatures, render_html
from render.renderer import render_payload

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_dynamic_dom_and_blocked_network() -> None:
    html = (FIXTURES / "render_dynamic.html").read_text(encoding="utf-8")

    static = parse_html(html)
    assert "https://evil.ru/dyn" not in static.links

    f = render_html(html, defer_ms=1500)

    assert isinstance(f, RenderFeatures)
    assert f.errors == []

    assert f.screenshot_png != b""
    assert f.screenshot_sha256 == hashlib.sha256(f.screenshot_png).hexdigest()
    assert f.dom_length > 0

    assert "https://evil.ru/dyn" in f.rendered.links

    assert f.blocked_http != []
    assert all(url == "http://cdn.evil.ru/logo.png" for url in f.blocked_http)
    assert sorted(f.requests) == sorted(f.blocked_http)

    assert "http://cdn.evil.ru/logo.png" in " ".join(f.page_errors) or (
        f.page_errors == []
    )


def test_screenshot_saving(tmp_path: Path) -> None:
    html = "<html><body><h1>hi</h1></body></html>"
    f = render_html(html, defer_ms=100)
    out = tmp_path / "shot.png"

    f.save_screenshot(out)
    assert out.read_bytes() == f.screenshot_png
    assert hashlib.sha256(out.read_bytes()).hexdigest() == f.screenshot_sha256


def test_payload_is_json_safe() -> None:
    html = (FIXTURES / "render_dynamic.html").read_text(encoding="utf-8")
    f = render_html(html, defer_ms=100)
    payload = render_payload(f)

    assert not isinstance(payload["screenshot_png"], bytes)
    assert f.screenshot_sha256 in str(payload["screenshot_png"])


def test_empty_html() -> None:
    f = render_html("")

    assert f.errors == ["empty html"]
    assert f.sha256 == ""
