import asyncio
from pathlib import Path

from render.renderer import render_html
from renderer.renderer import render_page

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def test_her_renderer_wrapper_matches_ours(tmp_path: Path) -> None:
    html = (FIXTURES / "render_dynamic.html").read_text(encoding="utf-8")
    out = tmp_path / "shot.png"

    asyncio.new_event_loop().run_until_complete(
        render_page(str(FIXTURES / "render_dynamic.html"), str(out))
    )

    ours = render_html(html, defer_ms=100)
    ours.save_screenshot(tmp_path / "sync_shot.png")

    assert out.exists()
    assert out.read_bytes().startswith(PNG_SIGNATURE)
    assert ours.errors == []
