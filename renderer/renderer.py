import asyncio
from pathlib import Path

from render.renderer import render_html


async def render_page(html_path: str, output_image: str):
    html = Path(html_path).read_text(encoding="utf-8")
    features = await asyncio.get_running_loop().run_in_executor(
        None, render_html, html
    )
    features.save_screenshot(Path(output_image))
    if features.errors:
        print(f"[!] ошибки рендера: {features.errors}")
