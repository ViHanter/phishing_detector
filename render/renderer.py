import hashlib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from parsers.html_parser import HtmlFeatures, parse_html

DEFAULT_DEFER_MS = 1000
DEFAULT_TIMEOUT_MS = 30000


@dataclass
class RenderFeatures:
    # 1 слой
    sha256: str = ""
    raw_size: int = 0

    screenshot_png: bytes = b""
    screenshot_sha256: str = ""
    screenshot_size: int = 0

    dom_html: str = ""
    dom_length: int = 0

    requests: list[str] = field(default_factory=list)
    blocked_http: list[str] = field(default_factory=list)

    console_errors: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)

    rendered: HtmlFeatures = field(default_factory=HtmlFeatures)

    # ошибки
    errors: list[str] = field(default_factory=list)

    def save_screenshot(self, path: Path) -> None:
        path.write_bytes(self.screenshot_png)


def render_html(
    html: str,
    defer_ms: int = DEFAULT_DEFER_MS,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    base_url: str = "",
) -> RenderFeatures:
    f = RenderFeatures(raw_size=len(html))

    text = html.strip()
    if not text:
        f.errors.append("empty html")
        return f

    f.sha256 = hashlib.sha256(html.encode("utf-8", errors="replace")).hexdigest()

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        f.errors.append("playwright not installed")
        return f

    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page()

            def _route_handler(route):
                url = route.request.url
                f.requests.append(url)
                if url.startswith(("http://", "https://")):
                    f.blocked_http.append(url)
                    route.abort()
                else:
                    route.continue_()

            # сеть недоступна: все http(s) запросы страниц отбиваются (ТЗ п. 4.2.4)
            page.route("**/*", _route_handler)
            page.on(
                "console",
                lambda m: (
                    f.console_errors.append(m.text) if m.type == "error" else None
                ),
            )
            page.on("pageerror", lambda e: f.page_errors.append(str(e)))

            try:
                page.set_content(text, timeout=timeout_ms)
                page.wait_for_timeout(defer_ms)
            except Exception as e:
                f.errors.append(f"render error {e}")

            f.screenshot_png = page.screenshot(type="png")
            f.screenshot_sha256 = hashlib.sha256(f.screenshot_png).hexdigest()
            f.screenshot_size = len(f.screenshot_png)

            f.dom_html = page.content()
            f.dom_length = len(f.dom_html)
            f.rendered = parse_html(f.dom_html, base_url=base_url)

            browser.close()
    except Exception as e:
        f.errors.append(f"render error {e}")
        return f

    return f


def render_payload(features: RenderFeatures) -> dict[str, object]:
    # json-безопасная форма результата: байты скрина заменяются метаданными
    payload = asdict(features)
    payload["screenshot_png"] = (
        f"<<{features.screenshot_size} bytes, sha256={features.screenshot_sha256}>>"
    )
    return payload


if __name__ == "__main__":
    import json
    import sys

    args = sys.argv[1:]
    if not args:
        print(
            "usage: python -m render.renderer <HTML FILE> [--png OUT.png]",
            file=sys.stderr,
        )
        sys.exit(2)

    with open(args[0], encoding="utf-8") as fh:
        html = fh.read()

    features = render_html(html)
    if "--png" in args:
        features.save_screenshot(Path(args[args.index("--png") + 1]))
    print(json.dumps(render_payload(features), ensure_ascii=False, indent=2))
