import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup, Tag

from .js_parser import JsFeatures, aggregate_jfeatures, parse_js
from .url_parser import parse_url


@dataclass
class FormFeatures:
    action: str = ""
    action_resolved: str = ""
    method: str = "GET"
    field_types: list[str] = field(default_factory=list)
    hidden_fields: list[str] = field(default_factory=list)
    is_javascript_action: bool = False


@dataclass
class HtmlFeatures:
    # 1 слой
    raw: str = ""
    base_url: str = ""
    title: str = ""
    base_href: str = ""
    tag_count: int = 0
    doc_length: int = 0

    forms: list[FormFeatures] = field(default_factory=list)

    iframes: list[str] = field(default_factory=list)
    iframes_with_srcdoc: int = 0

    scripts_inline_count: int = 0
    scripts_external: list[str] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)

    js: JsFeatures = field(default_factory=JsFeatures)

    links: list[str] = field(default_factory=list)

    meta_refresh_delay: int | None = None
    meta_refresh_url: str = ""

    # Origin of the page itself. Used to decide whether a form action leaves
    # the site even when the API did not receive a base_url.
    page_origin: str = ""
    page_origin_source: str = "unknown"

    external_hosts: list[str] = field(default_factory=list)

    # Текст страницы (усечённый) для текстового сопоставления бренда, favicon
    # и сравнения отображаемой ссылки с фактическим href.
    visible_text: str = ""
    favicon_url: str = ""
    displayed_link_mismatch: bool = False
    displayed_link_mismatch_examples: list[str] = field(default_factory=list)

    # 2 слой
    cross_domain_action: bool = False
    password_capture: bool = False

    # ошибки
    errors: list[str] = field(default_factory=list)


def _tag_attr(tag: Tag, name: str) -> str:
    value = tag.get(name, "")
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(str(part) for part in value)
    return ""


def _resolve_url(url: str, base_for_join: str) -> str:
    if not url or url.startswith("#"):
        return ""

    for prefix in ("javascript:", "data:", "about:", "mailto:", "tel:"):
        if url.lower().startswith(prefix):
            return ""

    return urljoin(base_for_join, url)


def _host_from_absolute(url: str) -> str:
    """Host only for explicit http(s) URLs; relative actions return ''."""
    try:
        parsed = urlsplit((url or "").strip())
    except ValueError:
        return ""
    if parsed.scheme.lower() not in {"http", "https"}:
        return ""
    return (parsed.hostname or "").lower()


def _origin_from_url(url: str) -> str:
    """Normalized scheme://host[:port] without credentials or path."""
    try:
        parsed = urlsplit((url or "").strip())
    except ValueError:
        return ""
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return ""
    netloc = parsed.netloc.rsplit("@", 1)[-1]
    return f"{parsed.scheme.lower()}://{netloc}"


def _site_from_url(url: str) -> str:
    """Registrable domain (eTLD+1), falling back to the exact host for IPs."""
    features = parse_url(url or "")
    if features.domain and features.suffix:
        return f"{features.domain}.{features.suffix}".lower()
    return _host_from_absolute(url)


def _set_page_origin(f: HtmlFeatures, url: str, source: str) -> bool:
    origin = _origin_from_url(url)
    if not origin:
        return False
    f.page_origin = origin
    f.page_origin_source = source
    return True


def parse_html(html: str, base_url: str = "") -> HtmlFeatures:
    f = HtmlFeatures(raw=html, base_url=base_url)
    text = html.strip()

    if not text:
        f.errors.append("empty html")
        return f

    f.doc_length = len(text)

    soup = BeautifulSoup(text, "html.parser")
    f.tag_count = len(soup.find_all(True))
    if soup.title and soup.title.string:
        f.title = soup.title.string.strip()

    # признак: тег base перенаправляет резолвинг всех относительных ссылок
    base_for_join = base_url
    if isinstance(base_tag := soup.find("base"), Tag):
        base_href_value = _tag_attr(base_tag, "href")
        if base_href_value:
            f.base_href = base_href_value
            base_for_join = urljoin(base_url or "", base_href_value)

    # Явные указания origin страницы. Порядок приоритета зафиксирован:
    # аргумент API → <base href> → canonical → og:url.
    canonical_url = ""
    for link_tag in soup.find_all("link"):
        rel_values = _tag_attr(link_tag, "rel").lower().split()
        if "canonical" in rel_values:
            canonical_url = _tag_attr(link_tag, "href")
            if canonical_url:
                break

    og_url = ""
    for meta in soup.find_all("meta"):
        if _tag_attr(meta, "property").lower() == "og:url":
            og_url = _tag_attr(meta, "content")
            if og_url:
                break

    if not _set_page_origin(f, base_url, "provided"):
        if not _set_page_origin(f, base_for_join if f.base_href else "", "base_href"):
            if not _set_page_origin(f, canonical_url, "canonical"):
                _set_page_origin(f, og_url, "og_url")

    # группа: формы - куда уходят данные, какие поля ввода
    for form in soup.find_all("form"):
        form_features = FormFeatures()
        action = _tag_attr(form, "action")
        form_features.action = action
        if action.lower().startswith("javascript:"):
            form_features.is_javascript_action = True
        else:
            form_features.action_resolved = _resolve_url(action, base_for_join)

        form_features.method = _tag_attr(form, "method").upper() or "GET"

        for inp in form.find_all("input"):
            input_type = _tag_attr(inp, "type") or "text"
            form_features.field_types.append(input_type)
            if input_type == "hidden":
                form_features.hidden_fields.append(_tag_attr(inp, "name"))

        f.forms.append(form_features)

    # группа: iframes - страница внутри страницы
    for iframe in soup.find_all("iframe"):
        if "srcdoc" in iframe.attrs:
            f.iframes_with_srcdoc += 1

        src = _resolve_url(_tag_attr(iframe, "src"), base_for_join)
        if src:
            f.iframes.append(src)

    # группа: scripts - инлайн или внешний файл, текст инлайна не сохраняем
    scripts_count = 0
    for script in soup.find_all("script"):
        scripts_count += 1
        src = _resolve_url(_tag_attr(script, "src"), base_for_join)
        if src:
            f.scripts_external.append(src)
        elif script.string:
            f.inline_scripts.append(script.string)

    f.scripts_inline_count = scripts_count - len(f.scripts_external)
    f.js = aggregate_jfeatures([parse_js(text) for text in f.inline_scripts])

    # группа: links - все гиперссылки на странице
    for a in soup.find_all("a", href=True):
        link = _resolve_url(_tag_attr(a, "href"), base_for_join)
        if link:
            f.links.append(link)

    # Отображаемый текст ссылки против фактического href. Ссылка, где написано
    # «bank.ru», а ведёт на чужой хост, — классическая уловка фишинга.
    try:
        from core.brand_match import is_link_text_mismatch

        for a in soup.find_all("a", href=True):
            resolved = _resolve_url(_tag_attr(a, "href"), base_for_join)
            if not resolved:
                continue
            label = a.get_text(" ", strip=True)
            if label and is_link_text_mismatch(label, resolved):
                f.displayed_link_mismatch = True
                if len(f.displayed_link_mismatch_examples) < 5:
                    f.displayed_link_mismatch_examples.append(f"{label} -> {resolved}")
    except Exception:
        # Сравнение ссылок не должно ронять разбор страницы.
        pass

    # favicon / иконка сайта: используется для визуального сопоставления бренда.
    for link_tag in soup.find_all("link"):
        rel_values = _tag_attr(link_tag, "rel").lower().split()
        if any(value in {"icon", "shortcut", "apple-touch-icon"} for value in rel_values):
            favicon = _resolve_url(_tag_attr(link_tag, "href"), base_for_join)
            if favicon:
                f.favicon_url = favicon
                break

    # Текст без разметки (усечён): нужен для текстового сопоставления бренда.
    f.visible_text = soup.get_text(" ", strip=True)[:4000]

    # группа: meta refresh - редирект средствами HTML
    for meta in soup.find_all("meta"):
        if _tag_attr(meta, "http-equiv").lower() != "refresh":
            continue

        # первый meta refresh на странице выигрывает
        if f.meta_refresh_delay is not None or f.meta_refresh_url:
            continue

        content = _tag_attr(meta, "content")
        match = re.search(r"(\d*)\s*;?\s*url=(\S+)", content, re.IGNORECASE)
        if match:
            delay = match.group(1)
            f.meta_refresh_delay = int(delay) if delay else 0
            f.meta_refresh_url = _resolve_url(
                match.group(2).strip("'\""), base_for_join
            )
        elif content.strip().isdigit():
            f.meta_refresh_delay = int(content.strip())

    # группа: прочие ресурсы - img и стили, только для подсчёта внешних доменов
    resources = list(f.iframes) + list(f.scripts_external)
    for img in soup.find_all("img"):
        resolved = _resolve_url(_tag_attr(img, "src"), base_for_join)
        if resolved:
            resources.append(resolved)

    for link_tag in soup.find_all("link"):
        resolved = _resolve_url(_tag_attr(link_tag, "href"), base_for_join)
        if resolved:
            resources.append(resolved)

    # признак: уникальные домены всех внешних ресурсов (реюз своего же url_parser)
    host_set = set()
    for resource_url in resources:
        url_features = parse_url(resource_url)
        if url_features.hostname:
            host_set.add(url_features.hostname)

    f.external_hosts = sorted(host_set)

    # 2 слой - фишинг-признаки

    # Если явный origin неизвестен, выводим его только при повторении одного
    # хоста в нескольких независимых местах: ссылках, action-ах или iframe-ах.
    if f.page_origin_source == "unknown":
        observations: list[tuple[str, str, str]] = []
        for index, form_features in enumerate(f.forms):
            host = _host_from_absolute(form_features.action)
            if host:
                observations.append((f"form:{index}", form_features.action, host))
        for index, url in enumerate(f.iframes):
            host = _host_from_absolute(url)
            if host:
                observations.append((f"iframe:{index}", url, host))
        for index, url in enumerate(f.links):
            host = _host_from_absolute(url)
            if host:
                observations.append((f"link:{index}", url, host))

        places_by_host: dict[str, set[str]] = {}
        first_url_by_host: dict[str, str] = {}
        first_order_by_host: dict[str, int] = {}
        for order, (place, url, host) in enumerate(observations):
            places_by_host.setdefault(host, set()).add(place)
            first_url_by_host.setdefault(host, url)
            first_order_by_host.setdefault(host, order)

        candidates = [host for host in places_by_host if len(places_by_host[host]) >= 2]
        if candidates:
            inferred_host = max(
                candidates,
                key=lambda host: (len(places_by_host[host]), -first_order_by_host[host]),
            )
            _set_page_origin(f, first_url_by_host[inferred_host], "inferred")

    # признак: action формы уходит на домен, чужой для страницы.
    # Origin Unknown → безопасный дефолт False; пустой/относительный action
    # hostile host не даёт, поэтому _host_from_absolute требует http(s).
    page_host = _host_from_absolute(f.page_origin)
    page_site = _site_from_url(f.page_origin)
    base_href_site = _site_from_url(base_for_join) if f.base_href else ""
    if page_host:
        for form_features in f.forms:
            action_host = _host_from_absolute(form_features.action_resolved)
            action_site = _site_from_url(form_features.action_resolved)
            if (
                action_host
                and action_site != page_site
                and action_site != base_href_site
            ):
                f.cross_domain_action = True

    # признак: на странице есть поле ввода пароля
    for form_features in f.forms:
        if "password" in form_features.field_types:
            f.password_capture = True

    return f


if __name__ == "__main__":
    import json
    import sys
    from dataclasses import asdict

    if len(sys.argv) not in (2, 3):
        print("usage: python -m parsers.html_parser <FILE> [BASE_URL]", file=sys.stderr)
        sys.exit(2)

    with open(sys.argv[1], encoding="utf-8") as fh:
        html_text = fh.read()

    base = sys.argv[2] if len(sys.argv) == 3 else ""
    print(json.dumps(asdict(parse_html(html_text, base)), ensure_ascii=False, indent=2))
