from pathlib import Path

from parsers.dispatcher import DispatchResult, dispatch_file


def _first_url_of(values: list[object]) -> str:
    for value in values:
        if isinstance(value, str) and value.startswith("http"):
            return value
    return ""


def _as_str_list(value: object) -> list[str]:
    if isinstance(value, list):
        return [entry for entry in value if isinstance(entry, str)]
    return []


def _first_url(features: dict[str, object], *keys: str) -> str:
    pending: list[object] = []
    for key in keys:
        pending.extend(_as_str_list(features.get(key)))
    return _first_url_of(pending)


def scan_payload(
    result: DispatchResult, page_url: str = ""
) -> dict[str, object] | None:
    features = result.features

    if result.kind == "html":
        base_url = page_url or str(features.get("base_url") or "")
        if not base_url:
            return None
        return {
            "source_url": base_url,
            "dom_hash": None,
            "visual_logo_hash": None,
            "detected_brand": None,
            "brand_confidence": None,
            "has_password_form": bool(features.get("password_capture")),
        }

    if result.kind == "eml":
        body_html = features.get("body_html")
        if not isinstance(body_html, dict):
            return None
        urls = _as_str_list(body_html.get("links")) + _as_str_list(body_html.get("text_urls"))
        source_url = urls[0] if urls else ""
        if not source_url:
            return None
        return {
            "source_url": source_url,
            "dom_hash": None,
            "visual_logo_hash": None,
            "detected_brand": None,
            "brand_confidence": None,
            "has_password_form": bool(body_html.get("password_capture")),
        }

    if result.kind == "url":
        raw_urls = features.get("urls")
        if not isinstance(raw_urls, list) or not raw_urls:
            return None
        first = raw_urls[0]
        source_url = str(first.get("raw") or "") if isinstance(first, dict) else ""
        if not source_url:
            return None
        return {
            "source_url": source_url,
            "dom_hash": None,
            "visual_logo_hash": None,
            "detected_brand": None,
            "brand_confidence": None,
            "has_password_form": None,
        }

    if result.kind in ("pdf", "office"):
        source_url = _first_url(features, "links", "qr_codes")
        if not source_url:
            return None
        return {
            "source_url": source_url,
            "dom_hash": None,
            "visual_logo_hash": None,
            "detected_brand": None,
            "brand_confidence": None,
            "has_password_form": None,
        }

    if result.kind == "qr":
        source_url = _first_url(features, "codes")
        if not source_url:
            return None
        return {
            "source_url": source_url,
            "dom_hash": None,
            "visual_logo_hash": None,
            "detected_brand": None,
            "brand_confidence": None,
            "has_password_form": None,
        }

    if result.kind == "archive":
        source_url = _first_url(features, "qr_codes")
        if not source_url:
            return None
        return {
            "source_url": source_url,
            "dom_hash": None,
            "visual_logo_hash": None,
            "detected_brand": None,
            "brand_confidence": None,
            "has_password_form": None,
        }

    return None


def to_check_request(url: str) -> dict[str, str]:
    return {"url": url}


def check_url_via_api(
    url: str, base_url: str = "http://localhost:8000"
) -> dict[str, object]:
    import json
    from urllib import request as urlopen

    data = json.dumps(to_check_request(url)).encode("utf-8")
    req = urlopen.Request(
        base_url + "/check",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen.urlopen(req, timeout=5) as response:
        payload: dict[str, object] = json.loads(response.read().decode("utf-8"))
    return payload


def scan_via_api(
    payload: dict[str, object], base_url: str = "http://localhost:8000"
) -> dict[str, object]:
    import json
    from urllib import request as urlopen

    data = json.dumps(payload).encode("utf-8")
    req = urlopen.Request(
        base_url + "/scan",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen.urlopen(req, timeout=5) as response:
        result: dict[str, object] = json.loads(response.read().decode("utf-8"))
    return result


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("usage: python -m backend.adapters <FILE>", file=sys.stderr)
        sys.exit(2)

    result = dispatch_file(Path(sys.argv[1]))
    payload = scan_payload(result)
    if payload is None:
        print("no url to scan", file=sys.stderr)
        sys.exit(1)
    print(json.dumps(payload, ensure_ascii=False, indent=2))
