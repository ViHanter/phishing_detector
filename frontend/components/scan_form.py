import requests


def scan_url(api_base: str, url: str):
    return requests.post(
        f"{api_base}/api/v1/scan/url",
        json={"url": url},
        timeout=300,
    )


def scan_file(api_base: str, uploaded, base_url: str | None = None):
    params = {}
    if base_url and base_url.strip():
        params["base_url"] = base_url.strip()
    return requests.post(
        f"{api_base}/api/v1/scan/file",
        params=params or None,
        files={"file": (uploaded.name, uploaded.getvalue(), uploaded.type or "application/octet-stream")},
        timeout=120,
    )
