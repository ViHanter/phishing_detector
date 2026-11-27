import requests


def scan_url(api_base: str, url: str, include_qwen: bool = False):
    return requests.post(
        f"{api_base}/api/v1/scan/url",
        json={"url": url, "include_qwen": include_qwen},
        timeout=300,
    )


def scan_file(api_base: str, uploaded):
    return requests.post(
        f"{api_base}/api/v1/scan/file",
        files={"file": (uploaded.name, uploaded.getvalue(), uploaded.type or "application/octet-stream")},
        timeout=120,
    )
