import requests
import streamlit as st


def scan_url(api_base: str, url: str):
    return requests.post(f"{api_base}/api/v1/scan/url", json={"url": url}, timeout=60)


def scan_file(api_base: str, uploaded):
    return requests.post(
        f"{api_base}/api/v1/scan/file",
        files={"file": (uploaded.name, uploaded.getvalue(), uploaded.type or "application/octet-stream")},
        timeout=120,
    )
