from pathlib import Path

from fastapi.testclient import TestClient

from api.main import app

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "phish_login.html"


def _upload(client: TestClient, base_url: str | None = None):
    query = f"?base_url={base_url}" if base_url else ""
    return client.post(
        f"/api/v1/scan/file{query}",
        files={"file": ("phish_login.html", FIXTURE.read_bytes(), "text/html")},
    )


def test_scan_file_without_base_url_stays_suspicious():
    with TestClient(app) as client:
        response = _upload(client)
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "suspicious"
    assert "HTML_CROSS_DOMAIN_ACTION" not in [r["code"] for r in body["reasons"]]
    assert body["features"]["page_origin_source"] == "unknown"


def test_scan_file_with_base_url_is_phishing():
    with TestClient(app) as client:
        response = _upload(client, "https://example.org/page")
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "phishing"
    assert "HTML_CROSS_DOMAIN_ACTION" in [r["code"] for r in body["reasons"]]
    assert body["features"]["page_origin"] == "https://example.org"
    assert body["features"]["page_origin_source"] == "provided"


def test_scan_file_rejects_invalid_base_url():
    for invalid in ("ftp://example.org", "example.org/page", "https://"):
        with TestClient(app) as client:
            response = _upload(client, invalid)
        assert response.status_code == 422


def test_legacy_analyze_accepts_base_url():
    with TestClient(app) as client:
        response = client.post(
            "/analyze?base_url=https://example.org/page",
            files={"file": ("phish_login.html", FIXTURE.read_bytes(), "text/html")},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "phishing"
    assert "HTML_CROSS_DOMAIN_ACTION" in [r["code"] for r in body["reasons"]]
