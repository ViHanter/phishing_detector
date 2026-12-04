"""Tests for the knowledge-base API, scan history lookup and rule export."""
import json
from pathlib import Path

from fastapi.testclient import TestClient

from api import auth
from api.main import app
from rules.export import build_rules, build_yara
from storage import database


def test_scan_history_returns_full_result():
    database.init_db()
    scan_id = database.save_scan(
        {
            "type": "html",
            "verdict": "suspicious",
            "sha256": "deadbeef",
            "reasons": [{"code": "HTML_PASSWORD_CAPTURE", "level": "suspicious"}],
        },
        "page.html",
    )

    with TestClient(app) as client:
        response = client.get(f"/api/v1/scans/{scan_id}")

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == scan_id
    assert body["result"]["verdict"] == "suspicious"
    assert body["result"]["reasons"][0]["code"] == "HTML_PASSWORD_CAPTURE"


def test_scan_history_missing_id_is_404():
    with TestClient(app) as client:
        response = client.get("/api/v1/scans/999999")
    assert response.status_code == 404


def test_kb_stats_endpoint_shape():
    with TestClient(app) as client:
        response = client.get("/api/v1/kb/stats")
    assert response.status_code == 200
    body = response.json()
    for key in ("objects", "campaigns", "indicators", "verdicts", "types", "top_brands"):
        assert key in body


def test_api_key_is_enforced_when_configured(monkeypatch):
    monkeypatch.setattr(auth, "API_KEY", "secret-key")
    with TestClient(app) as client:
        assert client.get("/api/v1/kb/stats").status_code == 401
        allowed = client.get(
            "/api/v1/kb/stats", headers={"X-API-Key": "secret-key"}
        )
    assert allowed.status_code == 200


def test_rules_export_has_version_provenance_and_yara():
    payload = build_rules()
    assert payload["version"]
    assert payload["provenance"]["generator_version"] == payload["version"]
    assert payload["provenance"]["reason_codes"] == "docs/reason-codes.yaml"
    assert any(rule["id"] == "rule_html_steal" for rule in payload["rules"])
    assert all("reason" in rule for rule in payload["rules"])

    yara = build_yara()
    assert "version:" in yara
    assert "reason_code = " in yara
    for rule_name in (
        "Office_Macros_MVP",
        "Pdf_JavaScript_MVP",
        "Archive_Path_Traversal_MVP",
        "Obfuscated_JavaScript_MVP",
    ):
        assert rule_name in yara


def test_exported_rules_file_matches_generator():
    exported = Path(__file__).resolve().parents[1] / "rules" / "rules.json"
    payload = json.loads(exported.read_text(encoding="utf-8"))
    assert payload["version"] == build_rules()["version"]
    assert {rule["id"] for rule in payload["rules"]} == {
        rule["id"] for rule in build_rules()["rules"]
    }
