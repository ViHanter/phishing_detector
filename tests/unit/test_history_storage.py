from storage import database


def test_scan_history_round_trip(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "history.sqlite3")
    database.init_db()
    scan_id = database.save_scan({"type": "url", "verdict": "suspicious", "sha256": "abc"}, "test.txt")
    rows = database.list_scans()
    assert rows[0]["id"] == scan_id
    assert rows[0]["object_type"] == "url"
    assert rows[0]["verdict"] == "suspicious"
