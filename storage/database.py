"""SQLite persistence for scan history (separate from the KB database)."""
import os, sqlite3
from pathlib import Path

DB_PATH = Path(os.getenv("SCAN_HISTORY_DB", "storage/scans.sqlite3"))


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            object_type TEXT NOT NULL,
            verdict TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            filename TEXT DEFAULT ''
        )""")


def save_scan(result: dict, filename: str = "") -> int:
    with connect() as conn:
        cur = conn.execute("INSERT INTO scans(object_type, verdict, sha256, filename) VALUES (?, ?, ?, ?)",
            (result.get("type", "unknown"), result.get("verdict", "unknown"), result.get("sha256", ""), filename[:255]))
        return int(cur.lastrowid)


def list_scans(limit: int = 50) -> list[dict]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (max(1, min(limit, 200)),)).fetchall()
        return [dict(row) for row in rows]
