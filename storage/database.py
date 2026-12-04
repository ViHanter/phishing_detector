"""SQLite persistence for scan history (separate from the KB database)."""
import json
import os
import sqlite3
from pathlib import Path

DB_PATH = Path(os.getenv("SCAN_HISTORY_DB", "storage/scans.sqlite3"))

SUMMARY_COLUMNS = "id, created_at, object_type, verdict, sha256, filename"


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _columns(conn, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def init_db():
    with connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            object_type TEXT NOT NULL,
            verdict TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            filename TEXT DEFAULT '',
            result_json TEXT DEFAULT '{}'
        )""")
        # Backwards-compatible migration for databases created by older builds.
        if "result_json" not in _columns(conn, "scans"):
            conn.execute("ALTER TABLE scans ADD COLUMN result_json TEXT DEFAULT '{}'")


def save_scan(result: dict, filename: str = "") -> int:
    payload = json.dumps(result, ensure_ascii=False, default=str)
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO scans(object_type, verdict, sha256, filename, result_json) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                result.get("type", "unknown"),
                result.get("verdict", "unknown"),
                result.get("sha256", ""),
                filename[:255],
                payload,
            ),
        )
        return int(cur.lastrowid)


def list_scans(limit: int = 50) -> list[dict]:
    with connect() as conn:
        rows = conn.execute(
            f"SELECT {SUMMARY_COLUMNS} FROM scans ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 200)),),
        ).fetchall()
        return [dict(row) for row in rows]


def get_scan(scan_id: int) -> dict | None:
    """Return a stored scan with its full analysis result, or ``None``."""
    with connect() as conn:
        row = conn.execute(
            f"SELECT {SUMMARY_COLUMNS}, result_json FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()
    if row is None:
        return None
    record = dict(row)
    try:
        record["result"] = json.loads(record.pop("result_json") or "{}")
    except (TypeError, ValueError):
        record["result"] = {}
    return record
