import sqlite3
import json
from pathlib import Path

DB_PATH = Path(__file__).parent / "phishing.db"

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS objects (
            sha256 TEXT PRIMARY KEY,
            type TEXT,
            verdict TEXT,
            campaign_id TEXT,
            features JSON,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS campaigns (
            id TEXT PRIMARY KEY,
            brand_name TEXT,
            dom_hash TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)

def save_result(result_dict: dict, dom_hash: str = ""):
    init_db()
    campaign_id = None
    
    # Если есть DOM-хеш, ищем или создаем кампанию
    if dom_hash:
        with get_db() as conn:
            row = conn.execute("SELECT id FROM campaigns WHERE dom_hash = ?", (dom_hash,)).fetchone()
            if row:
                campaign_id = row["id"]
            else:
                import hashlib
                campaign_id = hashlib.sha256(dom_hash.encode()).hexdigest()[:16]
                conn.execute("INSERT INTO campaigns (id, dom_hash) VALUES (?, ?)", (campaign_id, dom_hash))
                conn.commit()

    with get_db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO objects (sha256, type, verdict, campaign_id, features) VALUES (?, ?, ?, ?, ?)",
            (result_dict["sha256"], result_dict["type"], result_dict["verdict"], campaign_id, json.dumps(result_dict["features"]))
        )
        conn.commit()