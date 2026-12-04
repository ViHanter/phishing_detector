"""SQLite knowledge base with provenance, campaigns and indicators.

The schema is created on demand and migrated in place: old databases that only
contain ``objects(sha256, type, verdict, campaign_id, features)`` keep working.
"""
import hashlib
import json
import os
import sqlite3
from pathlib import Path

DB_PATH = Path(os.getenv("KB_DB_PATH", str(Path(__file__).parent / "phishing.db")))


def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _columns(conn, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _add_columns(conn, table: str, columns: dict[str, str]) -> None:
    existing = _columns(conn, table)
    for name, ddl in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")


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
        CREATE TABLE IF NOT EXISTS indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sha256 TEXT,
            kind TEXT,
            value TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(sha256, kind, value)
        );
        CREATE TABLE IF NOT EXISTS brand_domains (
            brand TEXT NOT NULL,
            domain TEXT NOT NULL,
            source TEXT DEFAULT 'curated',
            PRIMARY KEY (brand, domain)
        );
        """)

        _add_columns(conn, "objects", {
            "parent_sha256": "TEXT",
            "source": "TEXT",
            "brand": "TEXT",
            "dom_hash": "TEXT",
            "reasons": "TEXT",
            "model_version": "TEXT",
            "mime": "TEXT",
            "updated_at": "TIMESTAMP",
        })
        _add_columns(conn, "campaigns", {
            "first_seen": "TIMESTAMP",
            "last_seen": "TIMESTAMP",
            "object_count": "INTEGER DEFAULT 0",
        })
        conn.execute("CREATE INDEX IF NOT EXISTS idx_objects_dom_hash ON objects(dom_hash)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_objects_brand ON objects(brand)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_objects_campaign ON objects(campaign_id)")


def object_exists(sha256: str) -> bool:
    if not sha256:
        return False
    with get_db() as conn:
        row = conn.execute("SELECT 1 FROM objects WHERE sha256 = ?", (sha256,)).fetchone()
    return row is not None


def save_result(result_dict: dict, dom_hash: str = ""):
    """Persist an analysis result with provenance and campaign clustering."""
    init_db()
    campaign_id = None
    features = result_dict.get("features") or {}
    brand_info = features.get("brand") if isinstance(features, dict) else None
    brand = brand_info.get("detected_brand") if isinstance(brand_info, dict) else None
    source = features.get("base_url") or features.get("url") or ""
    reasons = [r.get("code") for r in result_dict.get("reasons", []) if isinstance(r, dict)]
    model_version = (result_dict.get("ml") or {}).get("model_version") if isinstance(result_dict.get("ml"), dict) else None

    conn = get_db()
    try:
        # Если есть DOM-хеш, ищем или создаем кампанию
        if dom_hash:
            row = conn.execute("SELECT id FROM campaigns WHERE dom_hash = ?", (dom_hash,)).fetchone()
            if row:
                campaign_id = row["id"]
            else:
                campaign_id = hashlib.sha256(dom_hash.encode()).hexdigest()[:16]
                conn.execute(
                    "INSERT INTO campaigns (id, dom_hash, brand_name, first_seen, last_seen, object_count) "
                    "VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0)",
                    (campaign_id, dom_hash, brand),
                )
            conn.execute(
                "UPDATE campaigns SET last_seen = CURRENT_TIMESTAMP, "
                "object_count = COALESCE(object_count, 0) + 1, "
                "brand_name = COALESCE(brand_name, ?) WHERE id = ?",
                (brand, campaign_id),
            )

        conn.execute(
            "INSERT OR REPLACE INTO objects "
            "(sha256, type, verdict, campaign_id, features, source, brand, dom_hash, "
            " reasons, model_version, mime, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
            (
                result_dict.get("sha256", ""),
                result_dict.get("type", ""),
                result_dict.get("verdict", ""),
                campaign_id,
                json.dumps(features, ensure_ascii=False, default=str),
                source,
                brand,
                dom_hash,
                json.dumps(reasons, ensure_ascii=False),
                model_version,
                result_dict.get("type", ""),
            ),
        )

        # Индикаторы: URL, домены, QR-коды, имена вложений.
        sha = result_dict.get("sha256", "")
        if isinstance(features, dict):
            for url in _collect_indicators(features):
                conn.execute(
                    "INSERT OR IGNORE INTO indicators (sha256, kind, value) VALUES (?, ?, ?)",
                    (sha, url[0], url[1]),
                )
        conn.commit()
    finally:
        conn.close()

    return campaign_id


def _collect_indicators(features: dict) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []

    def add(kind: str, value) -> None:
        value = str(value or "").strip()
        if value and len(value) <= 2048:
            items.append((kind, value))

    add("url", features.get("base_url"))
    for key, kind in (
        ("links", "url"),
        ("text_urls", "url"),
        ("qr_codes", "qr"),
        ("embedded_files", "filename"),
    ):
        for value in features.get(key) or []:
            add(kind, value)
    for attachment in features.get("attachments") or []:
        if isinstance(attachment, dict):
            add("filename", attachment.get("name"))
            add("sha256", attachment.get("sha256"))
    return items


def list_campaigns(limit: int = 100) -> list[dict]:
    init_db()
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, brand_name, dom_hash, object_count, first_seen, last_seen "
            "FROM campaigns ORDER BY COALESCE(last_seen, created_at) DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        ).fetchall()
    return [dict(row) for row in rows]


def kb_stats() -> dict:
    """Aggregate statistics used by the REST API and CLI."""
    init_db()
    with get_db() as conn:
        objects = conn.execute("SELECT COUNT(*) FROM objects").fetchone()[0]
        campaigns = conn.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0]
        indicators = conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
        verdicts = {
            row["verdict"] or "unknown": row["count"]
            for row in conn.execute(
                "SELECT verdict, COUNT(*) AS count FROM objects GROUP BY verdict"
            )
        }
        types = {
            row["type"] or "unknown": row["count"]
            for row in conn.execute(
                "SELECT type, COUNT(*) AS count FROM objects GROUP BY type"
            )
        }
        brands = [
            {"brand": row["brand"], "count": row["count"]}
            for row in conn.execute(
                "SELECT brand, COUNT(*) AS count FROM objects "
                "WHERE brand IS NOT NULL GROUP BY brand ORDER BY count DESC LIMIT 20"
            )
        ]
    return {
        "objects": objects,
        "campaigns": campaigns,
        "indicators": indicators,
        "verdicts": verdicts,
        "types": types,
        "top_brands": brands,
    }
