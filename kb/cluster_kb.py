"""Rebuild campaign clustering from stored object fingerprints.

Campaigns are grouped by DOM skeleton hash (HTML) or by brand + host when a DOM
hash is unavailable.  Re-running the command is idempotent.
"""
from __future__ import annotations

import hashlib

from kb.db import get_db, init_db


def recluster_campaigns() -> dict:
    init_db()
    created = 0
    linked = 0

    with get_db() as conn:
        rows = conn.execute(
            "SELECT sha256, dom_hash, brand, source, campaign_id FROM objects"
        ).fetchall()
        for row in rows:
            dom_hash = row["dom_hash"] or ""
            if not dom_hash:
                # Fallback grouping key: brand + host (or source).
                seed = f"{row['brand'] or ''}|{row['source'] or ''}"
                if not seed.strip("|"):
                    continue
                dom_hash = hashlib.sha256(seed.encode()).hexdigest()
            campaign_id = hashlib.sha256(dom_hash.encode()).hexdigest()[:16]
            exists = conn.execute(
                "SELECT 1 FROM campaigns WHERE id = ?", (campaign_id,)
            ).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO campaigns (id, brand_name, dom_hash, first_seen, last_seen, object_count) "
                    "VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0)",
                    (campaign_id, row["brand"], dom_hash),
                )
                created += 1
            if row["campaign_id"] != campaign_id:
                conn.execute(
                    "UPDATE objects SET campaign_id = ? WHERE sha256 = ?",
                    (campaign_id, row["sha256"]),
                )
                linked += 1

        # Recompute counters.
        conn.execute(
            "UPDATE campaigns SET object_count = ("
            "  SELECT COUNT(*) FROM objects WHERE objects.campaign_id = campaigns.id"
            ")"
        )
        total = conn.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0]
        conn.commit()

    return {"campaigns_created": created, "objects_relinked": linked, "campaigns_total": total}


if __name__ == "__main__":
    import json

    print(json.dumps(recluster_campaigns(), ensure_ascii=False, indent=2))
