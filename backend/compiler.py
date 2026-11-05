import asyncio
import json
import os

import asyncpg
import redis.asyncio as aioredis

DB_SETTINGS = {
    "user": os.environ.get("POSTGRES_USER", "postgres"),
    "password": os.environ.get("POSTGRES_PASSWORD", "postgres"),
    "database": os.environ.get("POSTGRES_DB", "dw2"),
    "host": os.environ.get("POSTGRES_HOST", "localhost"),
    "port": int(os.environ.get("POSTGRES_PORT", "5436")),
}


async def compile_rules():
    print("Запуск компилятора правил...")

    conn = await asyncpg.connect(**DB_SETTINGS)

    rows = await conn.fetch("SELECT * FROM scans;")
    print(f"Найдено {len(rows)} записей для анализа.")

    compiled_rules = []

    for row in rows:
        if (
            row["detected_brand"]
            and row["brand_confidence"]
            and row["brand_confidence"] > 0.8
        ):
            url = row["final_url"] or row["source_url"]
            domain = url.split("/")[2] if "://" in url else url.split("/")[0]

            if row["detected_brand"].lower() not in domain.lower():
                rule = {
                    "id": f"rule_{row['id']}",
                    "condition": domain,
                    "action": "block",
                    "reason": f"brand_domain_mismatch_{row['detected_brand']}",
                    "confidence": row["brand_confidence"],
                }
                compiled_rules.append(rule)

    await conn.close()

    redis_client = aioredis.Redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
        decode_responses=True,
    )
    await redis_client.set("compiled_rules", json.dumps(compiled_rules))
    print(f"Скомпилировано и сохранено в Redis {len(compiled_rules)} правил.")

    await redis_client.aclose()


if __name__ == "__main__":
    asyncio.run(compile_rules())
