import json
import os
from typing import Optional

import asyncpg
import redis.asyncio as aioredis
from fastapi import FastAPI
from pydantic import BaseModel

from parsers.url_parser import parse_url

app = FastAPI()

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
DB_SETTINGS = {
    "user": os.environ.get("POSTGRES_USER", "postgres"),
    "password": os.environ.get("POSTGRES_PASSWORD", "postgres"),
    "database": os.environ.get("POSTGRES_DB", "dw2"),
    "host": os.environ.get("POSTGRES_HOST", "localhost"),
    "port": int(os.environ.get("POSTGRES_PORT", "5436")),
}

redis_client = aioredis.Redis.from_url(REDIS_URL, decode_responses=True)


class ScanResult(BaseModel):
    source_url: str
    final_url: Optional[str] = None
    dom_hash: Optional[str] = None
    visual_logo_hash: Optional[str] = None
    detected_brand: Optional[str] = None
    brand_confidence: Optional[float] = None
    has_password_form: Optional[bool] = None


class CheckRequest(BaseModel):
    url: str


URL_SUSPICION_RULES = [
    ("is_ip_host", "ip_instead_of_domain"),
    ("shortener", "url_shortener"),
    ("has_credentials", "credentials_in_url"),
    ("is_idn", "idn_characters"),
    ("non_standard_port", "non_standard_port"),
]


def url_verdict(url: str) -> dict[str, object] | None:
    features = parse_url(url)
    for flag, reason in URL_SUSPICION_RULES:
        if getattr(features, flag, False):
            return {"verdict": "suspect", "reason": reason, "confidence": 0.8}
    return None


def masked_url(url: str) -> str | None:
    features = parse_url(url)
    if not features.query_params:
        return None
    parts = url.split("?", 1)
    return parts[0] + "?" + "&".join(
        f"{key}={value[:2] + '***' if len(value) > 4 else '***'}"
        for key, value in features.query_params.items()
    )


@app.get("/")
async def root():
    return {"status": "ok"}


@app.post("/scan")
async def save_scan(scan: ScanResult):
    conn = await asyncpg.connect(**DB_SETTINGS)
    await conn.execute(
        """
        INSERT INTO scans (source_url, final_url, dom_hash,
                           visual_logo_hash, detected_brand,
                           brand_confidence, has_password_form)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
    """,
        scan.source_url,
        scan.final_url,
        scan.dom_hash,
        scan.visual_logo_hash,
        scan.detected_brand,
        scan.brand_confidence,
        scan.has_password_form,
    )
    await conn.close()
    return {"status": "saved"}


@app.post("/check")
async def check_url(request: CheckRequest):
    url = request.url.lower()

    fixed = url_verdict(url)
    if fixed is not None:
        return fixed

    try:
        rules_json = await redis_client.get("compiled_rules")
        if rules_json:
            rules = json.loads(rules_json)
            for rule in rules:
                if rule["condition"] in url:
                    return {
                        "verdict": "phishing",
                        "reason": rule["reason"],
                        "confidence": rule.get("confidence", 0.9),
                    }
    except Exception as e:
        print(f"Redis error: {e}")

    return {"verdict": "allow", "reason": "no_threats_found", "confidence": 1.0}
