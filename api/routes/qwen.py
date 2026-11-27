"""Proxy to the optional isolated Qwen3.5-4B URL classifier service."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from core.config import ENABLE_QWEN, QWEN_SERVICE_URL, QWEN_TIMEOUT_SECONDS

router = APIRouter(prefix="/api/v1/qwen", tags=["qwen"])


class UrlRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)


def _call(path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        f"{QWEN_SERVICE_URL}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST" if data is not None else "GET",
    )
    with urllib.request.urlopen(request, timeout=QWEN_TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8"))


def qwen_status() -> dict:
    if not ENABLE_QWEN:
        return {"available": False, "reason": "disabled"}
    try:
        data = _call("/health")
        return {
            "available": bool(data.get("available")),
            "loaded": bool(data.get("loaded")),
            "error": data.get("error"),
        }
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        return {"available": False, "error": f"HTTP {exc.code}: {detail}"}
    except Exception as exc:  # noqa: BLE001 - service must never break the main API
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}


def qwen_classify(url: str) -> dict:
    if not ENABLE_QWEN:
        return {"available": False, "reason": "disabled"}
    try:
        data = _call("/classify", {"url": url})
        return {"available": True, **data}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        return {"available": False, "error": f"HTTP {exc.code}: {detail}"}
    except Exception as exc:  # noqa: BLE001 - rules still work without Qwen
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}


@router.get("/status")
def status() -> dict:
    return qwen_status()


@router.post("/classify")
def classify(payload: UrlRequest) -> dict:
    result = qwen_classify(payload.url)
    if not result.get("available"):
        raise HTTPException(status_code=503, detail=result)
    return result
