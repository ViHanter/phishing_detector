"""Versioned scan endpoints. URL analysis is static and never fetches the URL."""
from dataclasses import asdict
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from urllib.parse import urlsplit

from core.config import MAX_UPLOAD_BYTES
from core.pipeline import analyze_object
from api.auth import require_api_key
from storage.database import save_scan

router = APIRouter(
    prefix="/api/v1/scan",
    tags=["scan"],
    dependencies=[Depends(require_api_key)],
)


def validate_base_url(base_url: str | None) -> str:
    """Validate an optional page origin supplied for uploaded HTML files."""
    if base_url is None:
        return ""
    value = base_url.strip()
    if not value:
        return ""
    if len(value) > 2048:
        raise HTTPException(status_code=422, detail="base_url не должен превышать 2048 символов")
    try:
        parsed = urlsplit(value)
        valid = parsed.scheme.lower() in {"http", "https"} and bool(parsed.hostname)
    except ValueError:
        valid = False
    if not valid:
        raise HTTPException(
            status_code=422,
            detail="Укажите корректный абсолютный base_url со схемой http:// или https://",
        )
    return value


class URLScanRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)
    deep: bool = False


@router.post("/url")
def scan_url(payload: URLScanRequest):
    url = payload.url.strip()
    try:
        parsed = urlsplit(url)
        valid = parsed.scheme in {"http", "https"} and bool(parsed.hostname)
    except ValueError:
        valid = False
    if not valid:
        raise HTTPException(status_code=422, detail="Укажите корректный абсолютный URL со схемой http:// или https://")
    result = analyze_object(url.encode("utf-8"), filename="submitted-url.txt")
    body = asdict(result)
    try:
        body["scan_id"] = save_scan(body, "submitted-url.txt")
    except Exception:
        # Persistence failure must not make analysis unavailable.
        body["history_saved"] = False
    return body


@router.post("/file")
async def scan_file(
    file: UploadFile = File(...),
    base_url: str | None = Query(default=None, description="Абсолютный адрес страницы для HTML-файлов"),
    deep: bool = Query(default=False, description="Глубокий разбор HTML в изолированном браузере"),
):
    filename = (file.filename or "uploaded-file")[:255]
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    await file.close()
    if not data:
        raise HTTPException(status_code=400, detail="Файл пуст")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"Файл превышает лимит {MAX_UPLOAD_BYTES} байт")
    result = analyze_object(
        data,
        filename=filename,
        base_url=validate_base_url(base_url),
        deep=deep,
    )
    body = asdict(result)
    try:
        body["scan_id"] = save_scan(body, filename)
    except Exception:
        body["history_saved"] = False
    return body
