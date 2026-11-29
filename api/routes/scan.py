"""Versioned scan endpoints. URL analysis is static and never fetches the URL."""
from dataclasses import asdict
from fastapi import APIRouter, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from urllib.parse import urlsplit

from core.config import MAX_UPLOAD_BYTES, ENABLE_QWEN
from core.pipeline import analyze_object
from core.qwen_signal import qwen_signal_supported
from api.routes.qwen import qwen_classify
from storage.database import save_scan

router = APIRouter(prefix="/api/v1/scan", tags=["scan"])


class URLScanRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)
    include_qwen: bool = False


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
    if ENABLE_QWEN and payload.include_qwen:
        qwen = qwen_classify(url)
        body["qwen"] = qwen
        supported = qwen_signal_supported(url, body.get("features"))
        qwen["signal_supported"] = supported

        # Qwen is an optional informational extractor only. It never changes the
        # verdict and never adds a reason code. See docs/qwen-url-classifier.md.
        if qwen.get("available"):
            if not supported:
                qwen["note"] = (
                    "Оценка Qwen не подтверждена структурными признаками риска; "
                    "вердикт не изменён."
                )
            else:
                qwen["note"] = "Информационная оценка Qwen; на вердикт не влияет."
    try:
        body["scan_id"] = save_scan(body, "submitted-url.txt")
    except Exception:
        # Persistence failure must not make analysis unavailable.
        body["history_saved"] = False
    return body


@router.post("/file")
async def scan_file(file: UploadFile = File(...)):
    filename = (file.filename or "uploaded-file")[:255]
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    await file.close()
    if not data:
        raise HTTPException(status_code=400, detail="Файл пуст")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"Файл превышает лимит {MAX_UPLOAD_BYTES} байт")
    result = analyze_object(data, filename=filename)
    body = asdict(result)
    try:
        body["scan_id"] = save_scan(body, filename)
    except Exception:
        body["history_saved"] = False
    return body
