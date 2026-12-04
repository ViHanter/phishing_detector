"""FastAPI application for static phishing-object analysis."""
from dataclasses import asdict
from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile

from core.config import MAX_UPLOAD_BYTES, API_VERSION
from core.pipeline import analyze_object
from core.logger import logger
from kb.db import init_db
from storage.database import init_db as init_history_db
from api.auth import RateLimitMiddleware, require_api_key
from api.routes.scan import router as scan_router, validate_base_url
from api.routes.health import router as health_router
from api.routes.history import router as history_router
from api.routes.kb import router as kb_router
from api.middleware import UploadBodyLimitMiddleware

app = FastAPI(
    title="Phishing Intelligence API",
    version=API_VERSION,
    description="Статический анализ URL и файлов. URL не открываются и не загружаются по сети.",
)
app.include_router(scan_router)
app.include_router(health_router)
app.include_router(history_router)
app.include_router(kb_router)

# Optional request-rate limiting; disabled when RATE_LIMIT_PER_MINUTE is 0.
app.add_middleware(RateLimitMiddleware)

# Allow multipart overhead while enforcing a hard cap on both Content-Length and
# streamed/chunked request bodies before Starlette spools the uploaded file.
app.add_middleware(
    UploadBodyLimitMiddleware,
    max_body_bytes=MAX_UPLOAD_BYTES + 1024 * 1024,
    paths={"/api/v1/scan/file", "/analyze"},
)


@app.on_event("startup")
def startup_event():
    init_db()
    init_history_db()
    logger.info("API started; knowledge base and scan history initialized")


@app.post("/analyze", deprecated=True)
async def analyze_file(
    file: UploadFile = File(...),
    base_url: str | None = Query(default=None, description="Абсолютный адрес страницы для HTML-файлов"),
    deep: bool = Query(default=False, description="Глубокий разбор HTML в изолированном браузере"),
    _: str | None = Depends(require_api_key),
):
    """Backward-compatible endpoint; use /api/v1/scan/file instead."""
    filename = (file.filename or "uploaded-file")[:255]
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    await file.close()
    if not data:
        raise HTTPException(status_code=400, detail="Файл пуст")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"Файл превышает лимит {MAX_UPLOAD_BYTES} байт")
    return asdict(
        analyze_object(
            data,
            filename,
            base_url=validate_base_url(base_url),
            deep=deep,
        )
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api.main:app", host="127.0.0.1", port=8000, reload=True)
