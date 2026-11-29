"""FastAPI service exposing the local Qwen3.5-4B URL classifier.

The model is loaded lazily on the first classification request. Paths come from
core.config: QWEN_MODEL_PATH / QWEN_ADAPTER_PATH are preferred, with
URL_CLASSIFIER_ARTIFACTS_DIR as the adapter root. Legacy QWEN_MODEL /
QWEN_ADAPTER variables still work as fallbacks.
"""
from __future__ import annotations

import os
import threading
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from core.config import QWEN_ADAPTER_PATH, QWEN_MODEL_PATH

DEFAULT_MODEL = QWEN_MODEL_PATH
DEFAULT_ADAPTER = QWEN_ADAPTER_PATH

app = FastAPI(
    title="Qwen URL Classifier",
    version="1.0.0",
    description="URL-only Qwen3.5-4B LoRA classifier. No page is fetched.",
)

_load_lock = threading.Lock()
_infer_lock = threading.Lock()
_classifier = None
_last_error: str | None = None


class UrlRequest(BaseModel):
    url: str = Field(min_length=8, max_length=2048)


def _valid_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and bool(parsed.hostname)


def _files_ready() -> bool:
    return (
        (Path(DEFAULT_MODEL) / "config.json").is_file()
        and (Path(DEFAULT_ADAPTER) / "adapter_model.safetensors").is_file()
    )


def _get_classifier():
    global _classifier, _last_error
    if _classifier is not None:
        return _classifier

    with _load_lock:
        if _classifier is not None:
            return _classifier
        if not _files_ready():
            _last_error = (
                "model or adapter files are missing: "
                f"model={DEFAULT_MODEL}, adapter={DEFAULT_ADAPTER}"
            )
            raise HTTPException(status_code=503, detail=_last_error)
        try:
            import torch

            from llm.url_classifier.runtime import UrlClassifier

            want_4bit = os.getenv("QWEN_4BIT", "1").lower() in {"1", "true", "yes"}
            use_4bit = want_4bit and torch.cuda.is_available()
            _classifier = UrlClassifier(DEFAULT_MODEL, DEFAULT_ADAPTER, load_4bit=use_4bit)
            _last_error = None
            return _classifier
        except Exception as exc:  # noqa: BLE001 - surfaced as a service error
            _last_error = f"{type(exc).__name__}: {exc}"
            raise HTTPException(
                status_code=503, detail=f"Qwen classifier failed to load: {_last_error}"
            ) from exc


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "available": _files_ready(),
        "loaded": _classifier is not None,
        "model": DEFAULT_MODEL,
        "adapter": DEFAULT_ADAPTER,
        "error": _last_error,
    }


@app.post("/classify")
def classify(payload: UrlRequest) -> dict:
    if not _valid_url(payload.url):
        raise HTTPException(
            status_code=422,
            detail="Укажите корректный абсолютный URL со схемой http:// или https://",
        )
    classifier = _get_classifier()
    with _infer_lock:
        return classifier.predict([payload.url], explain=True)[0]


@app.post("/warmup")
def warmup() -> dict:
    _get_classifier()
    return {"loaded": True}
