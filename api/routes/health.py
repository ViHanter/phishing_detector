from fastapi import APIRouter
from core.config import API_VERSION, ENABLE_EXPERIMENTAL_ML

router = APIRouter(tags=["system"])


@router.get("/health")
def health():
    model_loaded = False
    model_version = None
    if ENABLE_EXPERIMENTAL_ML:
        try:
            from ml.model_registry import load_url_model
            model, metadata = load_url_model()
            model_loaded = model is not None
            model_version = metadata.get("model_version") if model_loaded else None
        except Exception:
            model_loaded = False
    return {
        "status": "ok",
        "version": API_VERSION,
        "ml_enabled": ENABLE_EXPERIMENTAL_ML,
        "ml_model_loaded": model_loaded,
        "ml_model_version": model_version,
    }
