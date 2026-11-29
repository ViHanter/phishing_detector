"""Centralized runtime limits and feature flags."""
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _env_path(*names: str, default: str | Path) -> str:
    """Return the first non-empty env value, expanded to an absolute path."""
    for name in names:
        value = os.getenv(name)
        if value:
            return str(Path(value).expanduser())
    return str(default)


MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
if MAX_UPLOAD_BYTES <= 0:
    raise ValueError("MAX_UPLOAD_BYTES должен быть положительным целым числом")
ENABLE_EXPERIMENTAL_ML = os.getenv("ENABLE_EXPERIMENTAL_ML", "1").lower() in {"1", "true", "yes"}
ENABLE_QWEN = os.getenv("ENABLE_QWEN", "1").lower() in {"1", "true", "yes"}
QWEN_SERVICE_URL = os.getenv("QWEN_SERVICE_URL", "http://qwen-api:8001").rstrip("/")
QWEN_TIMEOUT_SECONDS = float(os.getenv("QWEN_TIMEOUT_SECONDS", "300"))

# Local Qwen weights and classifier artifacts. New variable names are preferred;
# QWEN_MODEL / QWEN_ADAPTER remain as backwards-compatible fallbacks.
QWEN_MODEL_PATH = _env_path(
    "QWEN_MODEL_PATH",
    "QWEN_MODEL",
    default=PROJECT_ROOT / "models" / "Qwen3.5-4B",
)
URL_CLASSIFIER_ARTIFACTS_DIR = _env_path(
    "URL_CLASSIFIER_ARTIFACTS_DIR",
    default=PROJECT_ROOT / "llm" / "url_classifier" / "artifacts",
)
QWEN_ADAPTER_PATH = _env_path(
    "QWEN_ADAPTER_PATH",
    "QWEN_ADAPTER",
    default=Path(URL_CLASSIFIER_ARTIFACTS_DIR) / "qwen35-4b-url-lora",
)

API_VERSION = "1.0.0"
