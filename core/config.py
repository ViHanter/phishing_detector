"""Centralized runtime limits and feature flags."""
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
if MAX_UPLOAD_BYTES <= 0:
    raise ValueError("MAX_UPLOAD_BYTES должен быть положительным целым числом")
ENABLE_EXPERIMENTAL_ML = os.getenv("ENABLE_EXPERIMENTAL_ML", "1").lower() in {"1", "true", "yes"}

API_VERSION = "1.0.0"

# Optional API key. When empty the service runs in local/offline mode and does
# not require authentication (keeps tests and single-user demos working). When
# set, every non-public endpoint requires the X-API-Key header.
API_KEY = os.getenv("API_KEY", "")
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "0"))

# Optional isolated render service (see docker-compose.yml / render/service.py).
RENDER_SERVICE_URL = os.getenv("RENDER_SERVICE_URL", "").rstrip("/")
RENDER_TIMEOUT_SECONDS = float(os.getenv("RENDER_TIMEOUT_SECONDS", "30"))
