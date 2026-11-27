"""Centralized runtime limits and feature flags."""
import os

MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
if MAX_UPLOAD_BYTES <= 0:
    raise ValueError("MAX_UPLOAD_BYTES должен быть положительным целым числом")
ENABLE_EXPERIMENTAL_ML = os.getenv("ENABLE_EXPERIMENTAL_ML", "1").lower() in {"1", "true", "yes"}
API_VERSION = "1.0.0"
