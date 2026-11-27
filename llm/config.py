"""LLM settings; generation is explanatory only, never verdict-authoritative."""
import os
BASE_URL = os.getenv("LLM_BASE_URL", "http://localhost:11434/v1")
MODEL = os.getenv("LLM_MODEL", "qwen2.5:3b-instruct")
API_KEY = os.getenv("LLM_API_KEY", "")
TIMEOUT = float(os.getenv("LLM_TIMEOUT", "20"))
OFFLINE = os.getenv("LLM_OFFLINE", "0").lower() in {"1", "true", "yes"}
