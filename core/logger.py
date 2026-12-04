"""Structured pipeline logging with optional file output and stage timing.

Stdout logging works in read-only containers (Docker collects stdout).
Set ``LOG_FILE`` to also persist rotating logs, ``LOG_FORMAT=json`` for
machine-readable lines, and ``LOG_LEVEL`` (default ``INFO``).
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SENSITIVE_PARAM_KEYS = frozenset(
    {"token", "access_token", "auth", "key", "api_key", "apikey", "password", "pass", "pwd", "secret", "session", "sid", "code"}
)


def mask_sensitive_url(url: str) -> str:
    """Mask query values for sensitive keys so tokens do not leak into logs."""
    if not url or "?" not in url:
        return url
    try:
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        if not pairs:
            return url
        masked = []
        for k, v in pairs:
            if k.lower() in _SENSITIVE_PARAM_KEYS or len(v) > 24:
                masked.append((k, (v[:2] + "***") if len(v) > 4 else "***"))
            else:
                masked.append((k, v))
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(masked), parts.fragment))
    except Exception:
        return url


def _build_logger() -> logging.Logger:
    level_name = os.getenv("LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)

    log = logging.getLogger("phishing_pipeline")
    log.setLevel(level)
    log.propagate = False

    if not log.handlers:
        formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setFormatter(formatter)
        log.addHandler(stream_handler)

        log_file = os.getenv("LOG_FILE", "").strip()
        if log_file:
            try:
                target = Path(log_file)
                target.parent.mkdir(parents=True, exist_ok=True)
                file_handler = RotatingFileHandler(
                    target, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
                )
                file_handler.setFormatter(formatter)
                log.addHandler(file_handler)
            except OSError:
                # Read-only container filesystems stay stdout-only without failing startup.
                pass

    return log


logger = _build_logger()


class StageTimer:
    """Measure elapsed wall-clock milliseconds for a pipeline stage."""

    def __init__(self) -> None:
        self._start = 0.0
        self.elapsed_ms = 0.0

    def __enter__(self) -> "StageTimer":
        self._start = time.perf_counter()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.elapsed_ms = round((time.perf_counter() - self._start) * 1000.0, 2)


def log_event(event: str, level: int = logging.INFO, **fields: Any) -> None:
    """Emit a structured log record in text or JSON format."""
    if not logger.isEnabledFor(level):
        return
    clean_fields = {k: v for k, v in fields.items() if v is not None and v != ""}
    if os.getenv("LOG_FORMAT", "text").lower() == "json":
        payload = {"event": event, **clean_fields}
        logger.log(level, json.dumps(payload, ensure_ascii=False, default=str))
        return
    parts = [f"{k}={v}" for k, v in clean_fields.items()]
    msg = f"{event} | {' '.join(parts)}" if parts else event
    logger.log(level, msg)
