"""Isolated render worker.

Runs in a separate container with no external network access.  It accepts HTML,
renders it in headless Chromium with all outbound requests blocked, and returns
the post-JavaScript DOM plus screenshot metadata.  Parsing and verdict logic
stay in the main API.
"""
from __future__ import annotations

import base64

from fastapi import FastAPI
from pydantic import BaseModel, Field

from core.config import API_VERSION
from render.renderer import render_html

app = FastAPI(
    title="Phishing Render Worker",
    version=API_VERSION,
    description="Isolated HTML renderer with no external network access.",
)


class RenderRequest(BaseModel):
    html: str = Field(min_length=1)
    base_url: str = ""
    defer_ms: int = 1000
    timeout_ms: int = 30000
    include_screenshot: bool = False


@app.get("/health")
def health():
    return {"status": "ok", "version": API_VERSION}


@app.post("/render")
def render(payload: RenderRequest):
    features = render_html(
        payload.html,
        defer_ms=payload.defer_ms,
        timeout_ms=payload.timeout_ms,
        base_url=payload.base_url,
    )
    body = {
        "dom_html": features.dom_html,
        "dom_length": features.dom_length,
        "screenshot_sha256": features.screenshot_sha256,
        "screenshot_size": features.screenshot_size,
        "request_count": len(features.requests),
        "blocked_http_count": len(features.blocked_http),
        "errors": features.errors[:10],
    }
    if payload.include_screenshot and features.screenshot_png:
        body["screenshot_b64"] = base64.b64encode(features.screenshot_png).decode("ascii")
    return body
