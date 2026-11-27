import asyncio
import json

from api.middleware import UploadBodyLimitMiddleware


def run_asgi(app, scope, messages):
    sent = []
    queue = list(messages)

    async def receive():
        return queue.pop(0) if queue else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return sent


def scope(headers=()):
    return {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/scan/file",
        "headers": list(headers),
    }


def test_rejects_oversized_content_length_before_app():
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    middleware = UploadBodyLimitMiddleware(
        app, max_body_bytes=10, paths={"/api/v1/scan/file"}
    )
    sent = run_asgi(middleware, scope([(b"content-length", b"11")]), [])

    assert called is False
    assert sent[0]["status"] == 413
    assert b"upload limit" in sent[1]["body"]


def test_rejects_chunked_body_over_limit():
    async def app(scope, receive, send):
        await receive()
        await receive()

    middleware = UploadBodyLimitMiddleware(
        app, max_body_bytes=5, paths={"/api/v1/scan/file"}
    )
    sent = run_asgi(
        middleware,
        scope(),
        [
            {"type": "http.request", "body": b"123", "more_body": True},
            {"type": "http.request", "body": b"456", "more_body": False},
        ],
    )

    assert sent[0]["status"] == 413
