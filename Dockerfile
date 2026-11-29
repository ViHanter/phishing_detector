# API image: non-root runtime, minimal writable surface.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgl1 libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --home-dir /nonexistent --shell /usr/sbin/nologin appuser

COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=10001:10001 . .
# docker-compose mounts a named volume over /app/kb, which would hide the baked
# top-domain KB. Keep a second copy outside that mount and point the loader at it.
RUN mkdir -p /app/storage /app/kb \
    && if [ -f /app/kb/top_domains.txt ]; then cp /app/kb/top_domains.txt /app/top_domains.txt; fi \
    && chown -R 10001:10001 /app/storage /app/kb /app/top_domains.txt 2>/dev/null || chown -R 10001:10001 /app/storage /app/kb

ENV MAX_UPLOAD_BYTES=10485760 \
    ENABLE_EXPERIMENTAL_ML=1 \
    SCAN_HISTORY_DB=/app/storage/scans.sqlite3 \
    TOP_DOMAINS_FILE=/app/top_domains.txt

USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--limit-concurrency", "4", "--timeout-keep-alive", "5", "--no-server-header"]
