"""Knowledge-base statistics and artifact export endpoints."""
from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse

from api.auth import require_api_key
from kb.db import kb_stats, list_campaigns
from rules.export import build_rules, build_yara

router = APIRouter(
    prefix="/api/v1",
    tags=["knowledge-base"],
    dependencies=[Depends(require_api_key)],
)


@router.get("/kb/stats")
def stats():
    return kb_stats()


@router.get("/kb/campaigns")
def campaigns(limit: int = Query(default=100, ge=1, le=500)):
    return {"items": list_campaigns(limit)}


@router.get("/export/rules")
def export_rules_json():
    return build_rules()


@router.get("/export/yara", response_class=PlainTextResponse)
def export_yara():
    return build_yara()
