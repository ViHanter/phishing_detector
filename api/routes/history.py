from fastapi import APIRouter, Query
from storage.database import list_scans

router = APIRouter(prefix="/api/v1", tags=["history"])


@router.get("/history")
def history(limit: int = Query(default=50, ge=1, le=200)):
    return {"items": list_scans(limit)}
