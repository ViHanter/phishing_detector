from fastapi import APIRouter, Depends, HTTPException, Query

from api.auth import require_api_key
from storage.database import get_scan, list_scans

router = APIRouter(
    prefix="/api/v1",
    tags=["history"],
    dependencies=[Depends(require_api_key)],
)


@router.get("/history")
def history(limit: int = Query(default=50, ge=1, le=200)):
    return {"items": list_scans(limit)}


@router.get("/scans/{scan_id}")
def scan_result(scan_id: int):
    """Return a stored scan result by its numeric id."""
    record = get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Скан не найден")
    return record
