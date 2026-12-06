from fastapi import APIRouter, Query
from ..models.schemas import HistoryResponse, StatsResponse
from ..database import get_history, get_stats

router = APIRouter(tags=["History & Stats"])


@router.get("/history", response_model=HistoryResponse)
async def read_history(limit: int = Query(default=20, ge=1, le=100)):
    """Retrieve recent scan history."""
    items = get_history(limit)
    return HistoryResponse(history=items, total=len(items))


@router.get("/stats", response_model=StatsResponse)
async def read_stats():
    """Get aggregate detection statistics."""
    return get_stats()
