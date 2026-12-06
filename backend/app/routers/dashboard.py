from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from ..auth import require_cert
from ..database import get_db
from ..models import User
from ..services.dashboard_service import compute_dashboard

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("")
def get_dashboard(
    month: int = Query(10, ge=1, le=12),
    year: int = Query(2026, ge=2020, le=2035),
    scope: str = Query("Overall"),
    user: User = Depends(require_cert),
    db: Session = Depends(get_db),
):
    return compute_dashboard(db, year=year, month=month, scope=scope, current_user=user)
