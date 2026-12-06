from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from ..auth import require_cert
from ..database import get_db
from ..models import User
from ..services.campaigns_ml import compute_campaigns

router = APIRouter(prefix="/api/campaigns", tags=["campaigns"])


@router.get("")
def get_campaigns(
    period: int = Query(15, ge=3, le=90),
    _: User = Depends(require_cert),
    db: Session = Depends(get_db),
):
    return compute_campaigns(db, period_days=period)
