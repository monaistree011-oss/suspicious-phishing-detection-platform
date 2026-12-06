from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session, joinedload
from ..auth import require_cert
from ..database import get_db
from ..models import Submission, User
from ..schemas import SubmissionUpdateRequest
from .submissions import serialize_submission

router = APIRouter(prefix="/api/investigation", tags=["investigation"])


@router.get("")
def list_all_cases(
    search: Optional[str] = None,
    limit: int = 100,
    _: User = Depends(require_cert),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(Submission)
        .options(
            joinedload(Submission.user),
            joinedload(Submission.artifacts),
            joinedload(Submission.reports),
            joinedload(Submission.comments),
        )
        .order_by(Submission.created_at.desc(), Submission.id.desc())
        .limit(limit)
        .all()
    )
    if search:
        q = search.strip().lower()
        rows = [
            r
            for r in rows
            if q in str(r.id)
            or q in (r.user.email.lower() if r.user else "")
            or q in r.verdict.lower()
            or q in r.status.lower()
            or q in r.artifact_display.lower()
            or q in r.type.lower()
        ]
    return [serialize_submission(r) for r in rows]


@router.patch("/{submission_id}")
def update_case(
    submission_id: int,
    payload: SubmissionUpdateRequest,
    _: User = Depends(require_cert),
    db: Session = Depends(get_db),
):
    sub = (
        db.query(Submission)
        .options(
            joinedload(Submission.user),
            joinedload(Submission.artifacts),
            joinedload(Submission.reports),
            joinedload(Submission.comments),
        )
        .filter(Submission.id == submission_id)
        .first()
    )
    if not sub:
        raise HTTPException(status_code=404, detail="Case not found")

    if payload.verdict:
        sub.verdict = payload.verdict
    if payload.status:
        sub.status = payload.status
    if payload.context is not None:
        sub.context = payload.context
    db.commit()
    db.refresh(sub)
    return serialize_submission(sub)
