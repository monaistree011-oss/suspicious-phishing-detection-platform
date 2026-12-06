import json
import hashlib
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session, joinedload
from ..auth import get_current_user
from ..database import get_db
from ..models import AnalysisReport, Artifact, Comment, Submission, User
from ..schemas import CommentCreateRequest, SubmissionCreateRequest
from ..services.eml_parser import parse_eml_bytes
from ..services.ioc_parser import ParsedIndicatorItem, parse_indicators
from ..services.pipeline import run_submission_analysis_sync

router = APIRouter(prefix="/api/submissions", tags=["submissions"])


def serialize_submission(sub: Submission) -> dict:
    raw_payload = None
    if sub.raw_payload_json:
        try:
            raw_payload = json.loads(sub.raw_payload_json)
        except Exception:
            raw_payload = None

    ai_classifier = None
    if sub.ai_label:
        ai_classifier = {
            "label": sub.ai_label,
            "score": sub.ai_score if sub.ai_score is not None else sub.score,
            "confidence": sub.ai_confidence if sub.ai_confidence is not None else sub.confidence,
            "category": sub.ai_category or "Phishing",
        }

    reports_out = []
    for r in sub.reports:
        try:
            ev = json.loads(r.evidence_json) if r.evidence_json else {}
        except Exception:
            ev = {}
        reports_out.append(
            {
                "id": r.id,
                "submission_id": r.submission_id,
                "artifact_id": r.artifact_id,
                "indicator_value": r.indicator_value,
                "indicator_kind": r.indicator_kind,
                "analyzer_name": r.analyzer_name,
                "analyzer_title": r.analyzer_title,
                "tier": r.tier,
                "verdict": r.verdict,
                "risk_label": r.risk_label,
                "counted": r.counted,
                "status": r.status,
                "confidence": r.confidence,
                "note": r.note,
                "evidence": ev,
            }
        )

    comments_out = [
        {
            "id": c.id,
            "author_name": c.author_name,
            "author_email": c.author_email,
            "is_internal": c.is_internal,
            "body": c.body,
            "created_at": c.created_at,
        }
        for c in sub.comments
    ]

    indicators_out = [
        {
            "raw": a.raw_value or a.value,
            "refanged": a.value,
            "kind": a.kind,
            "unwrapped_from": a.unwrapped_from,
        }
        for a in sub.artifacts
    ]

    return {
        "id": sub.id,
        "verdict": sub.verdict,
        "status": sub.status,
        "artifact_display": sub.artifact_display,
        "type": sub.type,
        "date": sub.created_at,
        "tests_count": sub.tests_count,
        "reports_count": len(reports_out),
        "score": sub.score,
        "confidence": sub.confidence,
        "user_email": sub.user.email if sub.user else "",
        "user_name": sub.user.name if sub.user else "",
        "context": sub.context,
        "channel": sub.channel,
        "ai_classifier": ai_classifier,
        "indicators": indicators_out,
        "reports": reports_out,
        "comments": comments_out,
        "raw_payload": raw_payload,
    }


@router.get("")
def list_submissions(
    search: Optional[str] = None,
    limit: Optional[int] = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = (
        db.query(Submission)
        .options(
            joinedload(Submission.user),
            joinedload(Submission.artifacts),
            joinedload(Submission.reports),
            joinedload(Submission.comments),
        )
        .filter(Submission.user_id == user.id)
        .order_by(Submission.created_at.desc(), Submission.id.desc())
    )
    rows = q.all()
    # Keep visible recent list focused (or return user's submissions)
    if search:
        s_low = search.strip().lower()
        rows = [
            r
            for r in rows
            if s_low in str(r.id)
            or s_low in r.verdict.lower()
            or s_low in r.status.lower()
            or s_low in r.artifact_display.lower()
            or s_low in r.type.lower()
        ]
    if limit:
        rows = rows[:limit]
    return [serialize_submission(r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_submission(
    payload: SubmissionCreateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    parsed_items: list[ParsedIndicatorItem] = []
    if payload.indicators_text:
        parsed_items, _ = parse_indicators(payload.indicators_text)
    elif payload.indicators:
        raw_joined = "\n".join(i.refanged or i.raw for i in payload.indicators)
        parsed_items, _ = parse_indicators(raw_joined)

    if not parsed_items:
        raise HTTPException(status_code=400, detail="No valid public indicators found")

    if len(parsed_items) == 1:
        kind = parsed_items[0].kind
        sub_type = "IP" if kind == "ip" else "HASH" if kind == "hash" else "URL"
        display = parsed_items[0].refanged
    else:
        sub_type = "IOC"
        display = f"{len(parsed_items)} indicators"

    sub = Submission(
        user_id=user.id,
        artifact_display=display,
        type=sub_type,
        status="PENDING",
        verdict="INCONCLUSIVE",
        channel="Check",
        context=payload.context,
    )
    db.add(sub)
    db.flush()

    for item in parsed_items:
        db.add(
            Artifact(
                submission_id=sub.id,
                kind=item.kind,
                value=item.refanged,
                raw_value=item.raw,
                unwrapped_from=item.unwrapped_from,
            )
        )
    db.commit()
    db.refresh(sub)

    # Run analyzers immediately in worker thread / sync so UI receives full verdict
    run_submission_analysis_sync(sub.id)
    db.expire_all()
    fresh = (
        db.query(Submission)
        .options(
            joinedload(Submission.user),
            joinedload(Submission.artifacts),
            joinedload(Submission.reports),
            joinedload(Submission.comments),
        )
        .filter(Submission.id == sub.id)
        .first()
    )
    return serialize_submission(fresh)


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_submission(
    file: UploadFile = File(...),
    context: Optional[str] = Form(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    raw_bytes = await file.read(25 * 1024 * 1024 + 1)
    if len(raw_bytes) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File exceeds the 25 MB limit")
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="The uploaded file is empty")
    filename = file.filename or "artifact.bin"
    lower = filename.lower()
    extra_meta: dict = {"filename": filename}

    if lower.endswith(".msg"):
        raise HTTPException(status_code=400, detail="Outlook .msg files are not supported; export the message as .eml")
    if lower.endswith(".eml"):
        parsed_mail = parse_eml_bytes(raw_bytes, filename)
        sub_type = "MAIL"
        display = parsed_mail["subject"]
        art_kind = "email"
        channel = "Mail"
        extra_meta.update(parsed_mail)
    else:
        sub_type = "FILE"
        display = filename
        art_kind = "file"
        channel = "Upload"
        extra_meta["body"] = raw_bytes[:4096].decode("utf-8", errors="ignore")
        extra_meta["sha256"] = hashlib.sha256(raw_bytes).hexdigest()
        # Passed only to the in-process analyzer; never persisted in report JSON.
        extra_meta["file_bytes"] = raw_bytes

    sub = Submission(
        user_id=user.id,
        artifact_display=display,
        type=sub_type,
        status="PENDING",
        verdict="INCONCLUSIVE",
        channel=channel,
        context=context,
    )
    db.add(sub)
    db.flush()
    db.add(
        Artifact(
            submission_id=sub.id,
            kind=art_kind,
            value=display,
            raw_value=filename,
        )
    )
    db.commit()

    await run_in_threadpool(run_submission_analysis_sync, sub.id, extra_meta)
    db.expire_all()
    fresh = (
        db.query(Submission)
        .options(
            joinedload(Submission.user),
            joinedload(Submission.artifacts),
            joinedload(Submission.reports),
            joinedload(Submission.comments),
        )
        .filter(Submission.id == sub.id)
        .first()
    )
    return serialize_submission(fresh)


@router.get("/{submission_id}")
def get_submission(
    submission_id: int,
    user: User = Depends(get_current_user),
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
    if not user.is_cert and sub.user_id != user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    return serialize_submission(sub)


@router.get("/{submission_id}/analysis")
def get_submission_analysis(
    submission_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sub = (
        db.query(Submission)
        .options(joinedload(Submission.reports))
        .filter(Submission.id == submission_id)
        .first()
    )
    if not sub:
        raise HTTPException(status_code=404, detail="Case not found")
    if not user.is_cert and sub.user_id != user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    return serialize_submission(sub)["reports"]


@router.post("/{submission_id}/comments", status_code=status.HTTP_201_CREATED)
def add_comment(
    submission_id: int,
    payload: CommentCreateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sub = db.query(Submission).filter(Submission.id == submission_id).first()
    if not sub:
        raise HTTPException(status_code=404, detail="Case not found")
    if not user.is_cert and sub.user_id != user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    if not payload.body.strip():
        raise HTTPException(status_code=400, detail="Comment cannot be empty")

    c = Comment(
        submission_id=sub.id,
        user_id=user.id,
        author_name=user.name,
        author_email=user.email,
        is_internal=payload.is_internal and user.is_cert,
        body=payload.body.strip(),
    )
    db.add(c)
    db.commit()
    db.refresh(c)
    return {
        "id": c.id,
        "author_name": c.author_name,
        "author_email": c.author_email,
        "is_internal": c.is_internal,
        "body": c.body,
        "created_at": c.created_at,
    }
