from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session
from ..auth import require_cert
from ..database import get_db
from ..models import ReportedIOC, User

router = APIRouter(prefix="/api/iocs", tags=["IOC management"])

class IOCInput(BaseModel):
    kind: Literal['url', 'domain', 'ip', 'hash_md5', 'hash_sha1', 'hash_sha256', 'filename', 'email']
    value: str = Field(min_length=1, max_length=2048)
    threat_type: str | None = Field(default=None, max_length=120)
    severity: Literal['low', 'medium', 'high', 'critical'] = 'medium'
    confidence: int | None = Field(default=None, ge=0, le=100)

class BulkInput(BaseModel):
    items: list[IOCInput] = Field(min_length=1, max_length=100)

def serialize(row: ReportedIOC) -> dict:
    return {'id': row.id, 'kind': row.kind, 'value': row.value, 'threat_type': row.threat_type,
            'severity': row.severity, 'confidence': row.confidence, 'created_at': row.created_at}

def lookup(db: Session, item: IOCInput) -> dict:
    value = item.value.strip()
    if not value:
        raise HTTPException(400, 'IOC value cannot be blank')
    query = db.query(ReportedIOC).filter(ReportedIOC.kind == item.kind)
    # URL paths can be case-sensitive; host-only values and hashes are not.
    query = query.filter(ReportedIOC.value == value) if item.kind in ('url', 'filename') else query.filter(func.lower(ReportedIOC.value) == value.lower())
    matches = query.order_by(ReportedIOC.created_at.desc()).limit(50).all()
    return {'kind': item.kind, 'value': value, 'matches': [serialize(row) for row in matches],
            'note': 'Matches are analyst reports, not verified threat intelligence. No match does not mean safe.'}

@router.post('/check')
def check(item: IOCInput, _: User = Depends(require_cert), db: Session = Depends(get_db)):
    return lookup(db, item)

@router.post('/bulk')
def bulk(payload: BulkInput, _: User = Depends(require_cert), db: Session = Depends(get_db)):
    return [lookup(db, item) for item in payload.items]

@router.get('/stats')
def stats(_: User = Depends(require_cert), db: Session = Depends(get_db)):
    by_kind = dict(db.query(ReportedIOC.kind, func.count(ReportedIOC.id)).group_by(ReportedIOC.kind).all())
    by_severity = dict(db.query(ReportedIOC.severity, func.count(ReportedIOC.id)).group_by(ReportedIOC.severity).all())
    return {'total': sum(by_kind.values()), 'by_kind': by_kind, 'by_severity': by_severity}

@router.get('')
def search(q: str = '', kind: str = '', severity: str = '', limit: int = Query(100, ge=1, le=200),
           _: User = Depends(require_cert), db: Session = Depends(get_db)):
    query = db.query(ReportedIOC)
    if q.strip(): query = query.filter(ReportedIOC.value.contains(q.strip(), autoescape=True))
    if kind: query = query.filter(ReportedIOC.kind == kind)
    if severity: query = query.filter(ReportedIOC.severity == severity)
    return [serialize(row) for row in query.order_by(ReportedIOC.created_at.desc()).limit(limit).all()]

@router.post('', status_code=201)
def report(item: IOCInput, user: User = Depends(require_cert), db: Session = Depends(get_db)):
    if not item.value.strip(): raise HTTPException(400, 'IOC value cannot be blank')
    row = ReportedIOC(kind=item.kind, value=item.value.strip(), threat_type=item.threat_type,
                      severity=item.severity, confidence=item.confidence, reported_by=user.id)
    db.add(row)
    db.commit()
    db.refresh(row)
    return serialize(row)
