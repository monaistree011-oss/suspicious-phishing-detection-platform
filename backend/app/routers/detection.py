from dataclasses import asdict
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from ..auth import get_current_user
from ..models import User
from ..services.analyzers import AIMailAnalyzer, TextPatternCheck, UrlReputation, compute_final_verdict
from ..services.ioc_parser import parse_indicators

router = APIRouter(prefix='/api/detection', tags=['detection'])

class DetectionRequest(BaseModel):
    mode: Literal['text', 'sms', 'emails', 'urls', 'script', 'chat']
    text: str = Field(min_length=1, max_length=100000)

@router.post('/analyze')
def analyze(payload: DetectionRequest, _: User = Depends(get_current_user)):
    text = payload.text.strip()
    if not text: raise HTTPException(400, 'Enter text or a URL to analyze')
    if payload.mode == 'urls':
        items, _ = parse_indicators(text)
        urls = [item for item in items if item.kind in ('url', 'domain')]
        if not urls: raise HTTPException(400, 'Enter at least one valid public URL or domain')
        if len(urls) > 100: raise HTTPException(400, 'Enter no more than 100 URLs')
        reports = [UrlReputation().run({'value': item.refanged}) for item in urls]
    else:
        reports = [AIMailAnalyzer().run({'body': text}), TextPatternCheck().run({'body': text})]
    verdict, score, _, _ = compute_final_verdict(reports)
    return {'verdict': verdict, 'score': score, 'reports': [asdict(report) for report in reports],
            'note': 'Local heuristic checks only; these are not a trained multimodal model. Inconclusive does not mean safe.'}
