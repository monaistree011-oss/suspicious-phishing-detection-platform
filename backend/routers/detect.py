from fastapi import APIRouter, HTTPException
from datetime import datetime
from ..models.schemas import URLRequest, EmailRequest, DetectionResult
from ..ml import get_detector
from ..database import add_history

router = APIRouter(prefix="/detect", tags=["Detection"])


@router.post("/url", response_model=DetectionResult)
async def detect_url(request: URLRequest):
    """Analyze a URL for phishing indicators."""
    if not request.url or not request.url.strip():
        raise HTTPException(status_code=400, detail="URL cannot be empty")

    url = request.url.strip()
    if len(url) > 2000:
        raise HTTPException(status_code=400, detail="URL too long")

    try:
        detector = get_detector()
        result = detector.predict_url(url)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

    # Store in history
    add_history({
        "type": "url",
        "input": url[:200],
        "is_phishing": result["is_phishing"],
        "confidence": result["confidence"],
        "timestamp": datetime.utcnow().isoformat(),
    })

    return result


@router.post("/email", response_model=DetectionResult)
async def detect_email(request: EmailRequest):
    """Analyze an email for phishing indicators."""
    if not request.body or not request.body.strip():
        raise HTTPException(status_code=400, detail="Email body cannot be empty")

    try:
        detector = get_detector()
        result = detector.predict_email(request.subject, request.body, request.sender)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

    # Store in history (truncate for storage)
    preview = (request.subject or request.body[:80]).strip()
    add_history({
        "type": "email",
        "input": preview[:200],
        "is_phishing": result["is_phishing"],
        "confidence": result["confidence"],
        "timestamp": datetime.utcnow().isoformat(),
    })

    return result
