from pydantic import BaseModel, HttpUrl
from typing import Optional, Any


class URLRequest(BaseModel):
    url: str


class EmailRequest(BaseModel):
    subject: str = ""
    body: str
    sender: str = ""


class DetectionResult(BaseModel):
    is_phishing: bool
    confidence: float
    label: str
    features: dict[str, Any] = {}
    details: str = ""


class HistoryItem(BaseModel):
    id: int
    type: str  # "url" or "email"
    input: str
    is_phishing: bool
    confidence: float
    timestamp: str


class HistoryResponse(BaseModel):
    history: list[HistoryItem]
    total: int


class StatsResponse(BaseModel):
    total_scans: int
    phishing_count: int
    safe_count: int
    phishing_rate: float
    url_scans: int
    email_scans: int


class ModelInfoResponse(BaseModel):
    algorithm: str
    is_trained: bool
    training_samples: Optional[int] = None
    features: Optional[int] = None
    accuracy: Optional[float] = None


class TrainResponse(BaseModel):
    message: str
    url_accuracy: Optional[float] = None
    email_accuracy: Optional[float] = None
