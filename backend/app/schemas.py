from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel


class LoginRequest(BaseModel):
    username: str
    password: str


class ProfileUpdateRequest(BaseModel):
    name: Optional[str] = None
    country: Optional[str] = None


class IndicatorInput(BaseModel):
    raw: str
    refanged: Optional[str] = None
    kind: Optional[str] = None


class SubmissionCreateRequest(BaseModel):
    indicators_text: Optional[str] = None
    indicators: Optional[list[IndicatorInput]] = None
    context: Optional[str] = None


class SubmissionUpdateRequest(BaseModel):
    verdict: Optional[str] = None
    status: Optional[str] = None
    context: Optional[str] = None


class CommentCreateRequest(BaseModel):
    body: str
    is_internal: bool = False


class UserOut(BaseModel):
    id: int
    name: str
    email: str
    role: str
    is_cert: bool
    is_admin: bool
    country: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True


class AnalysisReportOut(BaseModel):
    id: int
    submission_id: int
    artifact_id: Optional[int]
    indicator_value: str
    indicator_kind: str
    analyzer_name: str
    analyzer_title: str
    tier: int
    verdict: str
    risk_label: Optional[str]
    counted: bool
    status: str
    confidence: int
    note: str
    evidence: dict[str, Any]


class CommentOut(BaseModel):
    id: int
    author_name: str
    author_email: str
    is_internal: bool
    body: str
    created_at: datetime


class SubmissionOut(BaseModel):
    id: int
    verdict: str
    status: str
    artifact_display: str
    type: str
    date: datetime
    tests_count: int
    reports_count: int
    score: float
    confidence: int
    user_email: str
    user_name: str
    context: Optional[str]
    channel: str
    ai_classifier: Optional[dict[str, Any]]
    indicators: list[dict[str, Any]]
    reports: list[AnalysisReportOut]
    comments: list[CommentOut]
    raw_payload: Optional[dict[str, Any]]
