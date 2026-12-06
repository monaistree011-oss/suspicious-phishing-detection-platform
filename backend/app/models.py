from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from .database import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), default="USER", nullable=False)  # USER | CERT | ADMIN
    is_cert = Column(Boolean, default=False, nullable=False)
    is_admin = Column(Boolean, default=False, nullable=False)
    country = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    submissions = relationship("Submission", back_populates="user")


class Submission(Base):
    __tablename__ = "submissions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    artifact_display = Column(String(512), nullable=False)
    type = Column(String(20), nullable=False)  # MAIL | URL | FILE | IP | HASH | IOC
    status = Column(String(20), default="PENDING", nullable=False)  # PENDING | RUNNING | DONE | FAILURE
    verdict = Column(String(20), default="INCONCLUSIVE", nullable=False)  # SAFE | INCONCLUSIVE | SUSPICIOUS | DANGEROUS | FAILURE
    score = Column(Float, default=0.0, nullable=False)
    confidence = Column(Integer, default=0, nullable=False)
    tests_count = Column(Integer, default=0, nullable=False)
    channel = Column(String(40), default="Check", nullable=False)
    context = Column(Text, nullable=True)
    ai_label = Column(String(40), nullable=True)
    ai_score = Column(Float, nullable=True)
    ai_confidence = Column(Integer, nullable=True)
    ai_category = Column(String(120), nullable=True)
    raw_payload_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="submissions")
    artifacts = relationship("Artifact", back_populates="submission", cascade="all, delete-orphan")
    reports = relationship("AnalysisReport", back_populates="submission", cascade="all, delete-orphan")
    comments = relationship("Comment", back_populates="submission", cascade="all, delete-orphan")


class Artifact(Base):
    __tablename__ = "artifacts"

    id = Column(Integer, primary_key=True, index=True)
    submission_id = Column(Integer, ForeignKey("submissions.id"), nullable=False, index=True)
    kind = Column(String(30), nullable=False)  # url | ip | hash | domain | email | file
    value = Column(Text, nullable=False)
    raw_value = Column(Text, nullable=True)
    unwrapped_from = Column(String(40), nullable=True)

    submission = relationship("Submission", back_populates="artifacts")


class AnalysisReport(Base):
    __tablename__ = "analysis_reports"

    id = Column(Integer, primary_key=True, index=True)
    submission_id = Column(Integer, ForeignKey("submissions.id"), nullable=False, index=True)
    artifact_id = Column(Integer, ForeignKey("artifacts.id"), nullable=True)
    indicator_value = Column(Text, nullable=False)
    indicator_kind = Column(String(40), nullable=False)
    analyzer_name = Column(String(80), nullable=False)
    analyzer_title = Column(String(120), nullable=False)
    tier = Column(Integer, default=1, nullable=False)
    verdict = Column(String(30), nullable=False)  # malicious | suspicious | clean | inconclusive
    risk_label = Column(String(40), nullable=True)
    counted = Column(Boolean, default=True, nullable=False)
    status = Column(String(20), default="SUCCESS", nullable=False)
    confidence = Column(Integer, default=50, nullable=False)
    note = Column(Text, nullable=False)
    evidence_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    submission = relationship("Submission", back_populates="reports")


class Comment(Base):
    __tablename__ = "comments"

    id = Column(Integer, primary_key=True, index=True)
    submission_id = Column(Integer, ForeignKey("submissions.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    author_name = Column(String(120), nullable=False)
    author_email = Column(String(255), nullable=False)
    is_internal = Column(Boolean, default=False, nullable=False)
    body = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    submission = relationship("Submission", back_populates="comments")


class Message(Base):
    __tablename__ = "messages"

    id = Column(Integer, primary_key=True, index=True)
    subject = Column(String(512), nullable=False)
    sender = Column(String(255), nullable=False)
    body_text = Column(Text, nullable=False)
    source_ref = Column(String(255), nullable=True, index=True)
    classification = Column(String(30), nullable=False, index=True)  # Safe | Unwanted | Suspicious | Dangerous
    campaign_name = Column(String(255), nullable=True)
    sent_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class ReportedIOC(Base):
    __tablename__ = "reported_iocs"

    id = Column(Integer, primary_key=True, index=True)
    kind = Column(String(32), nullable=False, index=True)
    value = Column(Text, nullable=False, index=True)
    threat_type = Column(String(120), nullable=True)
    severity = Column(String(16), nullable=False, default="medium")
    confidence = Column(Integer, nullable=True)
    reported_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
