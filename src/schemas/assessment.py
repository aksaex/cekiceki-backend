from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class RiskStatus(StrEnum):
    AMAN = "AMAN"
    HATI_HATI = "HATI_HATI"
    BAHAYA = "BAHAYA"


class Modality(StrEnum):
    URL = "url"
    TEXT = "text"
    IMAGE = "image"
    VIDEO = "video"
    CROSS_MODAL = "cross_modal"


class SignalSource(StrEnum):
    THREAT_INTEL = "threat_intel"
    HARD_RULE = "hard_rule"
    WEAK_RULE = "weak_rule"
    ML_FAST = "ml_fast"
    ML_DEEP = "ml_deep"
    FORENSIC = "forensic"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ProcessingMode(StrEnum):
    IN_MEMORY = "in_memory"
    EPHEMERAL_TMPFS = "ephemeral_tmpfs"


class ReasonItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., min_length=2, max_length=64)
    modality: Modality
    source: SignalSource
    severity: Severity
    message: str = Field(..., min_length=4, max_length=300)
    evidence_masked: str | None = Field(default=None, max_length=200)


class ModalityScore(BaseModel):
    model_config = ConfigDict(extra="forbid")

    modality: Modality
    risk_score: int = Field(..., ge=0, le=100)
    signal_count: int = Field(..., ge=0)
    coverage: float = Field(..., ge=0.0, le=1.0)


class PrivacyMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_input_retained: bool = False
    processing_mode: ProcessingMode = ProcessingMode.IN_MEMORY


class ExecutionMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    latency_ms: int = Field(..., ge=0)
    tiers_executed: list[str] = Field(default_factory=list)
    model_version: str = Field(..., min_length=1, max_length=64)


class AssessmentResponse(BaseModel):
    """Kontrak JSON ketat: extra='forbid' mencegah kebocoran payload mentah."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0.0"
    request_id: str = Field(..., min_length=6, max_length=64)
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: RiskStatus
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    verdict_summary: str = Field(..., min_length=4, max_length=300)
    modality_scores: list[ModalityScore]
    reasons: list[ReasonItem]
    privacy: PrivacyMeta
    meta: ExecutionMeta
