
from typing import Optional, Literal, Any

from pydantic import BaseModel, Field, field_validator

from backend.config import MAX_URL_LENGTH


# ==========================================
# PREDICTION REQUEST
# ==========================================

class PredictionRequest(BaseModel):

    url: str = Field(
        min_length=1,
        max_length=MAX_URL_LENGTH
    )

    @field_validator("url")
    @classmethod
    def validate_url(cls, value):

        value = value.strip()

        if not value:
            raise ValueError("URL cannot be empty")

        if not value.lower().startswith(
            ("http://", "https://")
        ):
            raise ValueError(
                "Only HTTP and HTTPS URLs are supported"
            )

        return value


# ==========================================
# CONTEXTUAL SECURITY SIGNAL
# ==========================================

class SecuritySignal(BaseModel):

    code: str

    severity: Literal[
        "high",
        "medium",
        "low"
    ]

    description: str


# ==========================================
# CONTEXTUAL OBSERVATION
# ==========================================

class ContextualObservation(BaseModel):

    code: str

    description: str


# ==========================================
# CONTEXTUAL SECURITY RESPONSE
# ==========================================

class ContextualSecurityResponse(BaseModel):

    hostname: str

    registered_domain: str

    high_signal_count: int = Field(
        default=0,
        ge=0
    )

    medium_signal_count: int = Field(
        default=0,
        ge=0
    )

    low_signal_count: int = Field(
        default=0,
        ge=0
    )

    security_signals: list[SecuritySignal] = Field(
        default_factory=list
    )

    contextual_observations: list[
        ContextualObservation
    ] = Field(
        default_factory=list
    )

    website_accessed: bool = False


# ==========================================
# PREDICTION RESPONSE
# ==========================================

class PredictionResponse(BaseModel):

    decision: Literal[
        "ALLOW",
        "WARN",
        "BLOCK_CANDIDATE",
        "INVALID_URL",
        "UNABLE_TO_VERIFY"
    ]

    message: str

    evidence_type: Optional[Literal[
        "fresh_threat_intelligence",
        "stale_threat_intelligence",
        "ml_and_context",
        "context_only",
        "ml_only",
        "no_warning_evidence"
    ]] = None

    ml_score: Optional[float] = Field(
        default=None,
        ge=0,
        le=1
    )

    ml_threshold: Optional[float] = Field(
        default=None,
        ge=0,
        le=1
    )

    model_name: Optional[str] = None

    model_version: Optional[str] = None

    feature_version: Optional[str] = None

    feature_count: Optional[int] = Field(
        default=None,
        ge=1
    )

    predicted_label: Optional[
        Literal[0, 1]
    ] = None

    label_mapping_verified: bool = False

    known_threat: Optional[bool] = None

    fresh_threat_match: Optional[bool] = None

    threat_sources: list[str] = Field(
        default_factory=list
    )

    contextual_security: Optional[
        ContextualSecurityResponse
    ] = None

    reasons: list[dict[str, Any]] = Field(
        default_factory=list
    )

    explanation_status: Optional[str] = None

    detection_latency_ms: Optional[float] = Field(
        default=None,
        ge=0
    )

    total_latency_ms: Optional[float] = Field(
        default=None,
        ge=0
    )

    automatic_blocking: bool = False


# ==========================================
# HEALTH RESPONSE
# ==========================================

class HealthResponse(BaseModel):

    status: str

    model_loaded: bool

    threat_database_available: bool

    automatic_blocking: bool

    model_name: Optional[str] = None

    model_version: Optional[str] = None

    feature_version: Optional[str] = None

    feature_count: Optional[int] = None

    warmup_status: Optional[str] = None
