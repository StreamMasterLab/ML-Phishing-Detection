from typing import Optional, Literal, Any

from pydantic import BaseModel, Field, field_validator

from backend.config import MAX_URL_LENGTH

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

class PredictionResponse(BaseModel):

    decision: Literal[
        "ALLOW",
        "WARN",
        "BLOCK_CANDIDATE",
        "INVALID_URL",
        "UNABLE_TO_VERIFY"
    ]

    message: str

    ml_score: Optional[float] = None

    ml_threshold: Optional[float] = None

    model_name: Optional[str] = None

    predicted_label: Optional[int] = None

    label_mapping_verified: bool = False

    known_threat: Optional[bool] = None

    fresh_threat_match: Optional[bool] = None

    threat_sources: list[str] = Field(
        default_factory=list
    )

    reasons: list[dict[str, Any]] = Field(
        default_factory=list
    )

    explanation_status: Optional[str] = None

    detection_latency_ms: Optional[float] = None

    total_latency_ms: Optional[float] = None

    automatic_blocking: bool = False

class HealthResponse(BaseModel):

    status: str

    model_loaded: bool

    threat_database_available: bool

    automatic_blocking: bool