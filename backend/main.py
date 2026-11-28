
from datetime import datetime, timezone
import logging

from contextlib import asynccontextmanager
from threading import Lock

from fastapi import FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from backend.config import (
    APP_NAME,
    APP_VERSION,
    ENABLE_EXPLANATIONS
)

from backend.schemas import (
    PredictionRequest,
    PredictionResponse,
    HealthResponse
)

from src.decision_engine import HybridDecisionEngine
from src.threat_rules import prepare_threat_urls
from src.warmup import warmup_engine

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger(__name__)

# ==========================================
# APPLICATION LIFESPAN
# ==========================================

@asynccontextmanager
async def lifespan(app: FastAPI):

    logger.info("Initializing hybrid detection engine")

    app.state.engine = HybridDecisionEngine(
        enable_explanations=ENABLE_EXPLANATIONS
    )

    app.state.analysis_lock = Lock()

    logger.info("Hybrid detection engine initialized")

    # ======================================
    # NEW: MODEL AND SHAP WARM-UP
    # ======================================

    logger.info("Starting model and SHAP warm-up")

    app.state.warmup_report = await run_in_threadpool(
        warmup_engine,
        app.state.engine
    )

    logger.info(
        "Warm-up status: %s",
        app.state.warmup_report.get("status")
    )

    logger.info("Backend ready to accept requests")

    yield

    app.state.engine = None

    logger.info("Backend shutdown completed")

# ==========================================
# FASTAPI APPLICATION
# ==========================================

app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description=(
        "Machine Learning, Threat Intelligence "
        "and Explainable AI for Phishing Detection"
    ),
    lifespan=lifespan
)

# ==========================================
# GET DETECTION ENGINE
# ==========================================

def get_engine(request: Request):

    engine = getattr(
        request.app.state,
        "engine",
        None
    )

    if engine is None:

        raise HTTPException(
            status_code=503,
            detail="Detection engine unavailable"
        )

    return engine

# ==========================================
# ROOT ENDPOINT
# ==========================================

@app.get("/")
def root():

    return {
        "application": APP_NAME,
        "version": APP_VERSION,
        "status": "running",
        "documentation": "/docs"
    }

# ==========================================
# HEALTH CHECK
# ==========================================

@app.get(
    "/health",
    response_model=HealthResponse
)
def health(request: Request):

    engine = get_engine(request)

    database_available = False

    try:

        engine.threat_engine.get_statistics()

        database_available = True

    except Exception:

        logger.error("Threat database unavailable")

    model_loaded = engine.predictor.model is not None

    return {
        "status": (
            "healthy"
            if model_loaded and database_available
            else "degraded"
        ),

        "model_loaded": model_loaded,

        "threat_database_available":
            database_available,

        "automatic_blocking": False
    }

# ==========================================
# URL PREDICTION
# ==========================================

@app.post(
    "/predict",
    response_model=PredictionResponse
)
def predict(
    payload: PredictionRequest,
    request: Request
):

    engine = get_engine(request)

    try:

        with request.app.state.analysis_lock:

            result = engine.analyze(payload.url)

        return result

    except Exception:

        logger.error("Prediction request failed")

        raise HTTPException(
            status_code=503,
            detail="URL analysis unavailable"
        )

# ==========================================
# MODEL INFORMATION
# ==========================================

@app.get("/model-info")
def model_info(request: Request):

    engine = get_engine(request)

    metadata = engine.predictor.metadata

    return {

        "model_name": metadata["model_name"],

        "feature_count": metadata["feature_count"],

        "feature_columns": metadata["feature_columns"],

        "candidate_threshold":
            metadata["candidate_threshold"],

        "label_mapping_verified":
            metadata.get(
                "label_mapping_verified",
                False
            ),

        "test_metrics":
            metadata.get("test_metrics", {}),

        "pipeline_latency_ms":
            metadata.get("pipeline_latency_ms", {}),

        "automatic_blocking": False
    }

# ==========================================
# THREAT INTELLIGENCE STATUS
# ==========================================

@app.get("/threat-status")
def threat_status(request: Request):

    engine = get_engine(request)

    try:

        threat_engine = engine.threat_engine

        return {

            "database_statistics":
                threat_engine.get_statistics(),

            "feed_status":
                threat_engine.get_feed_status(),

            "openphish_fresh":
                threat_engine.is_feed_fresh(
                    "OpenPhish"
                )
        }

    except Exception:

        raise HTTPException(
            status_code=503,
            detail="Threat database unavailable"
        )

# ==========================================
# DYNAMIC BROWSER THREAT RULES
# ==========================================

@app.get("/threat-rules")
def threat_rules(request: Request):

    engine = get_engine(request)

    try:

        snapshot = (
            engine.threat_engine
            .get_threat_rule_snapshot(limit=1000)
        )

        valid_urls = prepare_threat_urls(
            snapshot["urls"]
        )

        return {

            "status": "success",

            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "expires_at": snapshot["expires_at"],

            "fresh_sources": snapshot["fresh_sources"],

            "total_urls": len(valid_urls),

            "urls": valid_urls
        }

    except Exception:

        logger.error(
            "Threat rule generation failed"
        )

        raise HTTPException(
            status_code=503,
            detail="Threat rules unavailable"
        )

# ==========================================
# NEW: WARM-UP MONITORING ENDPOINT
# ==========================================

@app.get("/warmup-status")
def warmup_status(request: Request):

    return getattr(
        request.app.state,
        "warmup_report",
        {"status": "not_initialized"}
    )