
from datetime import datetime, timezone
import logging

from contextlib import asynccontextmanager
from threading import Lock

from fastapi import FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from backend.config import (
    APP_NAME,
    APP_VERSION,
    ENABLE_EXPLANATIONS,
    MODEL_VERSION,
    MODEL_DIRECTORY
)

from backend.schemas import (
    PredictionRequest,
    PredictionResponse,
    HealthResponse
)

from src.predict import PhishingPredictor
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

    logger.info(
        "Initializing hybrid detection engine"
    )

    logger.info(
        "Configured model version: %s",
        MODEL_VERSION
    )

    logger.info(
        "Model directory: %s",
        MODEL_DIRECTORY
    )

    # Validate model artifacts.

    required_files = [

        MODEL_DIRECTORY / "best_model.joblib",

        MODEL_DIRECTORY / "model_metadata.json"
    ]

    for file_path in required_files:

        if not file_path.is_file():

            raise RuntimeError(
                f"Required model file missing: {file_path}"
            )

    # Load configured model.

    predictor = await run_in_threadpool(

        PhishingPredictor,

        MODEL_DIRECTORY
    )

    if predictor.model_version != MODEL_VERSION:

        raise RuntimeError(
            "Configured model version does not "
            "match loaded model metadata."
        )

    logger.info(
        "Model loaded: %s",
        predictor.model_name
    )

    logger.info(
        "Model version: %s",
        predictor.model_version
    )

    logger.info(
        "Feature version: %s",
        predictor.feature_version
    )

    logger.info(
        "Feature count: %s",
        len(predictor.feature_columns)
    )

    logger.info(
        "Candidate threshold: %.6f",
        predictor.threshold
    )

    # Initialize hybrid detection engine.

    app.state.engine = HybridDecisionEngine(

        predictor=predictor,

        enable_explanations=ENABLE_EXPLANATIONS
    )

    app.state.analysis_lock = Lock()

    logger.info(
        "Hybrid detection engine initialized"
    )

    try:

        # Model and SHAP warm-up.

        logger.info(
            "Starting model and SHAP warm-up"
        )

        app.state.warmup_report = (
            await run_in_threadpool(

                warmup_engine,

                app.state.engine
            )
        )

        logger.info(
            "Warm-up status: %s",
            app.state.warmup_report.get("status")
        )

        if not app.state.warmup_report.get(
            "prediction_ready",
            False
        ):

            raise RuntimeError(
                "Prediction engine warm-up failed."
            )

        if app.state.warmup_report.get(
            "status"
        ) != "completed":

            logger.warning(
                "Backend initialized with degraded "
                "explanation readiness."
            )

        logger.info(
            "Automatic blocking: disabled"
        )

        logger.info(
            "Backend ready to accept requests"
        )

        yield

    finally:

        app.state.engine = None

        logger.info(
            "Backend shutdown completed"
        )


# ==========================================
# FASTAPI APPLICATION
# ==========================================

app = FastAPI(

    title=APP_NAME,

    version=APP_VERSION,

    description=(
        "Machine Learning, Threat Intelligence, "
        "Contextual Security and Explainable AI "
        "for Phishing Detection"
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

        "configured_model_version": MODEL_VERSION,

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

        logger.error(
            "Threat database unavailable"
        )

    predictor = engine.predictor

    model_loaded = predictor.model is not None

    warmup_report = getattr(

        request.app.state,

        "warmup_report",

        {}
    )

    warmup_state = warmup_report.get(

        "status",

        "not_initialized"
    )

    healthy = (

        model_loaded

        and database_available

        and warmup_state == "completed"
    )

    return {

        "status": (
            "healthy"
            if healthy
            else "degraded"
        ),

        "model_loaded": model_loaded,

        "threat_database_available":
            database_available,

        "model_name":
            predictor.model_name,

        "model_version":
            predictor.model_version,

        "feature_version":
            predictor.feature_version,

        "feature_count":
            len(predictor.feature_columns),

        "warmup_status":
            warmup_state,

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

            result = engine.analyze(
                payload.url
            )

        return result

    except Exception:

        logger.error(
            "Prediction request failed"
        )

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

    predictor = engine.predictor

    metadata = predictor.metadata

    return {

        "model_name":
            predictor.model_name,

        "model_version":
            predictor.model_version,

        "feature_version":
            predictor.feature_version,

        "feature_count":
            len(predictor.feature_columns),

        "feature_columns":
            predictor.feature_columns,

        "candidate_threshold":
            predictor.threshold,

        "label_mapping_verified":
            metadata.get(
                "label_mapping_verified",
                False
            ),

        "validation_metrics":
            metadata.get(
                "validation_metrics",
                {}
            ),

        "test_metrics":
            metadata.get(
                "test_metrics",
                {}
            ),

        "modern_holdout_metrics":
            metadata.get(
                "modern_holdout_metrics",
                {}
            ),

        "test_evaluated":
            metadata.get(
                "test_evaluated",
                False
            ),

        "modern_holdout_evaluated":
            metadata.get(
                "modern_holdout_evaluated",
                False
            ),

        "pipeline_latency_ms":
            metadata.get(
                "pipeline_latency_ms",
                {}
            ),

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

            .get_threat_rule_snapshot(
                limit=1000
            )
        )

        valid_urls = prepare_threat_urls(

            snapshot["urls"]
        )

        return {

            "status": "success",

            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "expires_at":
                snapshot["expires_at"],

            "fresh_sources":
                snapshot["fresh_sources"],

            "total_urls":
                len(valid_urls),

            "urls":
                valid_urls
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
# WARM-UP MONITORING ENDPOINT
# ==========================================

@app.get("/warmup-status")
def warmup_status(request: Request):

    return getattr(

        request.app.state,

        "warmup_report",

        {"status": "not_initialized"}
    )


# Aggregate process-local cache counters; no URLs or cache keys exposed.
@app.get("/cache-status")
def cache_status(request: Request):
    return get_engine(request).cache_status()
