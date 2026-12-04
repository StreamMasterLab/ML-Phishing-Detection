
import time
import logging
import math

from src.explainability import URLExplainer

logger = logging.getLogger(__name__)

WARMUP_URLS = {

    "normal": "https://example.com/",

    "suspicious": (
        "https://secure-login.example.test/"
        "account/verify?id=123456"
    )
}

VALID_DECISIONS = {

    "ALLOW",
    "WARN",
    "BLOCK_CANDIDATE"
}

def warmup_engine(engine):

    logger.info(
        "Starting detection engine warm-up"
    )

    start_time = time.perf_counter()

    results = {}

    # ======================================
    # MODEL AND HYBRID ENGINE WARM-UP
    # ======================================

    for category, url in WARMUP_URLS.items():

        start = time.perf_counter()

        try:

            result = engine.analyze(url)

            decision = result.get("decision")

            score = result.get("ml_score")

            valid = (

                decision in VALID_DECISIONS

                and score is not None

                and math.isfinite(score)

                and 0 <= score <= 1
            )

            elapsed_ms = (
                time.perf_counter() - start
            ) * 1000

            results[category] = {

                "status": (
                    "completed"
                    if valid
                    else "failed"
                ),

                "latency_ms": round(
                    elapsed_ms,
                    3
                ),

                "decision": decision,

                "explanation_status": result.get(
                    "explanation_status"
                )
            }

            logger.info(
                "Warm-up %s | %.2f ms | %s",
                category,
                elapsed_ms,
                decision
            )

        except Exception:

            results[category] = {
                "status": "failed"
            }

            logger.error(
                "Warm-up failed for %s",
                category
            )

    # ======================================
    # EXPLICIT SHAP WARM-UP
    # ======================================

    if engine.enable_explanations:

        shap_start = time.perf_counter()

        try:

            if engine.explainer is None:

                engine.explainer = URLExplainer(

                    engine.predictor.model,

                    engine.predictor.feature_columns
                )

            explanation = (
                engine.explainer.explain_url(

                    WARMUP_URLS["suspicious"],

                    top_n=3
                )
            )

            error = explanation[
                "additivity_error"
            ]

            valid = (

                math.isfinite(error)

                and error < 1e-6
            )

            elapsed_ms = (
                time.perf_counter() - shap_start
            ) * 1000

            results["shap"] = {

                "status": (
                    "completed"
                    if valid
                    else "failed"
                ),

                "latency_ms": round(
                    elapsed_ms,
                    3
                ),

                "additivity_error": error
            }

            logger.info(
                "SHAP warm-up | %.2f ms | %s",
                elapsed_ms,
                results["shap"]["status"]
            )

        except Exception:

            results["shap"] = {
                "status": "failed"
            }

            logger.error(
                "SHAP warm-up failed"
            )

    else:

        results["shap"] = {
            "status": "disabled"
        }

    # ======================================
    # READINESS CHECK
    # ======================================

    prediction_ready = all(

        results.get(category, {}).get(
            "status"
        ) == "completed"

        for category in WARMUP_URLS
    )

    shap_ready = (

        results["shap"]["status"]

        in {"completed", "disabled"}
    )

    ready = (
        prediction_ready and shap_ready
    )

    total_ms = (
        time.perf_counter() - start_time
    ) * 1000

    report = {

        "status": (
            "completed"
            if ready
            else "degraded"
        ),

        "model_version":
            engine.predictor.model_version,

        "feature_version":
            engine.predictor.feature_version,

        "feature_count":
            len(engine.predictor.feature_columns),

        "prediction_ready":
            prediction_ready,

        "shap_ready":
            shap_ready,

        "total_warmup_ms":
            round(total_ms, 3),

        "results": results
    }

    logger.info(
        "Engine warm-up finished | %s | %.2f ms",
        report["status"],
        total_ms
    )

    return report