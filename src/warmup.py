
import time
import logging

logger = logging.getLogger(__name__)

WARMUP_URLS = {

    "normal": "https://example.com/",

    "suspicious": (
        "https://secure-login.example.test/"
        "account/verify?id=123456"
    )
}

def warmup_engine(engine):

    logger.info("Starting detection engine warm-up")

    start_time = time.perf_counter()

    results = {}

    for category, url in WARMUP_URLS.items():

        start = time.perf_counter()

        try:

            result = engine.analyze(url)

            elapsed_ms = (
                time.perf_counter() - start
            ) * 1000

            results[category] = {

                "status": "completed",

                "latency_ms": round(elapsed_ms, 3),

                "decision": result.get("decision"),

                "explanation_status": result.get(
                    "explanation_status"
                )
            }

            logger.info(
                "Warm-up %s | %.2f ms | %s | SHAP: %s",
                category,
                elapsed_ms,
                result.get("decision"),
                result.get("explanation_status")
            )

        except Exception:

            results[category] = {
                "status": "failed"
            }

            logger.exception(
                "Warm-up failed for %s",
                category
            )

    total_ms = (
        time.perf_counter() - start_time
    ) * 1000

    ready = (

        results.get("normal", {}).get("decision")
        == "ALLOW"

        and

        results.get("suspicious", {}).get("decision")
        == "WARN"

        and

        results.get("suspicious", {}).get(
            "explanation_status"
        ) == "completed"
    )

    report = {

        "status": "completed" if ready else "degraded",

        "total_warmup_ms": round(total_ms, 3),

        "results": results
    }

    logger.info(
        "Engine warm-up finished | %s | %.2f ms",
        report["status"],
        total_ms
    )

    return report