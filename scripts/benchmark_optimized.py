
import time
import json
import statistics
from pathlib import Path
from datetime import datetime, timezone

import requests
import numpy as np


# ==========================================
# CONFIGURATION
# ==========================================

API_URL = "http://127.0.0.1:8000/predict"

ITERATIONS = 10

PROJECT_ROOT = Path(__file__).resolve().parents[1]

OUTPUT_DIR = PROJECT_ROOT / "reports" / "metrics"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# ==========================================
# SAFE TEST URLS
# ==========================================

TEST_URLS = {

    "normal_url": (
        "https://example.com/"
    ),

    "suspicious_login": (
        "https://secure-login.example.test/"
        "account/verify?id=123456"
    ),

    "ip_based_url": (
        "http://192.0.2.10/login"
    ),

    "long_suspicious_url": (
        "https://account-verification.example.test/"
        "security/update/password/confirm"
        "?session=123456789&redirect=login"
    )
}


# ==========================================
# SINGLE API REQUEST
# ==========================================

def benchmark_request(url):

    start = time.perf_counter()

    response = requests.post(

        API_URL,

        json={"url": url},

        timeout=60
    )

    elapsed_ms = (
        time.perf_counter() - start
    ) * 1000

    response.raise_for_status()

    result = response.json()

    return {

        "response_time_ms": round(
            elapsed_ms, 3
        ),

        "detection_latency_ms": result.get(
            "detection_latency_ms"
        ),

        "total_latency_ms": result.get(
            "total_latency_ms"
        ),

        "decision": result.get("decision"),

        "ml_score": result.get("ml_score"),

        "explanation_status": result.get(
            "explanation_status"
        )
    }


# ==========================================
# STATISTICAL ANALYSIS
# ==========================================

def calculate_statistics(values):

    if not values:
        return None

    return {

        "minimum_ms": round(min(values), 3),

        "maximum_ms": round(max(values), 3),

        "mean_ms": round(
            statistics.mean(values), 3
        ),

        "median_ms": round(
            statistics.median(values), 3
        ),

        "p95_ms": round(
            float(np.percentile(values, 95)), 3
        )
    }


# ==========================================
# BENCHMARK EXECUTION
# ==========================================

def run_benchmark():

    print("=" * 60)
    print("OPTIMIZED PHISHING DETECTION BENCHMARK")
    print("=" * 60)

    results = {}

    for category, url in TEST_URLS.items():

        print(f"\nTesting: {category}")
        print("-" * 50)

        records = []
        errors = []

        for iteration in range(ITERATIONS):

            try:

                result = benchmark_request(url)

                records.append(result)

                print(
                    f"Run {iteration + 1:02d} | "
                    f"{result['response_time_ms']:.2f} ms | "
                    f"{result['decision']}"
                )

            except Exception as error:

                errors.append({

                    "iteration": iteration + 1,

                    "error": type(error).__name__
                })

                print(
                    f"Run {iteration + 1:02d} failed: "
                    f"{type(error).__name__}"
                )

        response_times = [

            record["response_time_ms"]

            for record in records
        ]

        detection_times = [

            record["detection_latency_ms"]

            for record in records

            if isinstance(
                record["detection_latency_ms"],
                (int, float)
            )
        ]

        total_times = [

            record["total_latency_ms"]

            for record in records

            if isinstance(
                record["total_latency_ms"],
                (int, float)
            )
        ]

        explanation_overhead = [

            max(
                0,
                record["total_latency_ms"] -
                record["detection_latency_ms"]
            )

            for record in records

            if isinstance(
                record["total_latency_ms"],
                (int, float)
            )

            and isinstance(
                record["detection_latency_ms"],
                (int, float)
            )
        ]

        results[category] = {

            "successful_requests": len(records),

            "failed_requests": len(errors),

            "response_statistics":
                calculate_statistics(response_times),

            "detection_statistics":
                calculate_statistics(detection_times),

            "backend_total_statistics":
                calculate_statistics(total_times),

            "post_detection_statistics":
                calculate_statistics(explanation_overhead),

            "individual_results": records,

            "errors": errors
        }

        print("\nResponse statistics:")

        print(
            json.dumps(
                results[category]["response_statistics"],
                indent=4
            )
        )

    report = {

        "benchmark_type": "warmup_optimized",

        "generated_at":
            datetime.now(timezone.utc).isoformat(),

        "iterations_per_category": ITERATIONS,

        "total_attempted_requests":
            ITERATIONS * len(TEST_URLS),

        "results": results
    }

    output_file = (
        OUTPUT_DIR /
        "warmup_optimized_performance.json"
    )

    with open(
        output_file,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(report, file, indent=4)

    print("\n" + "=" * 60)
    print("BENCHMARK COMPLETED")
    print("=" * 60)

    print(f"Report saved to:\n{output_file}")


if __name__ == "__main__":

    run_benchmark()
