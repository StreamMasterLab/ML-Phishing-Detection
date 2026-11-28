
import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

REPORT_PATH = (
    PROJECT_ROOT
    / "reports"
    / "metrics"
    / "baseline_performance.json"
)


def format_ms(value):

    if isinstance(value, (int, float)):
        return f"{value:.2f} ms"

    return "N/A"


def analyze_performance():

    if not REPORT_PATH.exists():

        print("Baseline report not found.")
        return

    with open(
        REPORT_PATH,
        "r",
        encoding="utf-8"
    ) as file:

        report = json.load(file)

    print("=" * 65)
    print("INTERNAL PERFORMANCE ANALYSIS")
    print("=" * 65)

    for category, data in report["results"].items():

        print(f"\nCategory: {category}")
        print("-" * 65)

        response = (
            data.get("response_statistics") or {}
        )

        detection = (
            data.get("detection_statistics") or {}
        )

        backend = (
            data.get("backend_total_statistics") or {}
        )

        overhead = (
            data.get("post_detection_statistics") or {}
        )

        print(
            "Mean API response:",
            format_ms(response.get("mean_ms"))
        )

        print(
            "Mean detection latency:",
            format_ms(detection.get("mean_ms"))
        )

        print(
            "Mean backend total:",
            format_ms(backend.get("mean_ms"))
        )

        print(
            "Mean post-detection overhead:",
            format_ms(overhead.get("mean_ms"))
        )

        records = data.get(
            "individual_results", []
        )

        if not records:
            continue

        first = records[0]

        print("\nFIRST SUCCESSFUL REQUEST")

        print(
            "API response:",
            format_ms(
                first.get("response_time_ms")
            )
        )

        print(
            "Detection latency:",
            format_ms(
                first.get("detection_latency_ms")
            )
        )

        print(
            "Backend total:",
            format_ms(
                first.get("total_latency_ms")
            )
        )

        print(
            "Explanation status:",
            first.get("explanation_status")
        )

        print(
            "ML score:",
            first.get("ml_score")
        )

        print(
            "Decision:",
            first.get("decision")
        )

        detection_ms = first.get(
            "detection_latency_ms"
        )

        total_ms = first.get(
            "total_latency_ms"
        )

        if (
            isinstance(detection_ms, (int, float))
            and isinstance(total_ms, (int, float))
        ):

            print(
                "Post-detection overhead:",
                format_ms(total_ms - detection_ms)
            )

        warm_records = records[1:]

        if warm_records:

            warm_mean = sum(
                record["response_time_ms"]
                for record in warm_records
            ) / len(warm_records)

            print(
                "\nSubsequent mean response:",
                format_ms(warm_mean)
            )

    print("\n" + "=" * 65)
    print("ANALYSIS COMPLETED")
    print("=" * 65)


if __name__ == "__main__":

    analyze_performance()
