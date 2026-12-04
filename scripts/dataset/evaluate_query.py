
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.predict import PhishingPredictor

INPUT_PATH = (
    ROOT / "data/raw/modern/query_candidates.csv"
)

OUTPUT_DIR = ROOT / "reports/v2"


def main():

    df = pd.read_csv(INPUT_PATH)

    predictor = PhishingPredictor()

    records = []
    errors = []

    print("Evaluating synthetic URLs:", len(df))

    for i, row in enumerate(
        df.itertuples(index=False),
        start=1
    ):

        try:

            result = predictor.predict(row.url)

            records.append({
                "url": row.url,
                "source": row.source,
                "category": row.category,
                "synthetic": True,
                "candidate_label": 0,
                "label_verified": False,
                "predicted_label":
                    result["predicted_label"],
                "score":
                    result["positive_class_score"],
                "threshold":
                    result["threshold"]
            })

        except Exception as error:

            errors.append({
                "url": row.url,
                "error": str(error)
            })

        if i % 100 == 0:
            print(f"Processed: {i}/{len(df)}")

    results = pd.DataFrame(records)

    if results.empty:
        raise RuntimeError(
            "No successful predictions"
        )

    results["flagged"] = (
        results["predicted_label"] == 1
    ).astype(int)

    results["contains_digits"] = (
        results["url"].str.contains(r"\d")
    )

    total = len(results)
    flagged = int(results["flagged"].sum())

    source_summary = (
        results.groupby("source")
        .agg(
            total=("url", "count"),
            flagged=("flagged", "sum"),
            average_score=("score", "mean")
        )
        .reset_index()
    )

    source_summary["flag_rate_percent"] = (
        source_summary["flagged"]
        / source_summary["total"] * 100
    )

    digit_summary = (
        results.groupby("contains_digits")
        .agg(
            total=("url", "count"),
            flagged=("flagged", "sum"),
            average_score=("score", "mean")
        )
        .reset_index()
    )

    digit_summary["flag_rate_percent"] = (
        digit_summary["flagged"]
        / digit_summary["total"] * 100
    )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    results.to_csv(
        OUTPUT_DIR / "query_baseline_results.csv",
        index=False
    )

    source_summary.to_csv(
        OUTPUT_DIR / "query_source_summary.csv",
        index=False
    )

    digit_summary.to_csv(
        OUTPUT_DIR / "query_digit_summary.csv",
        index=False
    )

    if errors:

        pd.DataFrame(errors).to_csv(
            OUTPUT_DIR / "query_prediction_errors.csv",
            index=False
        )

    print("\n===== SYNTHETIC QUERY EVALUATION =====")

    print("Successful predictions:", total)
    print("Prediction errors:", len(errors))
    print("Flagged URLs:", flagged)
    print("Unflagged URLs:", total - flagged)

    print(
        "Synthetic flag rate:",
        f"{flagged / total * 100:.2f}%"
    )

    print(
        "Average ML score:",
        round(results["score"].mean(), 4)
    )

    print("\n===== SOURCE SUMMARY =====")

    print(
        source_summary.round(4)
        .to_string(index=False)
    )

    print("\n===== DIGIT ANALYSIS =====")

    print(
        digit_summary.round(4)
        .to_string(index=False)
    )

    print("\nReports saved to:", OUTPUT_DIR)


if __name__ == "__main__":
    main()
