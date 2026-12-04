
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.predict import PhishingPredictor

INPUT_PATH = (
    ROOT / "data/raw/modern/legitimate_expanded.csv"
)

OUTPUT_DIR = ROOT / "reports/v2"


def main():

    df = pd.read_csv(INPUT_PATH)

    predictor = PhishingPredictor()

    records = []
    errors = 0

    print("Evaluating URLs:", len(df))

    for i, row in enumerate(
        df.itertuples(index=False),
        start=1
    ):

        try:

            result = predictor.predict(row.url)

            records.append({
                "url": row.url,
                "domain_group": row.domain_group,
                "category": row.category,
                "candidate_label": 0,
                "label_verified": False,
                "predicted_label":
                    result["predicted_label"],
                "score":
                    result["positive_class_score"],
                "threshold":
                    result["threshold"]
            })

        except Exception:
            errors += 1

        if i % 100 == 0:
            print(f"Processed: {i}/{len(df)}")

    results = pd.DataFrame(records)

    if results.empty:
        raise RuntimeError("No successful predictions")

    results["flagged"] = (
        results["predicted_label"] == 1
    ).astype(int)

    total = len(results)

    flagged = int(results["flagged"].sum())

    unflagged = total - flagged

    candidate_fpr = flagged / total

    category_summary = (
        results.groupby("category")
        .agg(
            total=("url", "count"),
            flagged=("flagged", "sum"),
            average_score=("score", "mean")
        )
        .reset_index()
    )

    category_summary["flag_rate_percent"] = (
        category_summary["flagged"]
        / category_summary["total"] * 100
    )

    domain_summary = (
        results.groupby("domain_group")
        .agg(
            total=("url", "count"),
            flagged=("flagged", "sum"),
            average_score=("score", "mean")
        )
        .reset_index()
    )

    domain_summary["flag_rate_percent"] = (
        domain_summary["flagged"]
        / domain_summary["total"] * 100
    )

    domain_summary = domain_summary.sort_values(
        "flag_rate_percent",
        ascending=False
    )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    results.to_csv(
        OUTPUT_DIR / "expanded_baseline_results.csv",
        index=False
    )

    category_summary.to_csv(
        OUTPUT_DIR / "expanded_category_summary.csv",
        index=False
    )

    domain_summary.to_csv(
        OUTPUT_DIR / "expanded_domain_summary.csv",
        index=False
    )

    print("\n===== BASELINE EVALUATION =====")

    print("Successful predictions:", total)
    print("Prediction errors:", errors)
    print("Flagged candidates:", flagged)
    print("Unflagged candidates:", unflagged)

    print(
        "Candidate false positive rate:",
        f"{candidate_fpr * 100:.2f}%"
    )

    print(
        "Average positive class score:",
        round(results["score"].mean(), 4)
    )

    print("\n===== CATEGORY SUMMARY =====")

    print(
        category_summary.round(4)
        .to_string(index=False)
    )

    print("\n===== DOMAIN SUMMARY =====")

    print(
        domain_summary.round(4)
        .to_string(index=False)
    )

    print("\nReports saved to:", OUTPUT_DIR)


if __name__ == "__main__":
    main()
