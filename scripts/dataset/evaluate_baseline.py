
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.predict import PhishingPredictor


DATA_DIR = ROOT / "data/raw/modern"
OUTPUT_DIR = ROOT / "reports/v2"


def main():

    predictor = PhishingPredictor()

    datasets = [
        ("legitimate_candidates.csv", 0),
        ("phishing_candidates.csv", 1)
    ]

    results = []
    errors = []

    for filename, label in datasets:

        df = pd.read_csv(DATA_DIR / filename)

        print(f"\nEvaluating: {filename}")
        print("Total URLs:", len(df))

        for i, row in enumerate(
            df.itertuples(index=False), start=1
        ):

            try:
                prediction = predictor.predict(row.url)

                score = prediction[
                    "positive_class_score"
                ]

                predicted = prediction[
                    "predicted_label"
                ]

                results.append({
                    "url": row.url,
                    "source": row.source,
                    "candidate_label": label,
                    "predicted_label": predicted,
                    "score": score,
                    "threshold": prediction["threshold"],
                    "correct": int(predicted == label)
                })

            except Exception as error:
                errors.append({
                    "url": row.url,
                    "source": row.source,
                    "error": str(error)
                })

            if i % 500 == 0:
                print(f"Processed: {i}/{len(df)}")

    OUTPUT_DIR.mkdir(
        parents=True, exist_ok=True
    )

    report = pd.DataFrame(results)

    if errors:
        pd.DataFrame(errors).to_csv(
            OUTPUT_DIR / "baseline_errors.csv",
            index=False
        )

    if report.empty:
        print("No successful predictions.")
        return

    report.to_csv(
        OUTPUT_DIR / "baseline_modern_results.csv",
        index=False
    )

    print("\n===== BASELINE RESULTS =====")
    print("Successful predictions:", len(report))
    print("Failed predictions:", len(errors))

    benign = report[
        report["candidate_label"] == 0
    ]

    phishing = report[
        report["candidate_label"] == 1
    ]

    fp = (benign["predicted_label"] == 1).sum()
    tn = (benign["predicted_label"] == 0).sum()

    tp = (phishing["predicted_label"] == 1).sum()
    fn = (phishing["predicted_label"] == 0).sum()

    print("\nProvisional confusion matrix:")
    print("TN:", tn)
    print("FP:", fp)
    print("TP:", tp)
    print("FN:", fn)

    if len(benign):
        print(
            "Candidate false positive rate:",
            round(fp / len(benign) * 100, 2),
            "%"
        )

    if len(phishing):
        print(
            "Candidate false negative rate:",
            round(fn / len(phishing) * 100, 2),
            "%"
        )

    print("\nResults by source:")

    summary = report.groupby(
        ["source", "candidate_label"]
    ).agg(
        total=("score", "size"),
        average_score=("score", "mean"),
        suspicious_rate=("predicted_label", "mean")
    )

    summary["suspicious_rate"] *= 100

    print(summary.round(4).to_string())

    summary.to_csv(
        OUTPUT_DIR / "baseline_source_summary.csv"
    )

    print("\nReports saved in:", OUTPUT_DIR)


if __name__ == "__main__":
    main()
