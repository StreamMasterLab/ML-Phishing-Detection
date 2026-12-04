
import sys
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
import tldextract

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.feature_extraction_v2 import (
    extract_features,
    FEATURE_COLUMNS,
    FEATURE_VERSION
)

MODEL_DIR = ROOT / "models/v2"
DATA_DIR = ROOT / "data/processed/v2"
MODERN_DIR = ROOT / "data/raw/modern"
REPORT_DIR = ROOT / "reports/v2"


def load_model():

    metadata_path = (
        MODEL_DIR / "model_metadata.json"
    )

    with open(
        metadata_path,
        encoding="utf-8"
    ) as file:

        metadata = json.load(file)

    if metadata["feature_columns"] != FEATURE_COLUMNS:
        raise ValueError("Feature column mismatch")

    if metadata["feature_version"] != FEATURE_VERSION:
        raise ValueError("Feature version mismatch")

    if metadata["sklearn_version"] != sklearn.__version__:
        raise ValueError("Scikit-learn version mismatch")

    if metadata["tldextract_version"] != tldextract.__version__:
        raise ValueError("TLDExtract version mismatch")

    model = joblib.load(
        MODEL_DIR / "best_model.joblib"
    )

    if model.n_features_in_ != len(FEATURE_COLUMNS):
        raise ValueError("Feature count mismatch")

    threshold = float(
        metadata["candidate_threshold"]
    )

    return model, metadata, threshold


def get_scores(model, X):

    positive_index = list(
        model.classes_
    ).index(1)

    return model.predict_proba(X)[
        :, positive_index
    ]


def evaluate_test(model, threshold):

    print("\n===== HELD-OUT TEST EVALUATION =====")

    df = pd.read_csv(
        DATA_DIR / "test.csv"
    )

    X = df[FEATURE_COLUMNS]
    y = df["label"].astype(int)

    if not np.isfinite(
        X.to_numpy(dtype=float)
    ).all():
        raise ValueError("Invalid test features")

    scores = get_scores(model, X)

    predictions = (
        scores >= threshold
    ).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y,
        predictions,
        labels=[0, 1]
    ).ravel()

    metrics = {

        "test_rows": len(df),

        "threshold": threshold,

        "accuracy": float(
            accuracy_score(y, predictions)
        ),

        "precision": float(
            precision_score(
                y, predictions,
                zero_division=0
            )
        ),

        "recall": float(
            recall_score(
                y, predictions,
                zero_division=0
            )
        ),

        "f1": float(
            f1_score(
                y, predictions,
                zero_division=0
            )
        ),

        "roc_auc": float(
            roc_auc_score(y, scores)
        ),

        "average_precision": float(
            average_precision_score(y, scores)
        ),

        "specificity": float(
            tn / (tn + fp)
        ),

        "fpr": float(
            fp / (fp + tn)
        ),

        "fnr": float(
            fn / (fn + tp)
        ),

        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp)
    }

    print(
        json.dumps(metrics, indent=4)
    )

    with open(
        REPORT_DIR / "test_metrics.json",
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            metrics,
            file,
            indent=4
        )

    return metrics


def evaluate_candidates(
    model,
    threshold,
    filename
):

    path = MODERN_DIR / filename

    if not path.exists():

        print("\nFile not found:", filename)
        return None

    df = pd.read_csv(path)

    print(f"\n===== {filename} =====")

    records = []
    feature_rows = []
    errors = 0

    start = time.perf_counter()

    for row in df.to_dict("records"):

        try:

            features = extract_features(
                row["url"]
            )

            values = np.asarray(
                list(features.values()),
                dtype=float
            )

            if not np.isfinite(values).all():
                raise ValueError(
                    "Invalid feature values"
                )

            feature_rows.append(features)

            records.append(row)

        except Exception:

            errors += 1

    if not records:

        print("No valid records.")
        return None

    X = pd.DataFrame(
        feature_rows,
        columns=FEATURE_COLUMNS
    )

    scores = get_scores(model, X)

    predictions = (
        scores >= threshold
    ).astype(int)

    result = pd.DataFrame(records)

    result["v2_score"] = scores

    result["v2_prediction"] = predictions

    result["threshold"] = threshold

    flagged = int(predictions.sum())

    summary = {

        "dataset": filename,

        "total_rows": len(df),

        "evaluated": len(result),

        "errors": errors,

        "flagged": flagged,

        "not_flagged": len(result) - flagged,

        "flag_rate": float(
            predictions.mean()
        ),

        "average_score": float(
            scores.mean()
        ),

        "elapsed_seconds": round(
            time.perf_counter() - start,
            2
        )
    }

    print(
        json.dumps(summary, indent=4)
    )

    output_name = (
        Path(filename).stem
        + "_v2_results.csv"
    )

    result.to_csv(
        REPORT_DIR / output_name,
        index=False
    )

    if "source" in result.columns:

        source_summary = (
            result.groupby("source")
            .agg(
                total=("v2_prediction", "size"),
                flagged=("v2_prediction", "sum"),
                flag_rate=("v2_prediction", "mean"),
                average_score=("v2_score", "mean")
            )
            .reset_index()
        )

        print("\nSource summary:")

        print(
            source_summary.round(4)
            .to_string(index=False)
        )

        source_summary.to_csv(
            REPORT_DIR / (
                Path(filename).stem
                + "_v2_source_summary.csv"
            ),
            index=False
        )

    return summary


def test_common_urls(model, threshold):

    print("\n===== COMMON URL TEST =====")

    urls = [

        "https://www.google.com/",

        "https://www.google.com/search?q=python123",

        "https://github.com/",

        "https://github.com/python/cpython/issues/123456",

        "https://sbi.co.in/",

        "https://www.wikipedia.org/",

        "https://www.microsoft.com/",

        "https://www.amazon.in/"
    ]

    rows = []

    for url in urls:

        start = time.perf_counter()

        features = extract_features(url)

        X = pd.DataFrame(
            [features],
            columns=FEATURE_COLUMNS
        )

        score = float(
            get_scores(model, X)[0]
        )

        elapsed = (
            time.perf_counter() - start
        ) * 1000

        flagged = score >= threshold

        decision = (
            "WARN" if flagged
            else "NOT FLAGGED"
        )

        print(
            f"\nURL: {url}"
            f"\nScore: {score:.6f}"
            f"\nThreshold: {threshold:.6f}"
            f"\nResult: {decision}"
            f"\nLatency: {elapsed:.2f} ms"
        )

        rows.append({

            "url": url,

            "score": score,

            "threshold": threshold,

            "flagged": flagged,

            "latency_ms": elapsed
        })

    pd.DataFrame(rows).to_csv(
        REPORT_DIR / "common_urls_v2.csv",
        index=False
    )


def main():

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    model, metadata, threshold = load_model()

    print("===== MODEL V2 EVALUATION =====")

    print("Model:", metadata["model_name"])

    print("Features:", len(FEATURE_COLUMNS))

    print("Threshold:", threshold)

    print(
        "Label mapping verified:",
        metadata["label_mapping_verified"]
    )

    evaluate_test(model, threshold)

    datasets = [

        "legitimate_candidates.csv",

        "legitimate_expanded.csv",

        "phishing_candidates.csv",

        "query_candidates.csv"
    ]

    summaries = []

    for filename in datasets:

        summary = evaluate_candidates(
            model,
            threshold,
            filename
        )

        if summary is not None:

            summaries.append(summary)

    if summaries:

        summary_df = pd.DataFrame(summaries)

        summary_df.to_csv(
            REPORT_DIR / "modern_v2_summary.csv",
            index=False
        )

        print("\n===== MODERN URL SUMMARY =====")

        print(
            summary_df.round(4)
            .to_string(index=False)
        )

    test_common_urls(model, threshold)

    print("\nModel V2 evaluation completed.")

    print("Reports saved in:", REPORT_DIR)


if __name__ == "__main__":
    main()
