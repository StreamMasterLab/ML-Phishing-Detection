
import sys
import json
import time
from pathlib import Path
from datetime import datetime, timezone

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

from src.feature_extraction import (
    normalize_url,
    get_domain_group
)

from src.feature_extraction_v2 import (
    extract_features,
    FEATURE_COLUMNS,
    FEATURE_VERSION
)


# ==================================================
# CONFIGURATION
# ==================================================

DATA_DIR = ROOT / "data/processed/v2_1"

MODERN_DIR = ROOT / "data/raw/modern"

REPORT_DIR = ROOT / "reports/v2_1"

MODEL_DIRECTORIES = {

    "V2": ROOT / "models/v2",

    "V2.1": ROOT / "models/v2_1"
}


# ==================================================
# MODEL LOADING
# ==================================================

def load_model(version):

    directory = MODEL_DIRECTORIES[version]

    metadata_path = (
        directory / "model_metadata.json"
    )

    with open(
        metadata_path,
        encoding="utf-8"
    ) as file:

        metadata = json.load(file)

    if metadata["feature_columns"] != FEATURE_COLUMNS:

        raise ValueError(
            f"{version}: feature column mismatch"
        )

    if metadata["feature_version"] != FEATURE_VERSION:

        raise ValueError(
            f"{version}: feature version mismatch"
        )

    if metadata["sklearn_version"] != sklearn.__version__:

        raise ValueError(
            f"{version}: sklearn version mismatch"
        )

    if (
        metadata["tldextract_version"]
        != tldextract.__version__
    ):

        raise ValueError(
            f"{version}: tldextract version mismatch"
        )

    model = joblib.load(
        directory / "best_model.joblib"
    )

    if model.n_features_in_ != len(FEATURE_COLUMNS):

        raise ValueError(
            f"{version}: feature count mismatch"
        )

    if set(model.classes_) != {0, 1}:

        raise ValueError(
            f"{version}: invalid model classes"
        )

    threshold = float(
        metadata["candidate_threshold"]
    )

    if not np.isfinite(threshold):

        raise ValueError(
            f"{version}: invalid threshold"
        )

    print(f"\nLoaded model: {version}")

    print("Algorithm:", metadata["model_name"])

    print("Threshold:", threshold)

    return model, metadata


# ==================================================
# FEATURE EXTRACTION
# ==================================================

def build_features(urls):

    records = []

    for url in urls:

        features = extract_features(url)

        records.append(features)

    X = pd.DataFrame(
        records,
        columns=FEATURE_COLUMNS
    )

    validate_features(X)

    return X


def validate_features(X):

    if list(X.columns) != FEATURE_COLUMNS:

        raise ValueError(
            "Feature order mismatch"
        )

    if not np.isfinite(
        X.to_numpy(dtype=float)
    ).all():

        raise ValueError(
            "Invalid feature values"
        )


# ==================================================
# PREDICTION
# ==================================================

def predict_scores(model, X):

    positive_index = list(
        model.classes_
    ).index(1)

    start = time.perf_counter()

    scores = model.predict_proba(X)[
        :, positive_index
    ]

    elapsed = (
        time.perf_counter() - start
    )

    return scores, elapsed


# ==================================================
# CLASSIFICATION METRICS
# ==================================================

def calculate_metrics(
    labels,
    scores,
    threshold
):

    predictions = (
        scores >= threshold
    ).astype(int)

    tn, fp, fn, tp = confusion_matrix(

        labels,
        predictions,
        labels=[0, 1]

    ).ravel()

    result = {

        "rows": len(labels),

        "threshold": float(threshold),

        "accuracy": float(
            accuracy_score(
                labels,
                predictions
            )
        ),

        "precision": float(
            precision_score(
                labels,
                predictions,
                zero_division=0
            )
        ),

        "recall": float(
            recall_score(
                labels,
                predictions,
                zero_division=0
            )
        ),

        "f1": float(
            f1_score(
                labels,
                predictions,
                zero_division=0
            )
        ),

        "roc_auc": float(
            roc_auc_score(labels, scores)
        ),

        "average_precision": float(
            average_precision_score(
                labels,
                scores
            )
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

    return result, predictions


# ==================================================
# DATASET LEAKAGE CHECK
# ==================================================

def check_holdout_leakage(
    holdout,
    training
):

    url_overlap = (

        set(holdout["url"])

        & set(training["url"])
    )

    domain_overlap = (

        set(holdout["domain_group"])

        & set(training["domain_group"])
    )

    if url_overlap or domain_overlap:

        raise RuntimeError(
            "Training and evaluation leakage detected"
        )

    print("URL overlap: 0")

    print("Domain overlap: 0")


# ==================================================
# TEST AND MODERN HOLDOUT EVALUATION
# ==================================================

def evaluate_dataset(
    dataset_name,
    df,
    models
):

    print(
        f"\n===== {dataset_name.upper()} ====="
    )

    X = df[FEATURE_COLUMNS].copy()

    validate_features(X)

    labels = df["label"].astype(int)

    if set(labels.unique()) != {0, 1}:

        raise ValueError(
            "Evaluation requires both classes"
        )

    output = df[
        ["url", "domain_group", "label"]
    ].copy()

    results = []

    for version, (model, metadata) in models.items():

        threshold = metadata[
            "candidate_threshold"
        ]

        scores, elapsed = predict_scores(
            model,
            X
        )

        metrics, predictions = (
            calculate_metrics(
                labels,
                scores,
                threshold
            )
        )

        metrics["model_version"] = version

        metrics["dataset"] = dataset_name

        metrics["prediction_seconds"] = elapsed

        metrics["batch_ms_per_url"] = (
            elapsed * 1000 / len(df)
        )

        results.append(metrics)

        prefix = version.lower().replace(
            ".", "_"
        )

        output[f"{prefix}_score"] = scores

        output[f"{prefix}_prediction"] = (
            predictions
        )

        print(f"\nModel: {version}")

        print(
            json.dumps(
                metrics,
                indent=4
            )
        )

    output.to_csv(

        REPORT_DIR
        / f"{dataset_name}_comparison.csv",

        index=False
    )

    return results


# ==================================================
# SYNTHETIC QUERY ROBUSTNESS
# ==================================================

def evaluate_query_candidates(
    models,
    training
):

    print(
        "\n===== SYNTHETIC QUERY EVALUATION ====="
    )

    df = pd.read_csv(

        MODERN_DIR / "query_candidates.csv"
    )

    df["url"] = df["url"].map(
        normalize_url
    )

    df["domain_group"] = df["url"].map(
        get_domain_group
    )

    df = df.drop_duplicates(
        subset=["url"]
    ).copy()

    training_urls = set(
        training["url"]
    )

    training_domains = set(
        training["domain_group"]
    )

    df["training_url_overlap"] = (
        df["url"].isin(training_urls)
    )

    df["training_domain_overlap"] = (
        df["domain_group"].isin(
            training_domains
        )
    )

    print("Total synthetic URLs:", len(df))

    print(
        "Training URL overlap:",
        df["training_url_overlap"].sum()
    )

    print(
        "Training domain overlap:",
        df["training_domain_overlap"].sum()
    )

    X = build_features(df["url"])

    summaries = []

    for version, (model, metadata) in models.items():

        scores, elapsed = predict_scores(
            model,
            X
        )

        threshold = metadata[
            "candidate_threshold"
        ]

        predictions = (
            scores >= threshold
        ).astype(int)

        prefix = version.lower().replace(
            ".", "_"
        )

        df[f"{prefix}_score"] = scores

        df[f"{prefix}_flagged"] = predictions

        subsets = {

            "all_regression_urls": df,

            "domain_disjoint": df[
                ~df["training_url_overlap"]
                & ~df["training_domain_overlap"]
            ]
        }

        for name, subset in subsets.items():

            if subset.empty:

                print(
                    f"{version}: "
                    f"No eligible URLs for {name}"
                )

                continue

            flagged = int(

                subset[
                    f"{prefix}_flagged"
                ].sum()
            )

            result = {

                "model_version": version,

                "subset": name,

                "rows": len(subset),

                "flagged": flagged,

                "not_flagged":
                    len(subset) - flagged,

                "flag_rate":
                    flagged / len(subset),

                "average_score": float(

                    subset[
                        f"{prefix}_score"
                    ].mean()
                )
            }

            summaries.append(result)

            print(
                json.dumps(
                    result,
                    indent=4
                )
            )

    df.to_csv(

        REPORT_DIR / "query_comparison.csv",

        index=False
    )

    summary = pd.DataFrame(summaries)

    summary.to_csv(

        REPORT_DIR / "query_summary.csv",

        index=False
    )

    source_summary = df.groupby(

        "source"

    ).agg(

        rows=("url", "size"),

        v2_flagged=("v2_flagged", "sum"),

        v2_1_flagged=("v2_1_flagged", "sum")

    ).reset_index()

    source_summary["v2_flag_rate"] = (

        source_summary["v2_flagged"]
        / source_summary["rows"]
    )

    source_summary["v2_1_flag_rate"] = (

        source_summary["v2_1_flagged"]
        / source_summary["rows"]
    )

    source_summary.to_csv(

        REPORT_DIR / "query_source_summary.csv",

        index=False
    )

    print("\nSynthetic source comparison:")

    print(
        source_summary.to_string(index=False)
    )


# ==================================================
# COMMON URL REGRESSION TEST
# ==================================================

def evaluate_common_urls(
    models,
    training
):

    print(
        "\n===== COMMON URL REGRESSION TEST ====="
    )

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

    training_urls = set(
        training["url"]
    )

    training_domains = set(
        training["domain_group"]
    )

    records = []

    for url in urls:

        normalized = normalize_url(url)

        row = {

            "url": normalized,

            "training_url_overlap":
                normalized in training_urls,

            "training_domain_overlap":
                get_domain_group(normalized)
                in training_domains
        }

        for version, (model, metadata) in models.items():

            start = time.perf_counter()

            X = build_features([normalized])

            scores, _ = predict_scores(
                model,
                X
            )

            elapsed_ms = (

                time.perf_counter() - start

            ) * 1000

            score = float(scores[0])

            threshold = metadata[
                "candidate_threshold"
            ]

            prefix = version.lower().replace(
                ".", "_"
            )

            row[f"{prefix}_score"] = score

            row[f"{prefix}_flagged"] = (
                score >= threshold
            )

            row[f"{prefix}_latency_ms"] = (
                elapsed_ms
            )

        records.append(row)

    result = pd.DataFrame(records)

    result.to_csv(

        REPORT_DIR / "common_urls_comparison.csv",

        index=False
    )

    print(

        result[[

            "url",

            "v2_score",

            "v2_flagged",

            "v2_1_score",

            "v2_1_flagged",

            "v2_1_latency_ms"

        ]].round(4).to_string(index=False)
    )


# ==================================================
# UPDATE EVALUATION STATUS
# ==================================================

def update_metadata(results):

    metadata_path = (

        MODEL_DIRECTORIES["V2.1"]

        / "model_metadata.json"
    )

    with open(
        metadata_path,
        encoding="utf-8"
    ) as file:

        metadata = json.load(file)

    for result in results:

        if result["model_version"] != "V2.1":

            continue

        if result["dataset"] == "test":

            metadata["test_evaluated"] = True

            metadata["test_metrics"] = result

        elif result["dataset"] == "modern_holdout":

            metadata[
                "modern_holdout_evaluated"
            ] = True

            metadata[
                "modern_holdout_metrics"
            ] = result

    metadata["evaluated_at"] = datetime.now(

        timezone.utc

    ).isoformat()

    metadata["automatic_blocking_enabled"] = False

    metadata["blocking_threshold"] = None

    temporary = metadata_path.with_suffix(".tmp")

    with open(

        temporary,
        "w",
        encoding="utf-8"

    ) as file:

        json.dump(
            metadata,
            file,
            indent=4
        )

    temporary.replace(metadata_path)


# ==================================================
# MAIN EVALUATION PIPELINE
# ==================================================

def main():

    REPORT_DIR.mkdir(

        parents=True,

        exist_ok=True
    )

    print("===== MODEL V2.1 EVALUATION =====")

    models = {

        version: load_model(version)

        for version in MODEL_DIRECTORIES
    }

    training = pd.read_csv(

        DATA_DIR / "train.csv",

        usecols=["url", "domain_group"]
    )

    test = pd.read_csv(

        DATA_DIR / "test.csv"
    )

    holdout = pd.read_csv(

        DATA_DIR / "modern_holdout.csv"
    )

    print("\n===== TEST LEAKAGE CHECK =====")

    check_holdout_leakage(
        test,
        training
    )

    print("\n===== MODERN HOLDOUT LEAKAGE CHECK =====")

    check_holdout_leakage(
        holdout,
        training
    )

    results = []

    results.extend(

        evaluate_dataset(
            "test",
            test,
            models
        )
    )

    results.extend(

        evaluate_dataset(
            "modern_holdout",
            holdout,
            models
        )
    )

    evaluate_query_candidates(
        models,
        training
    )

    evaluate_common_urls(
        models,
        training
    )

    summary = pd.DataFrame(results)

    summary.to_csv(

        REPORT_DIR / "evaluation_summary.csv",

        index=False
    )

    print("\n===== FINAL MODEL COMPARISON =====")

    print(

        summary[[

            "dataset",

            "model_version",

            "rows",

            "accuracy",

            "precision",

            "recall",

            "f1",

            "fpr",

            "fnr",

            "fp",

            "fn",

            "tp"

        ]].round(4).to_string(index=False)
    )

    update_metadata(results)

    print("\nMetadata evaluation status updated.")

    print("\nReports saved:", REPORT_DIR)

    print("\nModel V2.1 evaluation completed.")


if __name__ == "__main__":

    main()
