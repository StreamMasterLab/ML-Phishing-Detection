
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

from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression

from sklearn.ensemble import (
    RandomForestClassifier,
    ExtraTreesClassifier
)

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    roc_curve
)


# ==================================================
# PROJECT CONFIGURATION
# ==================================================

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.feature_extraction_v2 import (
    FEATURE_COLUMNS,
    FEATURE_VERSION
)

DATA_DIR = ROOT / "data/processed/v2_1"
MODEL_DIR = ROOT / "models/v2_1"
REPORT_DIR = ROOT / "reports/v2_1"

MODEL_VERSION = "2.1"

RANDOM_STATE = 42
TARGET_FPR = 0.01


# ==================================================
# DATASET LOADING
# ==================================================

def load_split(name):

    path = DATA_DIR / f"{name}.csv"

    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {path}"
        )

    df = pd.read_csv(path)

    required_columns = [
        *FEATURE_COLUMNS,
        "label"
    ]

    missing_columns = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing columns in {name}: "
            f"{missing_columns}"
        )

    if not df["label"].isin([0, 1]).all():
        raise ValueError(
            f"Invalid labels in {name}"
        )

    X = df[FEATURE_COLUMNS].copy()
    y = df["label"].astype(int)

    if not np.isfinite(
        X.to_numpy(dtype=float)
    ).all():

        raise ValueError(
            f"Invalid features in {name}"
        )

    if set(y.unique()) != {0, 1}:

        raise ValueError(
            f"Both classes required in {name}"
        )

    return X, y


# ==================================================
# MODEL CONFIGURATION
# ==================================================

def get_models():

    return {

        "LogisticRegression": Pipeline([

            ("scaler", StandardScaler()),

            ("classifier", LogisticRegression(
                max_iter=2000,
                class_weight="balanced",
                random_state=RANDOM_STATE
            ))
        ]),

        "RandomForest": RandomForestClassifier(

            n_estimators=200,
            max_depth=25,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=RANDOM_STATE,
            n_jobs=-1
        ),

        "ExtraTrees": ExtraTreesClassifier(

            n_estimators=200,
            max_depth=25,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=RANDOM_STATE,
            n_jobs=-1
        )
    }


# ==================================================
# POSITIVE CLASS SCORE
# ==================================================

def get_scores(model, X):

    positive_index = list(
        model.classes_
    ).index(1)

    return model.predict_proba(X)[
        :, positive_index
    ]


# ==================================================
# THRESHOLD OPTIMIZATION
# ==================================================

def select_threshold(y, scores):

    fpr, tpr, thresholds = roc_curve(
        y,
        scores,
        drop_intermediate=False
    )

    valid = np.flatnonzero(

        (fpr <= TARGET_FPR)
        & np.isfinite(thresholds)
    )

    if len(valid) == 0:

        return float(
            np.nextafter(
                scores.max(),
                np.inf
            )
        )

    best = max(

        valid,

        key=lambda i: (
            tpr[i],
            -fpr[i],
            thresholds[i]
        )
    )

    return float(thresholds[best])


# ==================================================
# MODEL EVALUATION
# ==================================================

def evaluate(y, scores, threshold):

    predictions = (
        scores >= threshold
    ).astype(int)

    tn, fp, fn, tp = confusion_matrix(

        y,
        predictions,
        labels=[0, 1]

    ).ravel()

    return {

        "threshold": float(threshold),

        "accuracy": float(
            accuracy_score(y, predictions)
        ),

        "precision": float(
            precision_score(
                y,
                predictions,
                zero_division=0
            )
        ),

        "recall": float(
            recall_score(
                y,
                predictions,
                zero_division=0
            )
        ),

        "f1": float(
            f1_score(
                y,
                predictions,
                zero_division=0
            )
        ),

        "roc_auc": float(
            roc_auc_score(y, scores)
        ),

        "average_precision": float(
            average_precision_score(
                y,
                scores
            )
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


# ==================================================
# MAIN TRAINING PIPELINE
# ==================================================

def main():

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("===== MODEL V2.1 TRAINING =====")

    print("Model version:", MODEL_VERSION)

    print("Feature version:", FEATURE_VERSION)

    print("Features:", len(FEATURE_COLUMNS))

    if len(FEATURE_COLUMNS) != 37:

        raise ValueError(
            "Expected 37 V2 features"
        )

    # Load augmented training and validation data.

    X_train, y_train = load_split("train")

    X_val, y_val = load_split("validation")

    print("\nTraining shape:", X_train.shape)

    print("Validation shape:", X_val.shape)

    print("\nTraining label distribution:")

    print(y_train.value_counts())

    print("\nValidation label distribution:")

    print(y_val.value_counts())

    # Determine the number of additional records.

    original_train = pd.read_csv(
        ROOT / "data/processed/v2/train.csv",
        usecols=["label"]
    )

    additional_training_rows = (
        len(X_train) - len(original_train)
    )

    if additional_training_rows <= 0:

        raise ValueError(
            "Augmented training records not found"
        )

    print(
        "\nAdditional training rows:",
        additional_training_rows
    )

    # Initialize classifiers.

    models = get_models()

    results = []

    best_model = None

    best_result = None

    best_key = None

    total_start = time.perf_counter()

    # Train each classifier.

    for name, model in models.items():

        print(f"\nTraining: {name}")

        start = time.perf_counter()

        model.fit(
            X_train,
            y_train
        )

        training_time = (
            time.perf_counter() - start
        )

        # Validation predictions.

        scores = get_scores(
            model,
            X_val
        )

        # Optimize threshold using validation only.

        threshold = select_threshold(
            y_val,
            scores
        )

        metrics = evaluate(
            y_val,
            scores,
            threshold
        )

        constraint_met = (
            metrics["fpr"] <= TARGET_FPR
        )

        result = {

            "model": name,

            **metrics,

            "validation_constraint_met":
                bool(constraint_met),

            "training_seconds":
                round(training_time, 2)
        }

        results.append(result)

        print(
            json.dumps(
                result,
                indent=4
            )
        )

        # Only consider models satisfying
        # the validation FPR constraint.

        if not constraint_met:

            print(
                f"{name} excluded: "
                "FPR constraint not satisfied."
            )

            continue

        # Model selection priority:
        # 1. Higher recall
        # 2. Higher average precision
        # 3. Lower false positive rate

        key = (

            metrics["recall"],

            metrics["average_precision"],

            -metrics["fpr"]
        )

        if best_key is None or key > best_key:

            best_key = key

            best_model = model

            best_result = result

    # Save model comparison report.

    comparison = pd.DataFrame(results)

    comparison = comparison.sort_values(

        [
            "validation_constraint_met",
            "recall",
            "average_precision"
        ],

        ascending=False
    )

    comparison.to_csv(

        REPORT_DIR / "model_comparison.csv",

        index=False
    )

    print("\n===== MODEL COMPARISON =====")

    print(

        comparison[[

            "model",
            "accuracy",
            "precision",
            "recall",
            "f1",
            "roc_auc",
            "average_precision",
            "fpr",
            "threshold",
            "training_seconds"

        ]].round(4).to_string(index=False)
    )

    if best_model is None:

        raise RuntimeError(
            "No model satisfied the "
            "validation FPR constraint."
        )

    # Save the selected model.

    model_path = (
        MODEL_DIR / "best_model.joblib"
    )

    joblib.dump(
        best_model,
        model_path
    )

    # Create model metadata.

    metadata = {

        "model_version": MODEL_VERSION,

        "model_name": best_result["model"],

        "feature_version": FEATURE_VERSION,

        "feature_columns": FEATURE_COLUMNS,

        "feature_count": len(FEATURE_COLUMNS),

        "classes": [
            int(c)
            for c in best_model.classes_
        ],

        "positive_class": 1,

        "label_mapping_verified": False,

        "label_mapping": None,

        "candidate_threshold":
            best_result["threshold"],

        "blocking_threshold": None,

        "automatic_blocking_enabled": False,

        "random_state": RANDOM_STATE,

        "selection_metric":
            "recall_under_validation_fpr_constraint",

        "target_validation_fpr": TARGET_FPR,

        "validation_constraint_met":
            bool(
                best_result["fpr"] <= TARGET_FPR
            ),

        "sklearn_version":
            sklearn.__version__,

        "tldextract_version":
            tldextract.__version__,

        "training_rows": len(X_train),

        "original_training_rows":
            len(original_train),

        "additional_training_rows":
            additional_training_rows,

        "additional_labels_independently_verified":
            False,

        "additional_label_quality":
            "source_supported",

        "validation_rows": len(X_val),

        "validation_metrics": best_result,

        "test_evaluated": False,

        "modern_holdout_evaluated": False,

        "trained_at": datetime.now(
            timezone.utc
        ).isoformat()
    }

    metadata_path = (
        MODEL_DIR / "model_metadata.json"
    )

    with open(

        metadata_path,
        "w",
        encoding="utf-8"

    ) as file:

        json.dump(
            metadata,
            file,
            indent=4
        )

    total_time = (
        time.perf_counter() - total_start
    )

    model_size_mb = (
        model_path.stat().st_size / 1_000_000
    )

    # Final training summary.

    print("\n===== BEST MODEL =====")

    print(
        "Model version:",
        MODEL_VERSION
    )

    print(
        "Model:",
        best_result["model"]
    )

    print(
        "Threshold:",
        best_result["threshold"]
    )

    print(
        "Validation accuracy:",
        best_result["accuracy"]
    )

    print(
        "Validation precision:",
        best_result["precision"]
    )

    print(
        "Validation recall:",
        best_result["recall"]
    )

    print(
        "Validation F1-score:",
        best_result["f1"]
    )

    print(
        "Validation FPR:",
        best_result["fpr"]
    )

    print(
        "FPR constraint satisfied:",
        best_result["validation_constraint_met"]
    )

    print(
        "Model size:",
        round(model_size_mb, 2),
        "MB"
    )

    print(
        "Total training time:",
        round(total_time, 2),
        "seconds"
    )

    print("\nModel saved:", model_path)

    print("Metadata saved:", metadata_path)

    print("Reports saved:", REPORT_DIR)

    print("\nModel V2.1 training completed.")


if __name__ == "__main__":

    main()
