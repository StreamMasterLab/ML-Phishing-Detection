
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.feature_extraction_v2 import (
    FEATURE_COLUMNS,
    FEATURE_VERSION
)

DATA_DIR = ROOT / "data/processed/v2"
MODEL_DIR = ROOT / "models/v2"
REPORT_DIR = ROOT / "reports/v2"

RANDOM_STATE = 42
TARGET_FPR = 0.01


def load_split(name):

    df = pd.read_csv(
        DATA_DIR / f"{name}.csv"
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
            f"Invalid labels in {name}"
        )

    return X, y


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


def get_scores(model, X):

    positive_index = list(
        model.classes_
    ).index(1)

    return model.predict_proba(X)[
        :, positive_index
    ]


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
            np.nextafter(scores.max(), np.inf)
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

        "fpr": float(fp / (fp + tn)),
        "fnr": float(fn / (fn + tp)),

        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp)
    }


def main():

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("===== MODEL V2 TRAINING =====")

    print("Features:", len(FEATURE_COLUMNS))

    X_train, y_train = load_split("train")

    X_val, y_val = load_split("validation")

    print("Training shape:", X_train.shape)
    print("Validation shape:", X_val.shape)

    models = get_models()

    results = []
    best_model = None
    best_result = None
    best_key = None

    for name, model in models.items():

        print(f"\nTraining: {name}")

        start = time.perf_counter()

        model.fit(X_train, y_train)

        training_time = (
            time.perf_counter() - start
        )

        scores = get_scores(
            model, X_val
        )

        threshold = select_threshold(
            y_val, scores
        )

        metrics = evaluate(
            y_val,
            scores,
            threshold
        )

        result = {
            "model": name,
            **metrics,
            "training_seconds":
                round(training_time, 2)
        }

        results.append(result)

        print(
            json.dumps(result, indent=4)
        )

        key = (
            metrics["recall"],
            metrics["average_precision"],
            -metrics["fpr"]
        )

        if best_key is None or key > best_key:

            best_key = key
            best_model = model
            best_result = result

    comparison = pd.DataFrame(results)

    comparison = comparison.sort_values(
        ["recall", "average_precision"],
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

    model_path = MODEL_DIR / "best_model.joblib"

    joblib.dump(
        best_model,
        model_path
    )

    metadata = {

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
            best_result["fpr"] <= TARGET_FPR,

        "sklearn_version": sklearn.__version__,

        "tldextract_version":
            tldextract.__version__,

        "training_rows": len(X_train),

        "validation_rows": len(X_val),

        "validation_metrics": best_result,

        "test_evaluated": False,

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

    print("\n===== BEST MODEL =====")

    print("Model:", best_result["model"])

    print(
        "Threshold:",
        best_result["threshold"]
    )

    print(
        "Validation recall:",
        best_result["recall"]
    )

    print(
        "Validation FPR:",
        best_result["fpr"]
    )

    print("\nModel saved:", model_path)

    print("Metadata saved:", metadata_path)

    print("\nModel V2 training completed.")


if __name__ == "__main__":
    main()
