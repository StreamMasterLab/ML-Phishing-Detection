import json
import joblib
import pandas as pd
import sklearn

from pathlib import Path
from importlib.metadata import version

from src.feature_extraction import (
    extract_features,
    FEATURE_COLUMNS
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = PROJECT_ROOT / "models"

class PhishingPredictor:

    def __init__(self, model_path=MODEL_PATH):

        model_path = Path(model_path)

        with open(
            model_path / "model_metadata.json",
            encoding="utf-8"
        ) as file:

            self.metadata = json.load(file)

        self.validate_environment()

        self.model = joblib.load(
            model_path / "best_model.joblib"
        )

        self.threshold = float(
            self.metadata["candidate_threshold"]
        )

        if not 0 <= self.threshold <= 1:
            raise ValueError("Invalid threshold")

        self.class_index = list(
            self.model.classes_
        ).index(1)

        self.model_name = self.metadata["model_name"]

        self.label_mapping_verified = self.metadata.get(
            "label_mapping_verified",
            False
        )

        if self.model.n_features_in_ != len(FEATURE_COLUMNS):
            raise ValueError("Feature count mismatch")

    def validate_environment(self):

        expected_version = self.metadata["sklearn_version"]

        if sklearn.__version__ != expected_version:

            raise RuntimeError(
                f"Scikit-learn version mismatch. "
                f"Expected {expected_version}, "
                f"found {sklearn.__version__}"
            )

        if self.metadata["feature_columns"] != FEATURE_COLUMNS:

            raise RuntimeError(
                "Feature column mismatch"
            )

        expected_tldextract = self.metadata.get(
            "tldextract_version"
        )

        if expected_tldextract:

            if version("tldextract") != expected_tldextract:

                raise RuntimeError(
                    "Tldextract version mismatch"
                )

    def predict(self, url):

        features = extract_features(url)

        feature_df = pd.DataFrame(
            [features],
            columns=FEATURE_COLUMNS
        )

        probabilities = self.model.predict_proba(
            feature_df
        )[0]

        score = float(
            probabilities[self.class_index]
        )

        predicted_label = int(
            score >= self.threshold
        )

        return {

            "model_name": self.model_name,

            "positive_class_score": score,

            "threshold": self.threshold,

            "predicted_label": predicted_label,

            "suspicious_prediction": bool(
                predicted_label
            ),

            "label_mapping_verified":
                self.label_mapping_verified,

            "features": features
        }