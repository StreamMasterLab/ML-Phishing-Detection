
import json
import joblib
import numpy as np
import pandas as pd
import sklearn

from pathlib import Path
from importlib.metadata import version

from src import feature_extraction as features_v1
from src import feature_extraction_v2 as features_v2


PROJECT_ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = PROJECT_ROOT / "models"


class PhishingPredictor:

    def __init__(self, model_path=MODEL_PATH):

        self.model_path = Path(model_path)

        with open(
            self.model_path / "model_metadata.json",
            encoding="utf-8"
        ) as file:

            self.metadata = json.load(file)

        self.model_version = str(
            self.metadata.get(
                "model_version",
                self.metadata.get("feature_version", "1.0")
            )
        )

        self.feature_version = str(
            self.metadata.get("feature_version", "1.0")
        )

        self.configure_features()

        self.validate_environment()

        self.model = joblib.load(
            self.model_path / "best_model.joblib"
        )

        self.threshold = float(
            self.metadata["candidate_threshold"]
        )

        if not np.isfinite(self.threshold):
            raise ValueError("Invalid threshold")

        if not 0 <= self.threshold <= 1:
            raise ValueError("Threshold outside valid range")

        if set(self.model.classes_) != {0, 1}:
            raise ValueError("Unexpected model classes")

        self.class_index = list(
            self.model.classes_
        ).index(1)

        self.model_name = self.metadata["model_name"]

        self.label_mapping_verified = self.metadata.get(
            "label_mapping_verified",
            False
        )

        self.validate_model()

    # ==========================================
    # FEATURE VERSION SELECTION
    # ==========================================

    def configure_features(self):

        if self.feature_version == "1.0":

            self.feature_columns = list(
                features_v1.FEATURE_COLUMNS
            )

            self.extract_features = (
                features_v1.extract_features
            )

        elif self.feature_version == "2.0":

            self.feature_columns = list(
                features_v2.FEATURE_COLUMNS
            )

            self.extract_features = (
                features_v2.extract_features
            )

        else:

            raise RuntimeError(
                f"Unsupported feature version: "
                f"{self.feature_version}"
            )

    # ==========================================
    # ENVIRONMENT VALIDATION
    # ==========================================

    def validate_environment(self):

        expected_version = self.metadata[
            "sklearn_version"
        ]

        if sklearn.__version__ != expected_version:

            raise RuntimeError(
                f"Scikit-learn version mismatch. "
                f"Expected {expected_version}, "
                f"found {sklearn.__version__}"
            )

        if (
            self.metadata["feature_columns"]
            != self.feature_columns
        ):

            raise RuntimeError(
                "Feature column mismatch"
            )

        expected_count = self.metadata.get(
            "feature_count",
            len(self.feature_columns)
        )

        if expected_count != len(
            self.feature_columns
        ):

            raise RuntimeError(
                "Metadata feature count mismatch"
            )

        expected_tldextract = self.metadata.get(
            "tldextract_version"
        )

        if expected_tldextract:

            if (
                version("tldextract")
                != expected_tldextract
            ):

                raise RuntimeError(
                    "Tldextract version mismatch"
                )

    # ==========================================
    # MODEL VALIDATION
    # ==========================================

    def validate_model(self):

        if (
            self.model.n_features_in_
            != len(self.feature_columns)
        ):

            raise ValueError(
                "Model feature count mismatch"
            )

        if hasattr(
            self.model,
            "feature_names_in_"
        ):

            if (
                list(self.model.feature_names_in_)
                != self.feature_columns
            ):

                raise ValueError(
                    "Model feature order mismatch"
                )

    # ==========================================
    # FEATURE DATAFRAME
    # ==========================================

    def build_feature_dataframe(self, url):

        features = self.extract_features(url)

        if set(features) != set(
            self.feature_columns
        ):

            raise ValueError(
                "Extracted feature mismatch"
            )

        feature_df = pd.DataFrame(
            [features],
            columns=self.feature_columns
        )

        if not np.isfinite(
            feature_df.to_numpy(dtype=float)
        ).all():

            raise ValueError(
                "Non-finite feature values"
            )

        return features, feature_df

    # ==========================================
    # URL PREDICTION
    # ==========================================

    def predict(self, url):

        features, feature_df = (
            self.build_feature_dataframe(url)
        )

        probabilities = self.model.predict_proba(
            feature_df
        )[0]

        score = float(
            probabilities[self.class_index]
        )

        if not np.isfinite(score):
            raise ValueError("Invalid model score")

        if not 0 <= score <= 1:
            raise ValueError("Score outside valid range")

        predicted_label = int(
            score >= self.threshold
        )

        return {

            "model_name": self.model_name,

            "model_version": self.model_version,

            "feature_version": self.feature_version,

            "feature_count": len(
                self.feature_columns
            ),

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
