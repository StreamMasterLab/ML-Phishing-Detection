
import shap
import numpy as np
import pandas as pd

from src import feature_extraction as features_v1
from src import feature_extraction_v2 as features_v2

# ==========================================
# FEATURE DESCRIPTIONS
# ==========================================

FEATURE_DESCRIPTIONS = {

    # Original V1 features

    "url_len": "Total URL length",

    "dom_len": "Hostname length",

    "is_ip": "IP address usage",

    "tld_len": "Domain suffix length",

    "subdom_cnt": "Number of subdomains",

    "letter_cnt": "Number of letters",

    "digit_cnt": "Number of digits",

    "special_cnt": "Number of special characters",

    "eq_cnt": "Number of equal signs",

    "qm_cnt": "Number of question marks",

    "amp_cnt": "Number of ampersands",

    "dot_cnt": "Number of dots",

    "dash_cnt": "Number of hyphens",

    "under_cnt": "Number of underscores",

    "letter_ratio": "Letter proportion",

    "digit_ratio": "Digit proportion",

    "spec_ratio": "Special character proportion",

    "is_https": "HTTPS usage",

    "slash_cnt": "Number of forward slashes",

    "entropy": "URL character randomness",

    "path_len": "URL path length",

    "query_len": "Query string length",

    # Additional V2 features

    "hostname_entropy":
        "Hostname character randomness",

    "hostname_digit_cnt":
        "Number of digits in hostname",

    "hostname_digit_ratio":
        "Digit proportion in hostname",

    "registered_domain_len":
        "Registered domain length",

    "hostname_dash_cnt":
        "Number of hyphens in hostname",

    "path_depth":
        "Number of URL path segments",

    "path_entropy":
        "URL path character randomness",

    "path_digit_ratio":
        "Digit proportion in URL path",

    "numeric_path_segments":
        "Number of entirely numeric path segments",

    "query_param_cnt":
        "Number of query parameters",

    "query_entropy":
        "Query string character randomness",

    "query_digit_ratio":
        "Digit proportion in query string",

    "encoded_char_cnt":
        "Number of percent-encoded characters",

    "has_punycode":
        "Punycode hostname usage",

    "has_userinfo":
        "User information present in URL"
}

# ==========================================
# URL EXPLAINER
# ==========================================

class URLExplainer:

    def __init__(self, model, feature_columns=None):

        self.model = model

        if set(model.classes_) != {0, 1}:

            raise ValueError(
                "Unexpected model classes"
            )

        self.class_index = list(
            model.classes_
        ).index(1)

        self.configure_features(
            feature_columns
        )

        if (
            self.model.n_features_in_
            != len(self.feature_columns)
        ):

            raise ValueError(
                "SHAP feature count mismatch"
            )

        if hasattr(
            model,
            "feature_names_in_"
        ):

            if (
                list(model.feature_names_in_)
                != self.feature_columns
            ):

                raise ValueError(
                    "SHAP feature order mismatch"
                )

        self.explainer = shap.TreeExplainer(
            model
        )

    # ==========================================
    # FEATURE CONFIGURATION
    # ==========================================

    def configure_features(
        self,
        feature_columns
    ):

        if feature_columns is None:

            if hasattr(
                self.model,
                "feature_names_in_"
            ):

                feature_columns = list(
                    self.model.feature_names_in_
                )

            elif (
                self.model.n_features_in_
                == len(features_v1.FEATURE_COLUMNS)
            ):

                feature_columns = list(
                    features_v1.FEATURE_COLUMNS
                )

            elif (
                self.model.n_features_in_
                == len(features_v2.FEATURE_COLUMNS)
            ):

                feature_columns = list(
                    features_v2.FEATURE_COLUMNS
                )

            else:

                raise ValueError(
                    "Unable to identify model features"
                )

        self.feature_columns = list(
            feature_columns
        )

        if (
            self.feature_columns
            == list(features_v1.FEATURE_COLUMNS)
        ):

            self.feature_version = "1.0"

            self.extract_features = (
                features_v1.extract_features
            )

        elif (
            self.feature_columns
            == list(features_v2.FEATURE_COLUMNS)
        ):

            self.feature_version = "2.0"

            self.extract_features = (
                features_v2.extract_features
            )

        else:

            raise ValueError(
                "Unsupported SHAP feature configuration"
            )

    # ==========================================
    # SHAP VALUE CALCULATION
    # ==========================================

    def get_shap_values(self, feature_df):

        feature_df = feature_df[
            self.feature_columns
        ]

        raw_values = self.explainer.shap_values(
            feature_df
        )

        # Compatibility with older SHAP versions.

        if isinstance(raw_values, list):

            values = raw_values[
                self.class_index
            ]

        else:

            raw_values = np.asarray(raw_values)

            # Compatibility with newer SHAP versions.

            if raw_values.ndim == 3:

                values = raw_values[
                    :, :, self.class_index
                ]

            else:

                raise ValueError(
                    "Unexpected SHAP output shape"
                )

        values = np.asarray(values)

        expected_shape = (

            len(feature_df),

            len(self.feature_columns)
        )

        if values.shape != expected_shape:

            raise ValueError(
                "SHAP contribution shape mismatch"
            )

        expected = np.asarray(
            self.explainer.expected_value
        ).reshape(-1)

        base_value = float(
            expected[self.class_index]
        )

        if not np.isfinite(values).all():

            raise ValueError(
                "Invalid SHAP contribution values"
            )

        if not np.isfinite(base_value):

            raise ValueError(
                "Invalid SHAP base value"
            )

        return values, base_value

    # ==========================================
    # EXPLAIN URL PREDICTION
    # ==========================================

    def explain_url(self, url, top_n=5):

        if not isinstance(top_n, int) or top_n < 1:

            raise ValueError(
                "top_n must be a positive integer"
            )

        features = self.extract_features(url)

        feature_df = pd.DataFrame(

            [features],

            columns=self.feature_columns
        )

        if not np.isfinite(
            feature_df.to_numpy(dtype=float)
        ).all():

            raise ValueError(
                "Invalid explanation features"
            )

        score = float(

            self.model.predict_proba(
                feature_df
            )[0, self.class_index]
        )

        shap_values, base_value = (
            self.get_shap_values(feature_df)
        )

        contributions = shap_values[0]

        reasons = []

        for feature, contribution in zip(

            self.feature_columns,

            contributions
        ):

            reasons.append({

                "feature": feature,

                "description":
                    FEATURE_DESCRIPTIONS.get(
                        feature,
                        feature
                    ),

                "value": float(
                    features[feature]
                ),

                "contribution": float(
                    contribution
                ),

                "direction": (

                    "increases_class_1_score"

                    if contribution > 0

                    else "decreases_class_1_score"

                    if contribution < 0

                    else "neutral"
                )
            })

        reasons.sort(

            key=lambda x: abs(
                x["contribution"]
            ),

            reverse=True
        )

        positive_reasons = [

            reason for reason in reasons

            if reason["contribution"] > 0
        ]

        negative_reasons = [

            reason for reason in reasons

            if reason["contribution"] < 0
        ]

        reconstructed_score = float(

            base_value + contributions.sum()
        )

        additivity_error = abs(

            score - reconstructed_score
        )

        return {

            "feature_version":
                self.feature_version,

            "feature_count":
                len(self.feature_columns),

            "positive_class_score": score,

            "base_value": base_value,

            "reconstructed_score":
                reconstructed_score,

            "additivity_error":
                additivity_error,

            "top_contributions":
                reasons[:top_n],

            "positive_reasons":
                positive_reasons[:top_n],

            "negative_reasons":
                negative_reasons[:top_n]
        }