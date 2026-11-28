import shap
import numpy as np
import pandas as pd

from src.feature_extraction import (
    extract_features,
    FEATURE_COLUMNS
)


FEATURE_DESCRIPTIONS = {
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
    "query_len": "Query string length"
}


class URLExplainer:

    def __init__(self, model):

        self.model = model

        self.class_index = list(
            model.classes_
        ).index(1)

        self.explainer = shap.TreeExplainer(
            model
        )


    def get_shap_values(self, feature_df):

        feature_df = feature_df[
            FEATURE_COLUMNS
        ]

        raw_values = self.explainer.shap_values(
            feature_df
        )

        # Compatibility with older SHAP versions
        if isinstance(raw_values, list):

            values = raw_values[
                self.class_index
            ]

        else:

            raw_values = np.asarray(raw_values)

            # Newer SHAP versions
            if raw_values.ndim == 3:

                values = raw_values[
                    :, :, self.class_index
                ]

            else:

                raise ValueError(
                    "Unexpected SHAP output shape"
                )

        expected = np.asarray(
            self.explainer.expected_value
        ).reshape(-1)

        base_value = float(
            expected[self.class_index]
        )

        return np.asarray(values), base_value


    def explain_url(self, url, top_n=5):

        features = extract_features(url)

        feature_df = pd.DataFrame(
            [features],
            columns=FEATURE_COLUMNS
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
            FEATURE_COLUMNS,
            contributions
        ):

            reasons.append({

                "feature": feature,

                "description":
                    FEATURE_DESCRIPTIONS[feature],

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

        return {

            "positive_class_score": score,

            "base_value": base_value,

            "reconstructed_score":
                reconstructed_score,

            "additivity_error": abs(
                score - reconstructed_score
            ),

            "top_contributions":
                reasons[:top_n],

            "positive_reasons":
                positive_reasons[:top_n],

            "negative_reasons":
                negative_reasons[:top_n]
        }