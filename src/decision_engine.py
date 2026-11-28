import time
import logging

from src.feature_extraction import normalize_url

from src.predict import PhishingPredictor

from src.threat_intelligence import ThreatIntelligence

logger = logging.getLogger(__name__)

class HybridDecisionEngine:

    def __init__(
        self,
        predictor=None,
        threat_engine=None,
        explainer=None,
        enable_explanations=True
    ):

        self.predictor = (
            predictor
            if predictor is not None
            else PhishingPredictor()
        )

        self.threat_engine = (
            threat_engine
            if threat_engine is not None
            else ThreatIntelligence()
        )

        self.explainer = explainer

        self.enable_explanations = enable_explanations

        self.automatic_blocking_enabled = False

    @staticmethod
    def decide(ml_result, threat_result):

        if threat_result["fresh_threat_match"]:

            return (
                "BLOCK_CANDIDATE",
                "URL matches a recently refreshed threat feed."
            )

        if threat_result["known_threat"]:

            return (
                "WARN",
                "URL matches threat intelligence "
                "that is not currently fresh."
            )

        if ml_result["suspicious_prediction"]:

            return (
                "WARN",
                "URL exceeds the experimental ML threshold."
            )

        return (
            "ALLOW",
            "No threat detected by available checks."
        )

    def analyze(self, url):

        start_time = time.perf_counter()

        try:

            url = normalize_url(url)

        except ValueError:

            return {

                "decision": "INVALID_URL",

                "message": "Invalid or unsupported URL.",

                "automatic_blocking": False
            }

        try:

            threat_result = self.threat_engine.check_fresh_url(
                url
            )

            ml_result = self.predictor.predict(url)

            decision, message = self.decide(
                ml_result,
                threat_result
            )

        except Exception:

            logger.error("URL analysis failed")

            return {

                "decision": "UNABLE_TO_VERIFY",

                "message": "URL analysis could not be completed.",

                "automatic_blocking": False
            }

        reasons = []

        if threat_result["known_threat"]:

            reasons.append({

                "type": "threat_intelligence",

                "sources": threat_result["sources"],

                "fresh_sources":
                    threat_result["fresh_sources"],

                "description":
                    "Exact URL match in threat database."
            })

        detection_latency = (
            time.perf_counter() - start_time
        ) * 1000

        explanation_status = "not_required"

        if ml_result["suspicious_prediction"]:

            explanation_status = "disabled"

            if self.enable_explanations:

                try:

                    if self.explainer is None:

                        from src.explainability import URLExplainer

                        self.explainer = URLExplainer(
                            self.predictor.model
                        )

                    explanation = self.explainer.explain_url(
                        url,
                        top_n=3
                    )

                    for reason in explanation["positive_reasons"]:

                        reasons.append({

                            "type": "machine_learning",

                            "feature": reason["feature"],

                            "description": reason["description"],

                            "value": reason["value"],

                            "contribution": reason["contribution"]
                        })

                    explanation_status = "completed"

                except Exception:

                    explanation_status = "failed"

                    logger.error(
                        "SHAP explanation failed"
                    )

        total_latency = (
            time.perf_counter() - start_time
        ) * 1000

        return {

            "url": url,

            "decision": decision,

            "message": message,

            "ml_score": ml_result["positive_class_score"],

            "ml_threshold": ml_result["threshold"],

            "model_name": ml_result["model_name"],

            "predicted_label": ml_result["predicted_label"],

            "label_mapping_verified":
                ml_result["label_mapping_verified"],

            "known_threat": threat_result["known_threat"],

            "fresh_threat_match":
                threat_result["fresh_threat_match"],

            "threat_sources": threat_result["sources"],

            "reasons": reasons,

            "explanation_status": explanation_status,

            "detection_latency_ms":
                round(detection_latency, 3),

            "total_latency_ms":
                round(total_latency, 3),

            "automatic_blocking": False
        }