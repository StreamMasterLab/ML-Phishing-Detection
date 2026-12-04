
import time
import logging

from src.feature_extraction import normalize_url
from src.analysis_cache import AnalysisCache, url_cache_key

from src.predict import PhishingPredictor

from src.threat_intelligence import ThreatIntelligence

from src.contextual_security import (
    ContextualSecurityAnalyzer
)


logger = logging.getLogger(__name__)


class HybridDecisionEngine:

    def __init__(
        self,
        predictor=None,
        threat_engine=None,
        explainer=None,
        enable_explanations=True,
        contextual_analyzer=None,
        cache_max_entries=256,
        cache_ttl_seconds=60.0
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

        self.contextual_analyzer = (
            contextual_analyzer
            if contextual_analyzer is not None
            else ContextualSecurityAnalyzer()
        )

        self.explainer = explainer

        self.enable_explanations = (
            enable_explanations
        )

        self.automatic_blocking_enabled = False

        # Only static results are cached. The predictor and analyzer belong
        # to this engine instance; restarting the backend clears both caches.
        self.static_cache = AnalysisCache(
            cache_max_entries, cache_ttl_seconds
        )
        self.explanation_cache = AnalysisCache(
            cache_max_entries, cache_ttl_seconds
        )

    def cache_status(self):
        return {
            "static_analysis": self.static_cache.stats(),
            "explanations": self.explanation_cache.stats(),
            "threat_decisions_cached": False
        }

    # ==========================================
    # HYBRID DECISION POLICY
    # ==========================================

    @staticmethod
    def decide(
        ml_result,
        threat_result,
        context_result=None
    ):

        context_result = context_result or {}

        high_signals = context_result.get(
            "high_signal_count",
            0
        )

        medium_signals = context_result.get(
            "medium_signal_count",
            0
        )

        ml_suspicious = ml_result[
            "suspicious_prediction"
        ]

        # Priority 1: Fresh threat intelligence.

        if threat_result["fresh_threat_match"]:

            return (

                "BLOCK_CANDIDATE",

                "URL matches a recently refreshed "
                "threat feed."
            )

        # Priority 2: Stale threat intelligence.

        if threat_result["known_threat"]:

            return (

                "WARN",

                "URL matches threat intelligence "
                "that is not currently fresh."
            )

        # Priority 3: High-severity contextual signal.

        if high_signals > 0:

            return (

                "WARN",

                "URL contains potentially deceptive "
                "structural characteristics."
            )

        # Priority 4: Combined ML and context.

        if ml_suspicious and medium_signals > 0:

            return (

                "WARN",

                "Machine learning prediction is "
                "supported by additional contextual "
                "security signals."
            )

        # Priority 5: ML-only warning.

        if ml_suspicious:

            return (

                "WARN",

                "URL exceeds the experimental ML "
                "threshold, but no strong contextual "
                "or known threat evidence was found."
            )

        # Priority 6: Contextual-only warning.

        if medium_signals > 0:

            return (

                "WARN",

                "URL contains unusual structural "
                "characteristics requiring caution."
            )

        # Priority 7: No warning evidence.

        return (

            "ALLOW",

            "No threat detected by available checks. "
            "Website safety is not guaranteed."
        )

    # ==========================================
    # EVIDENCE CLASSIFICATION
    # ==========================================

    @staticmethod
    def classify_evidence(
        ml_result,
        threat_result,
        context_result
    ):

        if threat_result["fresh_threat_match"]:

            return "fresh_threat_intelligence"

        if threat_result["known_threat"]:

            return "stale_threat_intelligence"

        ml_suspicious = ml_result[
            "suspicious_prediction"
        ]

        contextual_risk = (

            context_result["high_signal_count"] > 0

            or context_result["medium_signal_count"] > 0
        )

        if ml_suspicious and contextual_risk:

            return "ml_and_context"

        if contextual_risk:

            return "context_only"

        if ml_suspicious:

            return "ml_only"

        return "no_warning_evidence"

    # ==========================================
    # MAIN URL ANALYSIS
    # ==========================================

    def analyze(self, url):

        start_time = time.perf_counter()

        # ======================================
        # URL VALIDATION
        # ======================================

        try:

            if not isinstance(url, str):

                raise ValueError("Invalid URL type")

            if len(url) > 8192:

                raise ValueError("URL too long")

            url = normalize_url(url)

        except (ValueError, TypeError):

            return {

                "decision": "INVALID_URL",

                "message":
                    "Invalid or unsupported URL.",

                "automatic_blocking": False
            }

        # ======================================
        # SECURITY ANALYSIS
        # ======================================
        threat_result = None

        try:
            threat_result = self.threat_engine.check_fresh_url(url)

            # Always consult current threat intelligence before a cache read.
            cache_key = url_cache_key(url)
            cached = self.static_cache.get(cache_key)

            if cached is None:
                context_result = self.contextual_analyzer.analyze(url)
                ml_result = self.predictor.predict(url)
            else:
                context_result, ml_result = cached

            decision, message = self.decide(
                ml_result,
                threat_result,
                context_result
            )

            evidence_type = self.classify_evidence(
                ml_result,
                threat_result,
                context_result
            )

            if cached is None:
                self.static_cache.put(
                    cache_key, (context_result, ml_result)
                )

        except Exception:

            logger.error("URL analysis failed")

            if threat_result and threat_result.get(
                "fresh_threat_match"
            ):
                latency = round(
                    (time.perf_counter() - start_time) * 1000,
                    3
                )

                return {
                    "url": url,
                    "decision": "BLOCK_CANDIDATE",
                    "message": (
                        "URL matches a fresh threat feed. "
                        "Additional analysis could not be completed."
                    ),
                    "evidence_type": "fresh_threat_intelligence",
                    "known_threat": True,
                    "fresh_threat_match": True,
                    "threat_sources": threat_result["sources"],
                    "reasons": [
                        {
                            "type": "threat_intelligence",
                            "sources": threat_result["sources"],
                            "fresh_sources": threat_result["fresh_sources"],
                            "description": (
                                "Exact URL match in fresh threat intelligence."
                            )
                        }
                    ],
                    "explanation_status": "not_required",
                    "detection_latency_ms": latency,
                    "total_latency_ms": latency,
                    "automatic_blocking": False
                }

            return {
                "decision": "UNABLE_TO_VERIFY",
                "message": "URL analysis could not be completed.",
                "automatic_blocking": False
            }
        reasons = []

        # ======================================
        # THREAT INTELLIGENCE REASONS
        # ======================================

        if threat_result["known_threat"]:

            reasons.append({

                "type": "threat_intelligence",

                "sources":
                    threat_result["sources"],

                "fresh_sources":
                    threat_result["fresh_sources"],

                "description":
                    "Exact URL match in threat database."
            })

        # ======================================
        # CONTEXTUAL SECURITY REASONS
        # ======================================

        for signal in context_result[
            "security_signals"
        ]:

            reasons.append({

                "type": "contextual_security",

                "code": signal["code"],

                "severity": signal["severity"],

                "description":
                    signal["description"]
            })

        detection_latency = (

            time.perf_counter() - start_time

        ) * 1000

        # ======================================
        # SHAP EXPLANATIONS
        # ======================================

        explanation_status = "not_required"

        if ml_result["suspicious_prediction"]:

            explanation_status = "disabled"

            if self.enable_explanations:

                try:

                    ml_reasons = self.explanation_cache.get(cache_key)

                    if ml_reasons is None:
                        if self.explainer is None:
                            from src.explainability import URLExplainer

                            self.explainer = URLExplainer(
                                self.predictor.model,
                                self.predictor.feature_columns
                            )

                        explanation = self.explainer.explain_url(
                            url, top_n=3
                        )
                        ml_reasons = [
                            {
                                "type": "machine_learning",
                                "feature": reason["feature"],
                                "description": reason["description"],
                                "value": reason["value"],
                                "contribution": reason["contribution"]
                            }
                            for reason in explanation["positive_reasons"]
                        ]
                        self.explanation_cache.put(cache_key, ml_reasons)

                    reasons.extend(ml_reasons)

                    explanation_status = "completed"

                except Exception:

                    explanation_status = "failed"

                    logger.error(
                        "SHAP explanation failed"
                    )

        # ======================================
        # LATENCY CALCULATION
        # ======================================

        total_latency = (

            time.perf_counter() - start_time

        ) * 1000

        # ======================================
        # FINAL HYBRID RESPONSE
        # ======================================

        return {

            "url": url,

            "decision": decision,

            "message": message,

            "evidence_type": evidence_type,

            "ml_score":
                ml_result["positive_class_score"],

            "ml_threshold":
                ml_result["threshold"],

            "model_name":
                ml_result["model_name"],

            "model_version":
                ml_result.get("model_version", "1.0"),

            "feature_version":
                ml_result.get("feature_version", "1.0"),

            "feature_count":
                ml_result.get("feature_count"),

            "predicted_label":
                ml_result["predicted_label"],

            "label_mapping_verified":
                ml_result["label_mapping_verified"],

            "known_threat":
                threat_result["known_threat"],

            "fresh_threat_match":
                threat_result["fresh_threat_match"],

            "threat_sources":
                threat_result["sources"],

            "contextual_security": {

                "hostname":
                    context_result["hostname"],

                "registered_domain":
                    context_result["registered_domain"],

                "high_signal_count":
                    context_result["high_signal_count"],

                "medium_signal_count":
                    context_result["medium_signal_count"],

                "low_signal_count":
                    context_result["low_signal_count"],

                "security_signals":
                    context_result["security_signals"],

                "contextual_observations":
                    context_result[
                        "contextual_observations"
                    ],

                "website_accessed": False
            },

            "reasons": reasons,

            "explanation_status":
                explanation_status,

            "detection_latency_ms":
                round(detection_latency, 3),

            "total_latency_ms":
                round(total_latency, 3),

            "automatic_blocking": False
        }
