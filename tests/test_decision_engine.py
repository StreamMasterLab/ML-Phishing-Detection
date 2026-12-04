import pytest

from src.decision_engine import HybridDecisionEngine

@pytest.mark.parametrize(
    "suspicious,known,fresh,expected",
    [
        (False, False, False, "ALLOW"),
        (True, False, False, "WARN"),
        (False, True, True, "BLOCK_CANDIDATE"),
        (True, True, True, "BLOCK_CANDIDATE"),
        (False, True, False, "WARN"),
        (True, True, False, "WARN")
    ]
)
def test_decision_rules(
    suspicious,
    known,
    fresh,
    expected
):

    ml_result = {
        "suspicious_prediction": suspicious
    }

    threat_result = {
        "known_threat": known,
        "fresh_threat_match": fresh
    }

    decision, message = HybridDecisionEngine.decide(
        ml_result,
        threat_result
    )

    assert decision == expected

class FakePredictor:

    def predict(self, url):

        return {

            "model_name": "Test Model",

            "positive_class_score": 0.85,

            "threshold": 0.63,

            "predicted_label": 1,

            "suspicious_prediction": True,

            "label_mapping_verified": False
        }

class FakeThreatEngine:

    def check_fresh_url(self, url):

        return {

            "known_threat": True,

            "fresh_threat_match": True,

            "sources": ["OpenPhish"],

            "fresh_sources": ["OpenPhish"]
        }

class FailedThreatEngine:

    def check_fresh_url(self, url):

        raise RuntimeError("Database failure")

def test_hybrid_analysis():

    engine = HybridDecisionEngine(

        predictor=FakePredictor(),

        threat_engine=FakeThreatEngine(),

        enable_explanations=False
    )

    result = engine.analyze(
        "https://example.test/login"
    )

    assert result["decision"] == "BLOCK_CANDIDATE"

    assert result["known_threat"] is True

    assert result["automatic_blocking"] is False

def test_invalid_url():

    engine = HybridDecisionEngine(

        predictor=FakePredictor(),

        threat_engine=FakeThreatEngine(),

        enable_explanations=False
    )

    result = engine.analyze("")

    assert result["decision"] == "INVALID_URL"

def test_database_failure():

    engine = HybridDecisionEngine(

        predictor=FakePredictor(),

        threat_engine=FailedThreatEngine(),

        enable_explanations=False
    )

    result = engine.analyze(
        "https://example.test"
    )

    assert result["decision"] == "UNABLE_TO_VERIFY"

class FailedExplainer:

    def explain_url(self, url, top_n=3):

        raise RuntimeError("SHAP failure")

def test_explanation_failure():

    engine = HybridDecisionEngine(

        predictor=FakePredictor(),

        threat_engine=FakeThreatEngine(),

        explainer=FailedExplainer()
    )

    result = engine.analyze(
        "https://example.test"
    )

    assert result["decision"] == "BLOCK_CANDIDATE"

    assert result["explanation_status"] == "failed"

    assert result["automatic_blocking"] is False


class FailedPredictor:

    def predict(self, url):
        raise RuntimeError("ML prediction failure")

class FailedContextAnalyzer:

    def analyze(self, url):
        raise RuntimeError("Context analysis failure")

@pytest.mark.parametrize(
    "failed_component",
    ["predictor", "context"]
)
def test_fresh_threat_survives_analysis_failure(failed_component):

    engine = HybridDecisionEngine(
        predictor=(
            FailedPredictor()
            if failed_component == "predictor"
            else FakePredictor()
        ),
        threat_engine=FakeThreatEngine(),
        contextual_analyzer=(
            FailedContextAnalyzer()
            if failed_component == "context"
            else None
        ),
        enable_explanations=False
    )

    result = engine.analyze("https://example.test/login")

    assert result["decision"] == "BLOCK_CANDIDATE"
    assert result["known_threat"] is True
    assert result["fresh_threat_match"] is True
    assert result["evidence_type"] == "fresh_threat_intelligence"
    assert result["automatic_blocking"] is False

class FailedPredictor:

    def predict(self, url):
        raise RuntimeError("ML prediction failure")

class FailedContextAnalyzer:

    def analyze(self, url):
        raise RuntimeError("Context analysis failure")

@pytest.mark.parametrize(
    "failed_component",
    ["predictor", "context"]
)
def test_fresh_threat_survives_analysis_failure(
    failed_component
):

    engine = HybridDecisionEngine(
        predictor=(
            FailedPredictor()
            if failed_component == "predictor"
            else FakePredictor()
        ),
        threat_engine=FakeThreatEngine(),
        contextual_analyzer=(
            FailedContextAnalyzer()
            if failed_component == "context"
            else None
        ),
        enable_explanations=False
    )

    result = engine.analyze(
        "https://example.test/login"
    )

    assert result["decision"] == "BLOCK_CANDIDATE"

    assert result["known_threat"] is True

    assert result["fresh_threat_match"] is True

    assert result["evidence_type"] == (
        "fresh_threat_intelligence"
    )

    assert result["automatic_blocking"] is False