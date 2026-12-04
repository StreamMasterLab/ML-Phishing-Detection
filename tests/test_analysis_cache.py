import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from src.analysis_cache import AnalysisCache, url_cache_key
from src.decision_engine import HybridDecisionEngine
from src.threat_intelligence import ThreatIntelligence

URL = "https://example.test/item?number=42"


class Predictor:
    def __init__(self, suspicious=False):
        self.calls = 0
        self.suspicious = suspicious
        self.fail = False

    def predict(self, url):
        self.calls += 1
        if self.fail:
            raise RuntimeError("test prediction failure")
        return {
            "model_name": "Test Model",
            "model_version": "2.1",
            "feature_version": "2.0",
            "feature_count": 37,
            "positive_class_score": 0.8 if self.suspicious else 0.1,
            "threshold": 0.5,
            "predicted_label": int(self.suspicious),
            "suspicious_prediction": self.suspicious,
            "label_mapping_verified": False,
        }


class Context:
    def __init__(self):
        self.calls = 0

    def analyze(self, url):
        self.calls += 1
        return {
            "hostname": "example.test",
            "registered_domain": "example.test",
            "high_signal_count": 0,
            "medium_signal_count": 0,
            "low_signal_count": 0,
            "security_signals": [],
            "contextual_observations": [],
        }


class Explainer:
    def __init__(self):
        self.calls = 0
        self.fail = False

    def explain_url(self, url, top_n=3):
        self.calls += 1
        if self.fail:
            raise RuntimeError("test explanation failure")
        return {"positive_reasons": [{
            "feature": "digit_cnt", "description": "Digits",
            "value": 2, "contribution": 0.1,
        }]}


@pytest.fixture
def make_engine(tmp_path):
    def factory(suspicious=False, **kwargs):
        return HybridDecisionEngine(
            predictor=Predictor(suspicious),
            contextual_analyzer=Context(),
            threat_engine=ThreatIntelligence(tmp_path / "test.db"),
            explainer=Explainer(),
            **kwargs,
        )
    return factory


def stable_response(result):
    return {k: v for k, v in result.items()
            if k not in {"detection_latency_ms", "total_latency_ms"}}


@pytest.mark.parametrize("suspicious", [False, True])
def test_repeated_analysis_is_equivalent(make_engine, suspicious):
    engine = make_engine(suspicious)
    first = engine.analyze(URL)
    second = engine.analyze(URL)
    assert first["decision"] == ("WARN" if suspicious else "ALLOW")
    assert stable_response(first) == stable_response(second)
    assert engine.predictor.calls == engine.contextual_analyzer.calls == 1
    assert engine.explainer.calls == int(suspicious)
    assert engine.cache_status()["static_analysis"]["hits"] == 1


def test_new_feed_match_overrides_cached_allow(make_engine):
    engine = make_engine()
    assert engine.analyze(URL)["decision"] == "ALLOW"
    engine.threat_engine.replace_source([URL], "OpenPhish")
    result = engine.analyze(URL)
    assert result["decision"] == "BLOCK_CANDIDATE"
    assert result["fresh_threat_match"] is True
    assert engine.predictor.calls == 1
    assert engine.cache_status()["threat_decisions_cached"] is False


def test_feed_expiry_and_replacement_are_not_cached(make_engine):
    engine = make_engine()
    engine.threat_engine.replace_source([URL], "OpenPhish")
    assert engine.analyze(URL)["decision"] == "BLOCK_CANDIDATE"
    stale = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    with sqlite3.connect(engine.threat_engine.db_path) as conn:
        conn.execute("UPDATE feed_status SET updated_at = ?", (stale,))
    result = engine.analyze(URL)
    assert result["decision"] == "WARN"
    assert result["evidence_type"] == "stale_threat_intelligence"
    engine.threat_engine.replace_source(["https://example.test/other"], "OpenPhish")
    assert engine.analyze(URL)["decision"] == "ALLOW"
    assert engine.predictor.calls == 1


def test_database_failure_does_not_reuse_allow(make_engine, monkeypatch):
    engine = make_engine()
    assert engine.analyze(URL)["decision"] == "ALLOW"
    def fail(url):
        raise RuntimeError("test database failure")
    monkeypatch.setattr(engine.threat_engine, "check_fresh_url", fail)
    assert engine.analyze(URL)["decision"] == "UNABLE_TO_VERIFY"


def test_prediction_failure_not_cached(make_engine):
    engine = make_engine()
    engine.predictor.fail = True
    assert engine.analyze(URL)["decision"] == "UNABLE_TO_VERIFY"
    assert engine.cache_status()["static_analysis"]["entries"] == 0
    engine.predictor.fail = False
    assert engine.analyze(URL)["decision"] == "ALLOW"
    assert engine.predictor.calls == 2


def test_explanation_failure_retried(make_engine):
    engine = make_engine(True)
    engine.explainer.fail = True
    first = engine.analyze(URL)
    assert first["decision"] == "WARN"
    assert first["explanation_status"] == "failed"
    assert engine.cache_status()["explanations"]["entries"] == 0
    engine.explainer.fail = False
    assert engine.analyze(URL)["explanation_status"] == "completed"
    assert engine.analyze(URL)["explanation_status"] == "completed"
    assert engine.explainer.calls == 2


def test_exact_url_distinction(make_engine):
    engine = make_engine()
    for url in [URL, URL + "#part", URL.replace("42", "43"),
                URL.replace("https://", "http://")]:
        assert engine.analyze(url)["decision"] == "ALLOW"
    assert engine.predictor.calls == 4


def test_returned_data_cannot_mutate_cache(make_engine):
    engine = make_engine(True)
    first = engine.analyze(URL)
    first["contextual_security"]["security_signals"].append({"fake": True})
    first["reasons"][0]["description"] = "changed"
    second = engine.analyze(URL)
    assert second["contextual_security"]["security_signals"] == []
    assert second["reasons"][0]["description"] == "Digits"


def test_cache_disabled(make_engine):
    engine = make_engine(True, cache_max_entries=0)
    assert stable_response(engine.analyze(URL)) == stable_response(engine.analyze(URL))
    assert engine.predictor.calls == engine.explainer.calls == 2
    assert engine.cache_status()["static_analysis"]["entries"] == 0


def test_cache_ttl_is_not_extended_by_read():
    now = [100.0]
    cache = AnalysisCache(2, 60, clock=lambda: now[0])
    key = url_cache_key(URL)
    cache.put(key, {"value": 1})
    now[0] = 159.9
    assert cache.get(key) == {"value": 1}
    now[0] = 160.0
    assert cache.get(key) is None
    assert cache.stats()["entries"] == 0


def test_cache_capacity_and_lru():
    cache = AnalysisCache(2, 60)
    cache.put(b"a", 1)
    cache.put(b"b", 2)
    assert cache.get(b"a") == 1
    cache.put(b"c", 3)
    assert cache.get(b"b") is None
    assert cache.get(b"a") == 1
    assert cache.stats()["entries"] == 2
    assert cache.stats()["evictions"] == 1


def test_fresh_match_survives_failed_prediction(make_engine):
    engine = make_engine()
    engine.threat_engine.replace_source([URL], "OpenPhish")
    engine.predictor.fail = True
    result = engine.analyze(URL)
    assert result["decision"] == "BLOCK_CANDIDATE"
    assert result["fresh_threat_match"] is True
    assert engine.cache_status()["static_analysis"]["entries"] == 0
