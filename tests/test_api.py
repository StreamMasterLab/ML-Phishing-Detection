
import pytest

from fastapi.testclient import TestClient

from backend.main import app

from backend.config import MODEL_VERSION

# ==========================================
# EXPECTED MODEL CONFIGURATIONS
# ==========================================

EXPECTED_MODELS = {

    "1.0": {
        "feature_version": "1.0",
        "feature_count": 22
    },

    "2.0": {
        "feature_version": "2.0",
        "feature_count": 37
    },

    "2.1": {
        "feature_version": "2.0",
        "feature_count": 37
    }
}

# ==========================================
# TEST CLIENT FIXTURE
# ==========================================

@pytest.fixture(scope="module")
def client():

    with TestClient(app) as test_client:

        yield test_client

# ==========================================
# ROOT ENDPOINT TEST
# ==========================================

def test_root(client):

    response = client.get("/")

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "running"

    assert data["configured_model_version"] == MODEL_VERSION

# ==========================================
# HEALTH ENDPOINT TEST
# ==========================================

def test_health(client):

    response = client.get("/health")

    assert response.status_code == 200

    data = response.json()

    expected = EXPECTED_MODELS[MODEL_VERSION]

    assert data["model_loaded"] is True

    assert data["threat_database_available"] is True

    assert data["model_version"] == MODEL_VERSION

    assert data["feature_version"] == expected[
        "feature_version"
    ]

    assert data["feature_count"] == expected[
        "feature_count"
    ]

    assert data["warmup_status"] == "completed"

    assert data["status"] == "healthy"

    assert data["automatic_blocking"] is False

# ==========================================
# MODEL INFORMATION TEST
# ==========================================

def test_model_info(client):

    response = client.get("/model-info")

    assert response.status_code == 200

    data = response.json()

    expected = EXPECTED_MODELS[MODEL_VERSION]

    assert data["model_version"] == MODEL_VERSION

    assert data["feature_version"] == expected[
        "feature_version"
    ]

    assert data["feature_count"] == expected[
        "feature_count"
    ]

    assert len(data["feature_columns"]) == expected[
        "feature_count"
    ]

    assert len(set(data["feature_columns"])) == expected[
        "feature_count"
    ]

    assert 0 <= data["candidate_threshold"] <= 1

    assert data["automatic_blocking"] is False

# ==========================================
# THREAT INTELLIGENCE STATUS TEST
# ==========================================

def test_threat_status(client):

    response = client.get("/threat-status")

    assert response.status_code == 200

    data = response.json()

    assert "database_statistics" in data

    assert "feed_status" in data

    assert "openphish_fresh" in data

    assert isinstance(
        data["openphish_fresh"],
        bool
    )

# ==========================================
# HYBRID PREDICTION TEST
# ==========================================

def test_prediction(client):

    response = client.post(

        "/predict",

        json={
            "url": "https://www.example.com"
        }
    )

    assert response.status_code == 200

    data = response.json()

    expected = EXPECTED_MODELS[MODEL_VERSION]

    assert data["decision"] in [

        "ALLOW",

        "WARN",

        "BLOCK_CANDIDATE"
    ]

    assert 0 <= data["ml_score"] <= 1

    assert 0 <= data["ml_threshold"] <= 1

    assert data["model_version"] == MODEL_VERSION

    assert data["feature_version"] == expected[
        "feature_version"
    ]

    assert data["feature_count"] == expected[
        "feature_count"
    ]

    assert data["predicted_label"] in [0, 1]

    assert data["evidence_type"] in [

        "fresh_threat_intelligence",

        "stale_threat_intelligence",

        "ml_and_context",

        "context_only",

        "ml_only",

        "no_warning_evidence"
    ]

    context = data["contextual_security"]

    assert context is not None

    assert context["hostname"] == "www.example.com"

    assert context["registered_domain"] == "example.com"

    assert context["website_accessed"] is False

    assert isinstance(
        context["security_signals"],
        list
    )

    assert isinstance(
        context["contextual_observations"],
        list
    )

    assert isinstance(
        data["reasons"],
        list
    )

    assert data["detection_latency_ms"] >= 0

    assert data["total_latency_ms"] >= data[
        "detection_latency_ms"
    ]

    assert data["automatic_blocking"] is False

# ==========================================
# EMPTY URL TEST
# ==========================================

def test_empty_url(client):

    response = client.post(

        "/predict",

        json={"url": ""}
    )

    assert response.status_code == 422

# ==========================================
# UNSUPPORTED SCHEME TEST
# ==========================================

def test_unsupported_scheme(client):

    response = client.post(

        "/predict",

        json={"url": "ftp://example.test"}
    )

    assert response.status_code == 422

# ==========================================
# MISSING URL TEST
# ==========================================

def test_missing_url(client):

    response = client.post(

        "/predict",

        json={}
    )

    assert response.status_code == 422

# ==========================================
# LONG URL TEST
# ==========================================

def test_long_url(client):

    response = client.post(

        "/predict",

        json={

            "url":
                "https://example.test/" + "a" * 9000
        }
    )

    assert response.status_code == 422