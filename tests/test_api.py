import pytest

from fastapi.testclient import TestClient

from backend.main import app

@pytest.fixture(scope="module")
def client():

    with TestClient(app) as test_client:

        yield test_client

def test_root(client):

    response = client.get("/")

    assert response.status_code == 200

def test_health(client):

    response = client.get("/health")

    assert response.status_code == 200

    data = response.json()

    assert data["model_loaded"] is True

    assert data["threat_database_available"] is True

def test_model_info(client):

    response = client.get("/model-info")

    assert response.status_code == 200

    data = response.json()

    assert data["feature_count"] == 22

def test_threat_status(client):

    response = client.get("/threat-status")

    assert response.status_code == 200

    assert "database_statistics" in response.json()

def test_prediction(client):

    response = client.post(
        "/predict",
        json={
            "url": "https://www.example.com"
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert data["decision"] in [
        "ALLOW",
        "WARN",
        "BLOCK_CANDIDATE"
    ]

    assert 0 <= data["ml_score"] <= 1

    assert data["automatic_blocking"] is False

def test_empty_url(client):

    response = client.post(
        "/predict",
        json={"url": ""}
    )

    assert response.status_code == 422

def test_unsupported_scheme(client):

    response = client.post(
        "/predict",
        json={"url": "ftp://example.test"}
    )

    assert response.status_code == 422

def test_missing_url(client):

    response = client.post(
        "/predict",
        json={}
    )

    assert response.status_code == 422

def test_long_url(client):

    response = client.post(
        "/predict",
        json={
            "url": "https://example.test/" + "a" * 9000
        }
    )

    assert response.status_code == 422