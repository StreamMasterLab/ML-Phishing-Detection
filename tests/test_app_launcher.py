import json
import uuid

import pytest

from scripts.app_launcher import (
    AlreadyRunning, instance_lock, is_running, read_state,
    request_stop, stop_path, verify_artifacts,
)


def test_instance_lock_rejects_duplicate(tmp_path):
    with instance_lock(tmp_path):
        assert is_running(tmp_path)
        with pytest.raises(AlreadyRunning):
            with instance_lock(tmp_path):
                pytest.fail("Duplicate lock acquired")
    assert not is_running(tmp_path)


def test_stop_without_managed_backend(tmp_path):
    assert request_stop(tmp_path, timeout=0) == 0
    assert not is_running(tmp_path)


def test_state_and_stop_token_validation(tmp_path):
    state = tmp_path / "backend.json"
    assert read_state(tmp_path) is None
    state.write_text('{"token":"../../bad"}')
    assert read_state(tmp_path) is None
    with pytest.raises(ValueError):
        stop_path(tmp_path, "../../bad")
    token = uuid.uuid4().hex
    state.write_text(json.dumps({"token": token, "pid": 123}))
    assert read_state(tmp_path)["token"] == token
    assert stop_path(tmp_path, token).parent == tmp_path


def test_stale_state_does_not_stop_unrelated_process(tmp_path):
    token = uuid.uuid4().hex
    (tmp_path / "backend.json").write_text(json.dumps({"token": token, "pid": 1}))
    assert request_stop(tmp_path, timeout=0) == 0
    assert not stop_path(tmp_path, token).exists()


def test_model_artifacts_required(tmp_path):
    with pytest.raises(RuntimeError, match="Missing trusted"):
        verify_artifacts(tmp_path)
    (tmp_path / "best_model.joblib").touch()
    metadata = tmp_path / "model_metadata.json"
    metadata.write_text(json.dumps({"model_version": "2.0"}))
    with pytest.raises(RuntimeError, match="Expected model version"):
        verify_artifacts(tmp_path)
    metadata.write_text(json.dumps({"model_version": "2.1", "feature_version": "2.0", "feature_count": 37}))
    verify_artifacts(tmp_path)
