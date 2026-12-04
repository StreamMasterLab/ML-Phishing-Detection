"""Regression tests for deterministic SQLite connection cleanup."""
import sqlite3
from contextlib import closing

import pytest
from src.threat_intelligence import ThreatIntelligence


@pytest.fixture
def tracked_connections(monkeypatch):
    original_connect = sqlite3.connect
    connections = []

    def connect(*args, **kwargs):
        conn = original_connect(*args, **kwargs)
        connections.append(conn)
        return conn

    monkeypatch.setattr(sqlite3, "connect", connect)
    yield connections
    # Retain references to the actual connections so garbage collection cannot
    # accidentally make a missing close() appear to pass.
    try:
        assert connections
        for conn in connections:
            with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
                conn.execute("SELECT 1")
    finally:
        for conn in connections:
            conn.close()


def test_connections_closed_after_success(tmp_path, tracked_connections):
    db = ThreatIntelligence(tmp_path / "fixture.db")
    url = "https://example.test/login"
    assert db.get_threat_rule_snapshot()["urls"] == []
    db.add_threat(url, "Manual")
    assert db.check_url(url)["known_threat"]
    assert db.get_statistics()["total_threat_urls"] == 1
    db.replace_source([url], "OpenPhish")
    assert db.get_feed_status()
    assert db.is_feed_fresh("OpenPhish")
    assert db.check_fresh_url(url)["fresh_threat_match"]
    assert db.get_fresh_threat_urls() == [url]
    for conn in tracked_connections:
        with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
            conn.execute("SELECT 1")
    db.db_path.unlink()  # Windows rejects this while a handle is open.
    assert not db.db_path.exists()


def test_failed_feed_replacement_rolls_back_and_closes(tmp_path, tracked_connections):
    db = ThreatIntelligence(tmp_path / "fixture.db")
    old = "https://example.test/old"
    new = "https://example.test/new"
    db.replace_source([old], "OpenPhish")
    before = db.get_feed_status()
    with closing(sqlite3.connect(db.db_path)) as conn, conn:
        conn.execute("""
            CREATE TRIGGER reject_insert BEFORE INSERT ON threats
            BEGIN SELECT RAISE(ABORT, 'test insert failure'); END
        """)
    with pytest.raises(sqlite3.IntegrityError, match="test insert failure"):
        db.replace_source([new], "OpenPhish")
    assert db.check_fresh_url(old)["fresh_threat_match"]
    assert not db.check_url(new)["known_threat"]
    assert db.get_feed_status() == before
