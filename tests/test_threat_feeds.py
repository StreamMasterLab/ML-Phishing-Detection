import pytest
import sqlite3

from datetime import datetime, timezone, timedelta
from src.threat_intelligence import ThreatIntelligence


@pytest.fixture
def engine(tmp_path):
    return ThreatIntelligence(
        tmp_path / "test_feeds.db"
    )


def test_bulk_insert(engine):
    urls = [
        "https://example.test/login",
        "https://example.test/verify"
    ]

    result = engine.replace_source(
        urls, "OpenPhish"
    )

    assert result["stored_urls"] == 2


def test_duplicate_removal(engine):
    urls = [
        "https://example.test/login",
        "https://example.test/login"
    ]

    result = engine.replace_source(
        urls, "OpenPhish"
    )

    assert result["stored_urls"] == 1


def test_feed_replacement(engine):
    engine.replace_source(
        ["https://example.test/old"],
        "OpenPhish"
    )

    engine.replace_source(
        ["https://example.test/new"],
        "OpenPhish"
    )

    assert not engine.check_url(
        "https://example.test/old"
    )["known_threat"]

    assert engine.check_url(
        "https://example.test/new"
    )["known_threat"]


def test_empty_feed_preserves_database(engine):
    engine.replace_source(
        ["https://example.test/login"],
        "OpenPhish"
    )

    with pytest.raises(ValueError):
        engine.replace_source([], "OpenPhish")

    assert engine.get_statistics()[
        "total_threat_urls"
    ] == 1


def test_source_isolation(engine):
    url = "https://example.test/login"

    engine.replace_source([url], "OpenPhish")
    engine.replace_source([url], "PhishTank")

    engine.replace_source(
        ["https://example.test/new"],
        "OpenPhish"
    )

    assert engine.check_url(url)[
        "sources"
    ] == ["PhishTank"]


def test_feed_freshness(engine):
    engine.replace_source(
        ["https://example.test/login"],
        "OpenPhish"
    )

    assert engine.is_feed_fresh("OpenPhish")


def test_unknown_feed(engine):
    assert not engine.is_feed_fresh("Unknown")


def test_stale_feed(engine):
    url = "https://example.test/login"

    engine.replace_source([url], "OpenPhish")

    stale_time = (
        datetime.now(timezone.utc)
        - timedelta(hours=48)
    ).isoformat()

    with sqlite3.connect(engine.db_path) as conn:
        conn.execute("""
            UPDATE feed_status
            SET updated_at = ?
            WHERE source = ?
        """, (stale_time, "OpenPhish"))

    result = engine.check_fresh_url(url)

    assert result["known_threat"] is True
    assert result["fresh_threat_match"] is False


def test_fresh_exact_match(engine):
    url = "https://example.test/login"
    engine.replace_source([url], "OpenPhish")

    result = engine.check_fresh_url(url)

    assert result["known_threat"] is True
    assert result["fresh_threat_match"] is True
    assert result["fresh_sources"] == ["OpenPhish"]


def test_fresh_feed_unknown_url(engine):
    engine.replace_source(
        ["https://example.test/login"], "OpenPhish"
    )

    result = engine.check_fresh_url(
        "https://example.test/home"
    )

    assert result["known_threat"] is False
    assert result["fresh_threat_match"] is False


@pytest.mark.parametrize("timestamp", [
    "invalid-timestamp",
    "2026-01-01T12:00:00",
    "9999-01-01T00:00:00+00:00"
])
def test_invalid_feed_timestamp(engine, timestamp):
    url = "https://example.test/login"
    engine.replace_source([url], "OpenPhish")

    with sqlite3.connect(engine.db_path) as conn:
        conn.execute(
            "UPDATE feed_status SET updated_at = ?",
            (timestamp,)
        )

    result = engine.check_fresh_url(url)

    assert result["known_threat"] is True
    assert result["fresh_threat_match"] is False
    assert not engine.is_feed_fresh("OpenPhish")
    assert engine.get_fresh_threat_urls() == []


def test_mixed_source_freshness(engine):
    url = "https://example.test/login"

    engine.replace_source([url], "OpenPhish")
    engine.replace_source([url], "PhishTank")

    stale = (
        datetime.now(timezone.utc) - timedelta(hours=48)
    ).isoformat()

    with sqlite3.connect(engine.db_path) as conn:
        conn.execute(
            "UPDATE feed_status SET updated_at = ? WHERE source = ?",
            (stale, "OpenPhish")
        )

    result = engine.check_fresh_url(url)

    assert set(result["sources"]) == {"OpenPhish", "PhishTank"}
    assert result["fresh_sources"] == ["PhishTank"]
    assert result["fresh_threat_match"] is True


def test_fresh_match_without_feed_metadata(engine):
    url = "https://example.test/login"
    engine.add_threat(url, "OpenPhish")

    result = engine.check_fresh_url(url)

    assert result["known_threat"] is True
    assert result["fresh_threat_match"] is False


def test_replaced_url_not_fresh(engine):
    old = "https://example.test/old"
    new = "https://example.test/new"

    engine.replace_source([old], "OpenPhish")
    engine.replace_source([new], "OpenPhish")

    assert not engine.check_fresh_url(old)["known_threat"]
    assert engine.check_fresh_url(new)["fresh_threat_match"]
    assert engine.get_fresh_threat_urls() == [new]


def test_exact_expiry_boundary():
    now = datetime.now(timezone.utc)
    expired = (now - timedelta(hours=24)).isoformat()

    assert not ThreatIntelligence._timestamp_is_fresh(
        expired, now
    )
