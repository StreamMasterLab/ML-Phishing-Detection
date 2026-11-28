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