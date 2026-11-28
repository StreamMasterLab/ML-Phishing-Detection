import pytest

from src.threat_intelligence import ThreatIntelligence


@pytest.fixture
def engine(tmp_path):

    return ThreatIntelligence(
        tmp_path / "test_threats.db"
    )


def test_database_creation(engine):

    assert engine.db_path.exists()


def test_add_threat(engine):

    url = "https://login.example.test/verify"

    engine.add_threat(url, "test_source")

    result = engine.check_url(url)

    assert result["known_threat"] is True


def test_unknown_url(engine):

    result = engine.check_url(
        "https://www.example.com"
    )

    assert result["known_threat"] is False


def test_duplicate_threat(engine):

    url = "https://login.example.test/verify"

    engine.add_threat(url, "test_source")
    engine.add_threat(url, "test_source")

    stats = engine.get_statistics()

    assert stats["total_threat_urls"] == 1
    assert stats["sources"]["test_source"] == 1


def test_multiple_sources(engine):

    url = "https://login.example.test/verify"

    engine.add_threat(url, "source_1")
    engine.add_threat(url, "source_2")

    result = engine.check_url(url)

    assert len(result["sources"]) == 2


def test_fragment_removal(engine):

    engine.add_threat(
        "https://example.test/login",
        "test_source"
    )

    result = engine.check_url(
        "https://example.test/login#section"
    )

    assert result["known_threat"] is True


def test_invalid_url(engine):

    with pytest.raises(ValueError):

        engine.check_url("invalid-url")


def test_unsupported_scheme(engine):

    with pytest.raises(ValueError):

        engine.check_url("ftp://example.com")


def test_different_path(engine):

    engine.add_threat(
        "https://example.test/login",
        "test_source"
    )

    result = engine.check_url(
        "https://example.test/home"
    )

    assert result["known_threat"] is False