import pytest

from src.feature_extraction import (
    extract_features,
    calculate_entropy,
    get_domain_group,
    FEATURE_COLUMNS
)


def test_feature_count():

    features = extract_features(
        "https://example.com"
    )

    assert len(features) == 22

    assert list(features.keys()) == FEATURE_COLUMNS


def test_https_detection():

    features = extract_features(
        "https://example.com"
    )

    assert features["is_https"] == 1


def test_http_detection():

    features = extract_features(
        "http://example.com"
    )

    assert features["is_https"] == 0


def test_ip_detection():

    features = extract_features(
        "http://192.0.2.10/login"
    )

    assert features["is_ip"] == 1


def test_character_ratios():

    features = extract_features(
        "https://example.com?id=123"
    )

    total = (
        features["letter_ratio"]
        + features["digit_ratio"]
        + features["spec_ratio"]
    )

    assert total == pytest.approx(1.0)


def test_url_length():

    url = "https://example.com"

    features = extract_features(url)

    assert features["url_len"] == len(url)


def test_entropy():

    assert calculate_entropy("aaaa") == 0

    assert calculate_entropy("abcd") == 2


def test_empty_url():

    with pytest.raises(ValueError):

        extract_features("")


def test_invalid_scheme():

    with pytest.raises(ValueError):

        extract_features("ftp://example.com")


def test_domain_group():

    assert get_domain_group(
        "https://login.example.com"
    ) == "example.com"


def test_query_length():

    features = extract_features(
        "https://example.com?id=123"
    )

    assert features["query_len"] == 6