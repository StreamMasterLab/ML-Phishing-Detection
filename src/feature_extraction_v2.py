
import re

from urllib.parse import urlsplit, parse_qsl

from src.feature_extraction import (
    FEATURE_COLUMNS as V1_FEATURE_COLUMNS,
    normalize_url,
    calculate_entropy,
    get_domain_group,
    extract_features as extract_features_v1
)


FEATURE_VERSION = "2.0"


ADDITIONAL_FEATURE_COLUMNS = [
    "hostname_entropy",
    "hostname_digit_cnt",
    "hostname_digit_ratio",
    "registered_domain_len",
    "hostname_dash_cnt",

    "path_depth",
    "path_entropy",
    "path_digit_ratio",
    "numeric_path_segments",

    "query_param_cnt",
    "query_entropy",
    "query_digit_ratio",

    "encoded_char_cnt",
    "has_punycode",
    "has_userinfo"
]


FEATURE_COLUMNS = (
    V1_FEATURE_COLUMNS.copy()
    + ADDITIONAL_FEATURE_COLUMNS
)


def calculate_digit_ratio(text):
    """
    Calculate the proportion of digits
    in an individual URL component.
    """

    if not text:
        return 0.0

    return sum(
        c.isdigit() for c in text
    ) / len(text)


def extract_features(url):
    """
    Extract 37 numerical URL features.

    Combines the original 22 features with
    15 component-aware features.

    No destination website is visited.
    """

    url = normalize_url(url)

    parsed = urlsplit(url)

    hostname = parsed.hostname.lower().rstrip(".")

    path = parsed.path

    query = parsed.query

    registered_domain = get_domain_group(url)

    path_segments = [
        segment
        for segment in path.split("/")
        if segment
    ]

    query_parameters = parse_qsl(
        query,
        keep_blank_values=True
    )

    # Preserve the original 22 features.
    features = extract_features_v1(url)

    # Add component-aware features.
    additional_features = {

        # Hostname features
        "hostname_entropy": calculate_entropy(
            hostname
        ),

        "hostname_digit_cnt": sum(
            c.isdigit() for c in hostname
        ),

        "hostname_digit_ratio":
            calculate_digit_ratio(hostname),

        "registered_domain_len":
            len(registered_domain),

        "hostname_dash_cnt":
            hostname.count("-"),

        # Path features
        "path_depth":
            len(path_segments),

        "path_entropy":
            calculate_entropy(path),

        "path_digit_ratio":
            calculate_digit_ratio(path),

        "numeric_path_segments": sum(
            segment.isdigit()
            for segment in path_segments
        ),

        # Query features
        "query_param_cnt":
            len(query_parameters),

        "query_entropy":
            calculate_entropy(query),

        "query_digit_ratio":
            calculate_digit_ratio(query),

        # Additional lexical indicators
        "encoded_char_cnt": len(
            re.findall(
                r"%[0-9a-fA-F]{2}",
                url
            )
        ),

        "has_punycode": int(
            any(
                label.startswith("xn--")
                for label in hostname.split(".")
            )
        ),

        "has_userinfo": int(
            parsed.username is not None
            or parsed.password is not None
        )
    }

    features.update(additional_features)

    # Maintain a consistent feature order.
    return {
        column: features[column]
        for column in FEATURE_COLUMNS
    }


if __name__ == "__main__":

    test_urls = [
        "https://www.google.com/",
        "https://www.google.com/search?q=python123",
        "https://github.com/python/cpython/issues/123456",
        "https://sbi.co.in/"
    ]

    print("Feature version:", FEATURE_VERSION)
    print("Total features:", len(FEATURE_COLUMNS))

    for url in test_urls:

        print("\nURL:", url)

        features = extract_features(url)

        for name in ADDITIONAL_FEATURE_COLUMNS:
            value = features[name]

            print(f"{name}: {value:.4f}")

        print("Total extracted:", len(features))
