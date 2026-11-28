import math
import ipaddress
import tldextract

from collections import Counter
from urllib.parse import urlsplit


# Use the bundled public suffix list.
# Do not download anything during feature extraction.
extract_domain = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True
)


FEATURE_COLUMNS = [
    "url_len",
    "dom_len",
    "is_ip",
    "tld_len",
    "subdom_cnt",
    "letter_cnt",
    "digit_cnt",
    "special_cnt",
    "eq_cnt",
    "qm_cnt",
    "amp_cnt",
    "dot_cnt",
    "dash_cnt",
    "under_cnt",
    "letter_ratio",
    "digit_ratio",
    "spec_ratio",
    "is_https",
    "slash_cnt",
    "entropy",
    "path_len",
    "query_len"
]


def normalize_url(url):
    """
    Validate and normalize an HTTP or HTTPS URL.
    """

    if not isinstance(url, str):
        raise ValueError("URL must be a string")

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    if any(c.isspace() for c in url):
        raise ValueError("URL contains whitespace")

    if "\\" in url:
        raise ValueError("URL contains backslashes")

    if "://" not in url:
        url = "http://" + url

    parsed = urlsplit(url)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Unsupported URL scheme")

    if not parsed.hostname:
        raise ValueError("Invalid hostname")

    # Validate the port if present.
    _ = parsed.port

    return url


def calculate_entropy(text):
    """
    Calculate Shannon entropy.
    """

    if not text:
        return 0.0

    frequencies = Counter(text)
    total = len(text)

    return -sum(
        (count / total) * math.log2(count / total)
        for count in frequencies.values()
    )


def check_ip_address(hostname):
    """
    Detect IPv4 or IPv6 addresses.
    """

    try:
        ipaddress.ip_address(hostname)
        return 1

    except ValueError:
        return 0


def get_domain_group(url):
    """
    Return a domain group for dataset splitting.
    """

    url = normalize_url(url)
    hostname = urlsplit(url).hostname.lower().rstrip(".")

    if check_ip_address(hostname):
        return hostname

    extracted = extract_domain(hostname)

    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"

    return hostname


def extract_features(url):
    """
    Extract numerical features without visiting
    the destination website.
    """

    url = normalize_url(url)

    parsed = urlsplit(url)

    hostname = parsed.hostname.lower().rstrip(".")

    ip_flag = check_ip_address(hostname)

    domain_info = extract_domain(hostname)

    tld = domain_info.suffix if not ip_flag else ""

    subdomain = (
        domain_info.subdomain if not ip_flag else ""
    )

    subdomain_count = len(
        [part for part in subdomain.split(".") if part]
    )

    url_length = len(url)

    letter_count = sum(c.isalpha() for c in url)

    digit_count = sum(c.isdigit() for c in url)

    special_count = sum(
        not (c.isalpha() or c.isdigit())
        for c in url
    )

    features = {
        "url_len": url_length,
        "dom_len": len(hostname),
        "is_ip": ip_flag,
        "tld_len": len(tld),
        "subdom_cnt": subdomain_count,

        "letter_cnt": letter_count,
        "digit_cnt": digit_count,
        "special_cnt": special_count,

        "eq_cnt": url.count("="),
        "qm_cnt": url.count("?"),
        "amp_cnt": url.count("&"),
        "dot_cnt": url.count("."),
        "dash_cnt": url.count("-"),
        "under_cnt": url.count("_"),

        "letter_ratio": letter_count / url_length,
        "digit_ratio": digit_count / url_length,
        "spec_ratio": special_count / url_length,

        "is_https": int(
            parsed.scheme.lower() == "https"
        ),

        "slash_cnt": url.count("/"),

        "entropy": calculate_entropy(url),

        "path_len": len(parsed.path),
        "query_len": len(parsed.query)
    }

    return features


if __name__ == "__main__":

    test_url = "https://www.example.com"

    result = extract_features(test_url)

    print("Extracted URL features:\n")

    for feature, value in result.items():
        print(f"{feature}: {value}")

    print("\nTotal features:", len(result))