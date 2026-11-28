from src.threat_rules import prepare_threat_urls

def test_valid_url():

    urls = ["https://example.test/login"]

    assert prepare_threat_urls(urls) == urls

def test_duplicate_urls():

    urls = [
        "https://example.test/login",
        "https://example.test/login"
    ]

    assert len(prepare_threat_urls(urls)) == 1

def test_invalid_scheme():

    assert prepare_threat_urls(
        ["ftp://example.test"]
    ) == []

def test_empty_url():

    assert prepare_threat_urls([""]) == []

def test_missing_hostname():

    assert prepare_threat_urls(
        ["https:///login"]
    ) == []

def test_fragment_removal():

    assert prepare_threat_urls(
        ["https://example.test/login#section"]
    ) == ["https://example.test/login"]

def test_credentials_rejected():

    assert prepare_threat_urls(
        ["https://user:password@example.test"]
    ) == []

def test_maximum_rules():

    urls = [
        f"https://example.test/page/{i}"
        for i in range(1500)
    ]

    assert len(prepare_threat_urls(urls)) == 1000