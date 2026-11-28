from urllib.parse import urlsplit, urlunsplit


MAX_RULES = 1000


def prepare_threat_urls(urls):

    valid_urls = set()

    for url in urls:

        try:

            if not isinstance(url, str):
                continue

            url = url.strip()

            if len(url) > 2048:
                continue

            if any(c.isspace() for c in url):
                continue

            if "\\" in url:
                continue

            parsed = urlsplit(url)

            if parsed.scheme not in ("http", "https"):
                continue

            if not parsed.hostname:
                continue

            if parsed.username or parsed.password:
                continue

            _ = parsed.port

            normalized = urlunsplit((
                parsed.scheme,
                parsed.netloc,
                parsed.path or "/",
                parsed.query,
                ""
            ))

            valid_urls.add(normalized)

        except (ValueError, TypeError):

            continue

    return sorted(valid_urls)[:MAX_RULES]