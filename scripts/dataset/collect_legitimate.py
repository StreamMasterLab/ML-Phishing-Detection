
import gzip
import time
import xml.etree.ElementTree as ET

from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit

import pandas as pd
import requests


ROOT = Path(__file__).resolve().parents[2]

OUTPUT_PATH = (
    ROOT / "data/raw/modern/legitimate_candidates.csv"
)

MAX_PER_SOURCE = 1000
MAX_SITEMAPS = 20

SOURCES = [
    ("python.org", "programming"),
    ("developer.mozilla.org", "documentation"),
    ("learn.microsoft.com", "documentation"),
    ("www.gov.uk", "government"),
    ("wordpress.org", "technology"),
]

HEADERS = {
    "User-Agent": "AcademicURLResearch/1.0"
}


def allowed_url(url, domain):
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""

        return (
            parsed.scheme == "https"
            and (
                host == domain
                or host.endswith("." + domain)
            )
        )
    except ValueError:
        return False


def fetch(url):
    response = requests.get(
        url,
        headers=HEADERS,
        timeout=30
    )
    response.raise_for_status()
    return response.content


def discover_sitemaps(domain):
    robots_url = f"https://{domain}/robots.txt"

    try:
        content = fetch(robots_url).decode(
            "utf-8", errors="replace"
        )

        sitemaps = [
            line.split(":", 1)[1].strip()
            for line in content.splitlines()
            if line.lower().startswith("sitemap:")
        ]

        if sitemaps:
            return sitemaps

    except requests.RequestException:
        pass

    return [f"https://{domain}/sitemap.xml"]


def collect_source(domain, category):
    records = []
    visited = set()
    seen_urls = set()

    queue = discover_sitemaps(domain)

    while (
        queue
        and len(records) < MAX_PER_SOURCE
        and len(visited) < MAX_SITEMAPS
    ):
        sitemap = queue.pop(0)

        if sitemap in visited:
            continue

        if not allowed_url(sitemap, domain):
            continue

        visited.add(sitemap)

        try:
            content = fetch(sitemap)

            if content.startswith(b"\x1f\x8b"):
                content = gzip.decompress(content)

            root = ET.fromstring(content)

            tag = root.tag.split("}")[-1]

            locations = [
                node.text.strip()
                for node in root.findall(".//{*}loc")
                if node.text
            ]

            if tag == "sitemapindex":
                queue.extend(locations)

            elif tag == "urlset":

                for url in locations:

                    if not allowed_url(url, domain):
                        continue

                    if url in seen_urls:
                        continue

                    seen_urls.add(url)

                    records.append({
                        "url": url,
                        "domain": urlsplit(url).hostname,
                        "source": domain,
                        "category": category,
                        "source_sitemap": sitemap,
                        "label": 0,
                        "label_verified": False,
                        "collected_at": datetime.now(
                            timezone.utc
                        ).isoformat(),
                        "collection_method": "official_sitemap"
                    })

                    if len(records) >= MAX_PER_SOURCE:
                        break

        except Exception as error:
            print(f"Skipped sitemap: {error}")

        time.sleep(1)

    return records


def main():
    all_records = []

    for domain, category in SOURCES:

        print(f"\nCollecting from: {domain}")

        records = collect_source(
            domain, category
        )

        all_records.extend(records)

        print("Collected:", len(records))

    if not all_records:
        print("No records collected.")
        return

    df = pd.DataFrame(all_records)

    df = df.drop_duplicates(
        subset=["url"]
    )

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(OUTPUT_PATH, index=False)

    print("\nCollection completed")
    print("Total unique URLs:", len(df))

    print("\nSource distribution:")
    print(df["source"].value_counts())

    print("\nCategory distribution:")
    print(df["category"].value_counts())

    print("\nSaved to:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
