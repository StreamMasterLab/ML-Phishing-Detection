
import sys
import gzip
import io
import time
import sqlite3
import random
import xml.etree.ElementTree as ET

from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.feature_extraction import (
    normalize_url,
    get_domain_group
)

SOURCE_PATH = (
    ROOT / "scripts/dataset/legitimate_sources.csv"
)

OUTPUT_PATH = (
    ROOT / "data/raw/modern/legitimate_expanded.csv"
)

CHECKPOINT_PATH = (
    ROOT / "data/raw/modern/legitimate_checkpoint.csv"
)

ARCHIVE_PATH = (
    ROOT / "data/external/research/phishing_archive.db"
)

MAX_PER_DOMAIN = 30
MAX_SITEMAPS = 5
MAX_RESPONSE_SIZE = 10 * 1024 * 1024
REQUEST_DELAY = 2
RANDOM_STATE = 42

HEADERS = {
    "User-Agent": "AcademicURLResearch/2.0"
}


def load_known_threats():

    if not ARCHIVE_PATH.exists():
        raise FileNotFoundError(ARCHIVE_PATH)

    uri = ARCHIVE_PATH.as_uri() + "?mode=ro"

    with sqlite3.connect(uri, uri=True) as conn:

        rows = conn.execute("""
            SELECT url
            FROM phishing_archive
        """).fetchall()

    return {
        normalize_url(row[0])
        for row in rows
    }


def allowed_url(url, domain):

    try:

        parsed = urlsplit(url)

        return (
            parsed.scheme == "https"
            and parsed.hostname == domain
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 443)
            and not parsed.fragment
            and len(url) <= 8192
        )

    except ValueError:
        return False


def fetch(url, domain):

    if not allowed_url(url, domain):
        raise ValueError("URL outside approved host")

    time.sleep(REQUEST_DELAY)

    with requests.get(
        url,
        headers=HEADERS,
        timeout=(10, 30),
        allow_redirects=False,
        stream=True
    ) as response:

        if response.status_code != 200:
            raise ValueError(
                f"HTTP {response.status_code}"
            )

        content = bytearray()

        for chunk in response.iter_content(65536):

            content.extend(chunk)

            if len(content) > MAX_RESPONSE_SIZE:
                raise ValueError("Response too large")

    return bytes(content)


def discover_sitemaps(domain):

    try:

        content = fetch(
            f"https://{domain}/robots.txt",
            domain
        ).decode("utf-8", errors="replace")

        sitemaps = [
            line.split(":", 1)[1].strip()
            for line in content.splitlines()
            if line.lower().startswith("sitemap:")
        ]

        sitemaps = [
            url for url in sitemaps
            if allowed_url(url, domain)
        ]

        if sitemaps:
            return sitemaps

    except (requests.RequestException, ValueError):
        pass

    return [f"https://{domain}/sitemap.xml"]


def collect_source(domain, category, threats):

    records = {}
    visited = set()

    queue = discover_sitemaps(domain)

    rng = random.Random(RANDOM_STATE)

    while queue and len(visited) < MAX_SITEMAPS:

        sitemap = queue.pop(0)

        if sitemap in visited:
            continue

        if not allowed_url(sitemap, domain):
            continue

        visited.add(sitemap)

        try:

            content = fetch(sitemap, domain)

            if content.startswith(b"\x1f\x8b"):

                with gzip.GzipFile(
                    fileobj=io.BytesIO(content)
                ) as file:

                    content = file.read(
                        MAX_RESPONSE_SIZE + 1
                    )

                if len(content) > MAX_RESPONSE_SIZE:
                    raise ValueError(
                        "Decompressed XML too large"
                    )

            if (
                b"<!DOCTYPE" in content.upper()
                or b"<!ENTITY" in content.upper()
            ):
                raise ValueError(
                    "Unsupported XML declaration"
                )

            root = ET.fromstring(content)

            tag = root.tag.split("}")[-1]

            locations = [
                node.text.strip()
                for node in root.findall("./*/{*}loc")
                if node.text
            ]

            rng.shuffle(locations)

            if tag == "sitemapindex":

                queue.extend(locations)

            elif tag == "urlset":

                for raw_url in locations:

                    try:
                        url = normalize_url(raw_url)
                    except (ValueError, TypeError):
                        continue

                    if not allowed_url(url, domain):
                        continue

                    if url in threats:
                        continue

                    if url in records:
                        continue

                    # Exclude potentially sensitive
                    # query strings during this pilot.
                    if urlsplit(url).query:
                        continue

                    records[url] = {
                        "url": url,
                        "domain": domain,
                        "domain_group":
                            get_domain_group(url),
                        "source": domain,
                        "category": category,
                        "source_sitemap": sitemap,
                        "candidate_label": 0,
                        "label_verified": False,
                        "known_threat_match": False,
                        "collected_at":
                            datetime.now(
                                timezone.utc
                            ).isoformat(),
                        "collection_method":
                            "official_sitemap_v2"
                    }

                    if len(records) >= MAX_PER_DOMAIN:
                        break

        except (
            requests.RequestException,
            ValueError,
            ET.ParseError,
            OSError
        ) as error:

            print("Skipped sitemap:", error)

        if len(records) >= MAX_PER_DOMAIN:
            break

    return list(records.values())


def save_records(df, path):

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary = path.with_suffix(".tmp")

    df.to_csv(temporary, index=False)

    temporary.replace(path)


def main():

    sources = pd.read_csv(SOURCE_PATH)

    threats = load_known_threats()

    existing = (
        pd.read_csv(OUTPUT_PATH)
        if OUTPUT_PATH.exists()
        else pd.DataFrame()
    )

    checkpoint = (
        pd.read_csv(CHECKPOINT_PATH)
        if CHECKPOINT_PATH.exists()
        else pd.DataFrame(
            columns=["domain", "collected", "status"]
        )
    )

    completed = set(
        checkpoint.loc[
            checkpoint["status"] == "success",
            "domain"
        ]
    )

    print("Registered sources:", len(sources))
    print("Known threat URLs:", len(threats))
    print("Existing records:", len(existing))

    for i, row in enumerate(
        sources.itertuples(index=False),
        start=1
    ):

        domain = row.domain.strip().lower()

        if domain in completed:
            print("Already collected:", domain)
            continue

        print(
            f"\n[{i}/{len(sources)}] "
            f"{domain} | {row.category}"
        )

        records = collect_source(
            domain,
            row.category,
            threats
        )

        if records:

            existing = pd.concat(
                [existing, pd.DataFrame(records)],
                ignore_index=True
            )

            existing = existing.drop_duplicates(
                subset=["url"]
            )

            existing = (
                existing.groupby(
                    "domain_group",
                    group_keys=False
                )
                .head(MAX_PER_DOMAIN)
                .reset_index(drop=True)
            )

            save_records(existing, OUTPUT_PATH)

        checkpoint = pd.concat(
            [
                checkpoint,
                pd.DataFrame([{
                    "domain": domain,
                    "collected": len(records),
                    "status":
                        "success" if records else "empty"
                }])
            ],
            ignore_index=True
        )

        checkpoint = checkpoint.drop_duplicates(
            subset=["domain"],
            keep="last"
        )

        save_records(
            checkpoint,
            CHECKPOINT_PATH
        )

        print("Collected:", len(records))
        print("Running total:", len(existing))

    print("\n===== COLLECTION SUMMARY =====")

    print("Total unique URLs:", len(existing))

    if not existing.empty:

        print(
            "Unique domain groups:",
            existing["domain_group"].nunique()
        )

        print("\nCategory distribution:")
        print(existing["category"].value_counts())

        print("\nAverage URL length:")
        print(existing["url"].str.len().mean())

        print("\nURLs containing digits (%):")
        print(
            existing["url"]
            .str.contains(r"\d")
            .mean() * 100
        )

    print("\nSource status:")
    print(checkpoint["status"].value_counts())


if __name__ == "__main__":
    main()
