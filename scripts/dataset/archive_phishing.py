
import sys
import sqlite3
import hashlib
from pathlib import Path
from datetime import datetime, timezone

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.feature_extraction import (
    normalize_url,
    get_domain_group
)


FEED_URL = (
    "https://raw.githubusercontent.com/"
    "openphish/public_feed/refs/heads/main/feed.txt"
)

ARCHIVE_PATH = (
    ROOT / "data/external/research/phishing_archive.db"
)


def initialize_database(conn):

    conn.execute("""
        CREATE TABLE IF NOT EXISTS phishing_archive (
            url_hash TEXT NOT NULL,
            url TEXT NOT NULL,
            domain_group TEXT NOT NULL,
            source TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            observation_count INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (url_hash, source)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS collection_history (
            collected_at TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            feed_hash TEXT NOT NULL,
            downloaded_count INTEGER NOT NULL,
            valid_count INTEGER NOT NULL,
            new_count INTEGER NOT NULL
        )
    """)


def download_feed():

    response = requests.get(
        FEED_URL,
        headers={
            "User-Agent": "MCA-PhishingResearch/2.0"
        },
        timeout=(10, 60),
        allow_redirects=False
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"HTTP status: {response.status_code}"
        )

    urls = list(dict.fromkeys(
        line.strip()
        for line in response.text.splitlines()
        if line.strip().startswith(
            ("http://", "https://")
        )
    ))

    if not urls:
        raise ValueError("Empty phishing feed")

    feed_hash = hashlib.sha256(
        response.content
    ).hexdigest()

    return urls, feed_hash


def main():

    urls, feed_hash = download_feed()

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    ARCHIVE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    records = {}

    for raw_url in urls:

        try:
            url = normalize_url(raw_url)

            domain = get_domain_group(url)

            url_hash = hashlib.sha256(
                url.encode("utf-8")
            ).hexdigest()

            records[url_hash] = (
                url_hash,
                url,
                domain,
                "OpenPhish",
                timestamp,
                timestamp
            )

        except (ValueError, TypeError):
            continue

    if not records:
        raise ValueError("No valid URL records")

    with sqlite3.connect(ARCHIVE_PATH) as conn:

        initialize_database(conn)

        before = conn.execute("""
            SELECT COUNT(*) FROM phishing_archive
        """).fetchone()[0]

        conn.executemany("""
            INSERT INTO phishing_archive (
                url_hash,
                url,
                domain_group,
                source,
                first_seen,
                last_seen
            )
            VALUES (?, ?, ?, ?, ?, ?)

            ON CONFLICT(url_hash, source)
            DO UPDATE SET
                last_seen = excluded.last_seen,
                observation_count =
                    observation_count + 1
        """, list(records.values()))

        after = conn.execute("""
            SELECT COUNT(*) FROM phishing_archive
        """).fetchone()[0]

        unique_domains = conn.execute("""
            SELECT COUNT(DISTINCT domain_group)
            FROM phishing_archive
        """).fetchone()[0]

        new_count = after - before

        conn.execute("""
            INSERT INTO collection_history
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            timestamp,
            "OpenPhish",
            feed_hash,
            len(urls),
            len(records),
            new_count
        ))

        conn.commit()

    print("\n===== COLLECTION SUMMARY =====")
    print("Downloaded URLs:", len(urls))
    print("Valid unique URLs:", len(records))
    print("New archived URLs:", new_count)
    print("Previously archived:", len(records) - new_count)
    print("Total archived URLs:", after)
    print("Unique domain groups:", unique_domains)
    print("Collection time:", timestamp)
    print("Archive:", ARCHIVE_PATH)


if __name__ == "__main__":
    main()
