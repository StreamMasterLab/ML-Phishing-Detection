
import sys
import json
import time
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.feature_extraction import (
    normalize_url,
    get_domain_group
)

from urllib.parse import urlsplit


DOMAIN_PATH = (
    ROOT / "data/raw/modern/domain_candidates.csv"
)

OUTPUT_PATH = (
    ROOT / "data/raw/modern/commoncrawl_pilot.csv"
)

INDEX_URL = (
    "https://index.commoncrawl.org/collinfo.json"
)

DOMAIN_LIMIT = 5
URL_LIMIT = 20
REQUEST_DELAY = 15
RANDOM_STATE = 42

HEADERS = {
    "User-Agent": "MCA-PhishingResearch/2.0"
}


def get_latest_index(session):

    response = session.get(
        INDEX_URL,
        headers=HEADERS,
        timeout=60
    )

    response.raise_for_status()

    indexes = response.json()

    if not indexes:
        raise ValueError("No crawl indexes available")

    latest = indexes[0]

    return latest["id"], latest["cdx-api"]


def collect_domain(session, endpoint, domain):

    params = {
         "url": f"{domain}/*",
    "output": "json",
    "limit": URL_LIMIT * 3
    }

    records = {}
    expected_group = get_domain_group(
        f"https://{domain}/"
    )

    with session.get(
        endpoint,
        params=params,
        headers=HEADERS,
        timeout=(10, 60),
        stream=True,
        allow_redirects=False
    ) as response:

        if response.status_code == 404:
            return []

        response.raise_for_status()

        for line in response.iter_lines():

            if not line:
                continue

            try:
                item = json.loads(line)

                url = normalize_url(item["url"])

                parsed = urlsplit(url)

                if parsed.username or parsed.password:
                    continue

                if len(url) > 8192:
                    continue

                # Avoid retaining potentially sensitive
                # query strings in this initial pilot.
                if parsed.query or parsed.fragment:
                    continue

                group = get_domain_group(url)

                if group != expected_group:
                    continue

                if item.get("status") != "200":
                    continue
                if item.get("mime") != "text/html":
                    continue

                records[url] = {
                    "url": url,
                    "domain_group": group,
                    "source": "CommonCrawl",
                    "capture_timestamp": item.get(
                        "timestamp"
                    ),
                    "http_status": item.get("status"),
                    "mime": item.get("mime"),
                    "warc_filename": item.get("filename"),
                    "warc_offset": item.get("offset"),
                    "label_verified": False,
                    "collection_method": "crawl_index"
                }

                if len(records) >= URL_LIMIT:
                    break

            except (ValueError, TypeError, KeyError):
                continue

    return list(records.values())


def main():

    domains = pd.read_csv(DOMAIN_PATH)

    selected = domains.sample(
        n=min(DOMAIN_LIMIT, len(domains)),
        random_state=RANDOM_STATE
    )

    all_records = []

    with requests.Session() as session:

        index_id, endpoint = get_latest_index(
            session
        )

        print("Common Crawl index:", index_id)
        print("Selected domains:", len(selected))

        time.sleep(REQUEST_DELAY)

        for i, row in enumerate(
            selected.itertuples(index=False),
            start=1
        ):

            print(
                f"\n[{i}/{len(selected)}] {row.domain}"
            )

            try:
                records = collect_domain(
                    session,
                    endpoint,
                    row.domain
                )

            except requests.HTTPError as error:

                status = (
                    error.response.status_code
                    if error.response is not None
                    else None
                )

                print("HTTP error:", status)

                if status in (429, 503, 504):
                    print("Service unavailable. Stopping pilot.")
                    break

                time.sleep(REQUEST_DELAY)
                continue

            except requests.RequestException as error:

                print("Connection error:", error)
                break

            timestamp = datetime.now(
                timezone.utc
            ).isoformat()

            for record in records:

                record["crawl_index"] = index_id
                record["tranco_list_id"] = row.list_id
                record["tranco_rank"] = row.rank
                record["collected_at"] = timestamp

            all_records.extend(records)

            print("Collected:", len(records))

            time.sleep(REQUEST_DELAY)

    if not all_records:
        print("No URL candidates collected.")
        return

    df = pd.DataFrame(all_records)

    df = df.drop_duplicates(subset=["url"])

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(OUTPUT_PATH, index=False)

    print("\n===== COMMON CRAWL SUMMARY =====")

    print("Total unique URLs:", len(df))

    print(
        "Unique domain groups:",
        df["domain_group"].nunique()
    )

    print(
        "Average URL length:",
        round(df["url"].str.len().mean(), 2)
    )

    print(
        "URLs containing digits (%):",
        round(
            df["url"].str.contains(r"\d").mean() * 100,
            2
        )
    )

    print("\nSaved to:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
