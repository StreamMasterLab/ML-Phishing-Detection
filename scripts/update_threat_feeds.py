import argparse
import csv
import logging
import json

import requests

from pathlib import Path
from datetime import datetime, timezone

from src.threat_intelligence import ThreatIntelligence

PROJECT_ROOT = Path(__file__).resolve().parent.parent

LOG_PATH = PROJECT_ROOT / "logs"

REPORT_PATH = PROJECT_ROOT / "reports" / "metrics"

FEED_PATH = (
    PROJECT_ROOT
    / "data"
    / "external"
    / "threat_feeds"
)

LOG_PATH.mkdir(parents=True, exist_ok=True)

REPORT_PATH.mkdir(parents=True, exist_ok=True)

FEED_PATH.mkdir(parents=True, exist_ok=True)

logging.basicConfig(

    level=logging.INFO,

    format="%(asctime)s - %(levelname)s - %(message)s",

    handlers=[

        logging.FileHandler(
            LOG_PATH / "threat_updates.log",
            encoding="utf-8"
        ),

        logging.StreamHandler()
    ]
)

OPENPHISH_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"

def download_openphish():

    logging.info("Downloading OpenPhish feed")

    response = requests.get(
        OPENPHISH_URL,
        headers={
            "User-Agent":
                "MCA-PhishingDetection-Research/1.0"
        },
        timeout=(10, 60),
        allow_redirects=False
    )

    logging.info(
        "HTTP status: %s",
        response.status_code
    )

    if response.status_code != 200:
        raise RuntimeError(
            f"Feed returned HTTP {response.status_code}"
        )

    urls = [
        line.strip()
        for line in response.text.splitlines()
        if line.strip().startswith(
            ("http://", "https://")
        )
    ]

    urls = list(dict.fromkeys(urls))

    if not urls:
        raise ValueError(
            "OpenPhish returned no valid URL records"
        )

    logging.info(
        "Downloaded %s unique URL records",
        len(urls)
    )

    return urls
def load_phishtank_csv(csv_path):

    csv_path = Path(csv_path)

    urls = []

    with open(

        csv_path,

        "r",

        encoding="utf-8-sig",

        newline=""

    ) as file:

        reader = csv.DictReader(file)

        required = {
            "url",
            "verified",
            "online"
        }

        if not required.issubset(
            reader.fieldnames or []
        ):

            raise ValueError(
                "Unexpected PhishTank CSV format"
            )

        for row in reader:

            verified = (
                row.get("verified") or ""
            ).strip().lower()

            online = (
                row.get("online") or ""
            ).strip().lower()

            url = row.get("url")

            if (
                verified == "yes"
                and online == "yes"
                and url
            ):

                urls.append(url.strip())

    if not urls:

        raise ValueError(
            "No verified online records found"
        )

    return urls

def save_summary(engine, results):

    summary = {

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "updates": results,

        "database_statistics":
            engine.get_statistics(),

        "feed_status":
            engine.get_feed_status()
    }

    with open(

        REPORT_PATH / "threat_feed_summary.json",

        "w",

        encoding="utf-8"

    ) as file:

        json.dump(

            summary,

            file,

            indent=4
        )

    return summary

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(

        "--openphish",

        action="store_true"
    )

    args = parser.parse_args()

    if not args.openphish:

        parser.error(
            "Select --openphish to update the feed"
        )

    engine = ThreatIntelligence()

    results = []

    failed = False

    try:

        urls = download_openphish()

        result = engine.replace_source(

            urls,

            "OpenPhish"
        )

        results.append(result)

        logging.info(
            "OpenPhish update successful: %s",
            result
        )

    except Exception as error:

        failed = True

        logging.exception(
        "OpenPhish update failed: %s",
        str(error)
    )

    summary = save_summary(
        engine,
        results
    )

    print(
        json.dumps(summary, indent=4)
    )

    return 1 if failed else 0

if __name__ == "__main__":

    raise SystemExit(main())