
import sys
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.feature_extraction import (
    normalize_url,
    get_domain_group
)

DATA_DIR = ROOT / "data/processed/v2_1"
MODERN_DIR = ROOT / "data/raw/modern"

THREAT_DB = (
    ROOT / "data/external/threat_database/threats.db"
)

ARCHIVE_DB = (
    ROOT / "data/external/research/phishing_archive.db"
)

INPUT_FILE = DATA_DIR / "candidate_review.csv"

OUTPUT_FILE = DATA_DIR / "reviewed_candidates.csv"


def load_threat_urls(path, table):

    if not path.exists():

        print("Database not found:", path)

        return set()

    if table not in {
        "threats",
        "phishing_archive"
    }:
        raise ValueError("Invalid table name")

    uri = path.resolve().as_uri() + "?mode=ro"

    urls = set()

    with sqlite3.connect(uri, uri=True) as conn:

        rows = conn.execute(
            f"SELECT url FROM {table}"
        )

        for (url,) in rows:

            try:
                urls.add(normalize_url(url))

            except (ValueError, TypeError):
                continue

    print(
        f"{table}: {len(urls)} known URLs"
    )

    return urls


def load_sitemap_evidence():

    evidence = set()

    filenames = [
        "legitimate_candidates.csv",
        "legitimate_expanded.csv"
    ]

    for filename in filenames:

        df = pd.read_csv(
            MODERN_DIR / filename
        )

        for row in df.to_dict("records"):

            try:

                url = normalize_url(row["url"])

                parsed = urlsplit(url)

                sitemap = urlsplit(
                    row["source_sitemap"]
                )

                source = str(
                    row["source"]
                ).lower().rstrip(".")

                hostname = (
                    parsed.hostname or ""
                ).lower().rstrip(".")

                sitemap_host = (
                    sitemap.hostname or ""
                ).lower().rstrip(".")

                if parsed.scheme != "https":
                    continue

                if parsed.username is not None:
                    continue

                if parsed.password is not None:
                    continue

                if parsed.port not in (None, 443):
                    continue

                if hostname != source:
                    continue

                if sitemap.scheme != "https":
                    continue

                if sitemap_host != source:
                    continue

                evidence.add(
                    (url, source, filename)
                )

            except (ValueError, TypeError):
                continue

    return evidence


def review_candidate(
    row,
    threat_urls,
    sitemap_evidence
):

    url = normalize_url(row["url"])

    label = int(row["candidate_label"])

    source = str(
        row["source"]
    ).lower().rstrip(".")

    if label == 0:

        if url in threat_urls:

            return (
                "rejected",
                "known_threat_conflict"
            )

        evidence_key = (
            url,
            source,
            row["source_file"]
        )

        if evidence_key in sitemap_evidence:

            return (
                "source_supported",
                "official_sitemap_record"
            )

        return (
            "pending",
            "insufficient_sitemap_evidence"
        )

    if label == 1:

        if (
            source == "openphish"
            and url in threat_urls
        ):

            return (
                "source_supported",
                "known_threat_database_match"
            )

        return (
            "pending",
            "threat_record_not_found"
        )

    return (
        "rejected",
        "invalid_candidate_label"
    )


def main():

    print("===== CANDIDATE LABEL REVIEW =====")

    df = pd.read_csv(INPUT_FILE)

    live_threats = load_threat_urls(
        THREAT_DB,
        "threats"
    )

    archived_threats = load_threat_urls(
        ARCHIVE_DB,
        "phishing_archive"
    )

    threat_urls = (
        live_threats | archived_threats
    )

    sitemap_evidence = (
        load_sitemap_evidence()
    )

    print(
        "Total known threat URLs:",
        len(threat_urls)
    )

    print(
        "Sitemap evidence records:",
        len(sitemap_evidence)
    )

    records = []

    for row in df.to_dict("records"):

        row["url"] = normalize_url(
            row["url"]
        )

        row["domain_group"] = (
            get_domain_group(row["url"])
        )

        status, reason = review_candidate(
            row,
            threat_urls,
            sitemap_evidence
        )

        row["review_status"] = status

        row["review_reason"] = reason

        row["label_verified"] = False

        row["source_supported"] = (
            status == "source_supported"
        )

        records.append(row)

    result = pd.DataFrame(records)

    result.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\n===== REVIEW SUMMARY =====")

    print("Total candidates:", len(result))

    print("\nReview status:")

    print(
        result["review_status"].value_counts()
    )

    print("\nReview reasons:")

    print(
        result["review_reason"].value_counts()
    )

    print("\nLabel and status distribution:")

    print(
        result.groupby([
            "candidate_label",
            "review_status"
        ]).size().to_string()
    )

    supported = result[
        result["source_supported"]
    ]

    print(
        "\nSource-supported candidates:",
        len(supported)
    )

    print(
        "Independently verified labels:",
        result["label_verified"].sum()
    )

    print("\nSaved:", OUTPUT_FILE)

    print("\nCandidate review completed.")


if __name__ == "__main__":
    main()
