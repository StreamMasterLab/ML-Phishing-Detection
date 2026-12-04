
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd


ROOT = Path(__file__).resolve().parents[2]

DB_PATH = (
    ROOT / "data/external/threat_database/threats.db"
)

OUTPUT_PATH = (
    ROOT / "data/raw/modern/phishing_candidates.csv"
)


def collect_phishing():

    if not DB_PATH.exists():
        raise FileNotFoundError(DB_PATH)

    with sqlite3.connect(
        DB_PATH.resolve().as_uri() + "?mode=ro",
        uri=True
    ) as conn:

        df = pd.read_sql_query(
            """
            SELECT
                url_hash,
                url,
                domain,
                source,
                first_seen,
                last_seen
            FROM threats
            """,
            conn
        )

    print("Original records:", len(df))

    df = df.dropna(
        subset=["url", "source"]
    ).copy()

    df["url"] = df["url"].str.strip()

    df = df[df["url"] != ""].copy()

    df = df.drop_duplicates(
        subset=["url", "source"]
    ).copy()

    # Candidate label, pending source verification.
    df["label"] = 1
    df["label_verified"] = False

    df["collected_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    df["collection_method"] = (
        "existing_threat_database"
    )

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(OUTPUT_PATH, index=False)

    print("\nCollection completed")
    print("Candidate records:", len(df))
    print("Unique URLs:", df["url"].nunique())
    print("Unique domains:", df["domain"].nunique())

    print("\nSource distribution:")
    print(df["source"].value_counts())

    print("\nObservation date range:")
    print("First seen:", df["first_seen"].min())
    print("Last seen:", df["last_seen"].max())

    print("\nSaved to:", OUTPUT_PATH)


if __name__ == "__main__":
    collect_phishing()
