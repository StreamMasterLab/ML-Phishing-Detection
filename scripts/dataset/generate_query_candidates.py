
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlencode

import pandas as pd


ROOT = Path(__file__).resolve().parents[2]

OUTPUT_PATH = (
    ROOT / "data/raw/modern/query_candidates.csv"
)

TOPICS = [
    "python programming",
    "machine learning",
    "data science",
    "artificial intelligence",
    "database management",
    "computer networks",
    "software engineering",
    "web development",
    "cloud computing",
    "cyber security",
    "random forest",
    "logistic regression",
    "deep learning",
    "natural language processing",
    "operating systems",
    "data structures",
    "java programming",
    "research methodology",
    "statistics",
    "computer architecture"
]

YEARS = range(2020, 2027)

SOURCES = [
    ("https://www.google.com/search", "q", "search"),
    ("https://www.bing.com/search", "q", "search"),
    ("https://github.com/search", "q", "development"),
    ("https://stackoverflow.com/search", "q", "development"),
    ("https://en.wikipedia.org/w/index.php", "search", "education"),
    ("https://www.amazon.in/s", "k", "ecommerce")
]


def main():

    records = []

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    for base, parameter, category in SOURCES:

        for topic in TOPICS:

            queries = [topic]

            queries.extend(
                f"{topic} {year}"
                for year in YEARS
            )

            for query in queries:

                url = (
                    base + "?" +
                    urlencode({parameter: query})
                )

                records.append({
                    "url": url,
                    "source": base,
                    "category": category,
                    "label": 0,
                    "label_verified": False,
                    "collected_at": timestamp,
                    "collection_method": "synthetic_query",
                    "synthetic": True
                })

    df = pd.DataFrame(records)

    df = df.drop_duplicates(
        subset=["url"]
    )

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(OUTPUT_PATH, index=False)

    print("Generated candidates:", len(df))

    print("\nSource distribution:")
    print(df["source"].value_counts())

    print("\nAverage URL length:")
    print(df["url"].str.len().mean())

    print("\nURLs containing digits (%):")
    print(
        df["url"].str.contains(r"\d").mean() * 100
    )

    print("\nQuery coverage (%):")
    print(
        df["url"].str.contains(
            "?", regex=False
        ).mean() * 100
    )

    print("\nSaved to:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
