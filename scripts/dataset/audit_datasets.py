
import sys
from pathlib import Path
from itertools import combinations

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.feature_extraction import (
    normalize_url,
    get_domain_group
)

DATASETS = {
    "original":
        ROOT / "data/raw/Dataset.csv",

    "modern_legitimate":
        ROOT / "data/raw/modern/legitimate_candidates.csv",

    "modern_phishing":
        ROOT / "data/raw/modern/phishing_candidates.csv",

    "synthetic_query":
        ROOT / "data/raw/modern/query_candidates.csv"
}

OUTPUT_DIR = ROOT / "reports/v2"

def audit_dataset(name, path):

    print(f"\n===== {name.upper()} =====")

    df = pd.read_csv(path)

    print("Original records:", len(df))
    print("Missing URLs:", df["url"].isna().sum())

    records = []
    invalid = 0

    for row in df.itertuples(index=False):

        try:
            url = normalize_url(row.url)

            domain = get_domain_group(url)

            label = int(row.label)

            if label not in (0, 1):
                raise ValueError("Invalid label")

            records.append({
                "url": url,
                "domain_group": domain,
                "label": label,
                "dataset": name
            })

        except (ValueError, TypeError, OverflowError):
            invalid += 1

    result = pd.DataFrame(
        records,
        columns=[
            "url",
            "domain_group",
            "label",
            "dataset"
        ]
    )

    print("Valid records:", len(result))
    print("Invalid records:", invalid)

    print(
        "Duplicate URLs:",
        result.duplicated("url").sum()
    )

    print(
        "Unique URLs:",
        result["url"].nunique()
    )

    print(
        "Unique domain groups:",
        result["domain_group"].nunique()
    )

    print("\nLabel distribution:")
    print(result["label"].value_counts())

    return result

def main():

    datasets = {}

    for name, path in DATASETS.items():

        if not path.exists():
            raise FileNotFoundError(path)

        datasets[name] = audit_dataset(
            name, path
        )

    print("\n===== CROSS-DATASET OVERLAP =====")

    overlap_records = []

    for first, second in combinations(
        datasets.keys(), 2
    ):

        a = datasets[first]
        b = datasets[second]

        common_urls = (
            set(a["url"])
            & set(b["url"])
        )

        common_domains = (
            set(a["domain_group"])
            & set(b["domain_group"])
        )

        print(f"\n{first} vs {second}")

        print(
            "Overlapping URLs:",
            len(common_urls)
        )

        print(
            "Overlapping domain groups:",
            len(common_domains)
        )

        overlap_records.append({
            "dataset_a": first,
            "dataset_b": second,
            "url_overlap": len(common_urls),
            "domain_overlap": len(common_domains)
        })

    combined = pd.concat(
        datasets.values(),
        ignore_index=True
    )

    conflicts = (
        combined.groupby("url")["label"]
        .nunique()
    )

    conflicting_urls = conflicts[
        conflicts > 1
    ]

    print("\n===== COMBINED AUDIT =====")

    print("Total valid records:", len(combined))

    print(
        "Total unique URLs:",
        combined["url"].nunique()
    )

    print(
        "Total duplicate URL records:",
        combined.duplicated("url").sum()
    )

    print(
        "Total unique domain groups:",
        combined["domain_group"].nunique()
    )

    print(
        "Conflicting URL labels:",
        len(conflicting_urls)
    )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    pd.DataFrame(overlap_records).to_csv(
        OUTPUT_DIR / "dataset_overlap_summary.csv",
        index=False
    )

    print("\nAudit completed.")
    print("Summary saved to:", OUTPUT_DIR)

if __name__ == "__main__":
    main()