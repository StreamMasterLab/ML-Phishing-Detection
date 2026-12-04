
import sys
import time
from pathlib import Path
from itertools import combinations

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.feature_extraction import (
    normalize_url,
    get_domain_group
)

from src.feature_extraction_v2 import (
    extract_features,
    FEATURE_COLUMNS
)

INPUT_DIR = ROOT / "data/processed"
OUTPUT_DIR = ROOT / "data/processed/v2"

SPLITS = ["train", "validation", "test"]


def load_dataset(name):

    path = INPUT_DIR / f"{name}.csv"

    df = pd.read_csv(path)

    required = {"url", "label"}

    if not required.issubset(df.columns):
        raise ValueError(
            f"Missing required columns in {name}"
        )

    df = df[["url", "label"]].copy()

    if df.isna().any().any():
        raise ValueError(
            f"Missing values in {name}"
        )

    if not df["label"].isin([0, 1]).all():
        raise ValueError(
            f"Invalid labels in {name}"
        )

    df["label"] = df["label"].astype(int)

    df["url"] = df["url"].map(normalize_url)

    df["domain_group"] = (
        df["url"].map(get_domain_group)
    )

    if df["url"].duplicated().any():
        raise ValueError(
            f"Duplicate normalized URLs in {name}"
        )

    return df


def check_leakage(datasets):

    print("\n===== DATA LEAKAGE CHECK =====")

    for first, second in combinations(SPLITS, 2):

        a = datasets[first]
        b = datasets[second]

        url_overlap = (
            set(a["url"])
            & set(b["url"])
        )

        domain_overlap = (
            set(a["domain_group"])
            & set(b["domain_group"])
        )

        print(f"\n{first} vs {second}")
        print("URL overlap:", len(url_overlap))
        print("Domain overlap:", len(domain_overlap))

        if url_overlap or domain_overlap:

            raise RuntimeError(
                f"Data leakage detected: "
                f"{first} vs {second}"
            )

    print("\nLeakage checks passed.")


def prepare_split(name, df):

    start = time.perf_counter()

    records = []

    print(f"\nPreparing: {name}")
    print("Total URLs:", len(df))

    for i, row in enumerate(
        df.itertuples(index=False),
        start=1
    ):

        try:

            features = extract_features(row.url)

            if list(features.keys()) != FEATURE_COLUMNS:

                raise ValueError(
                    "Feature column mismatch"
                )

            values = np.asarray(
                list(features.values()),
                dtype=float
            )

            if not np.isfinite(values).all():

                raise ValueError(
                    "Non-finite feature values"
                )

            records.append({
                "url": row.url,
                "domain_group": row.domain_group,
                **features,
                "label": row.label
            })

        except Exception as error:

            raise RuntimeError(
                f"{name}: feature extraction "
                f"failed at row {i}: {error}"
            ) from error

        if i % 10000 == 0:

            print(
                f"Processed: {i}/{len(df)}"
            )

    columns = [
        "url",
        "domain_group",
        *FEATURE_COLUMNS,
        "label"
    ]

    result = pd.DataFrame(
        records,
        columns=columns
    )

    if len(result) != len(df):

        raise RuntimeError(
            "Dataset row count mismatch"
        )

    output_path = OUTPUT_DIR / f"{name}.csv"

    temporary = output_path.with_suffix(".tmp")

    result.to_csv(
        temporary,
        index=False
    )

    temporary.replace(output_path)

    elapsed = time.perf_counter() - start

    print("\nShape:", result.shape)
    print("Features:", len(FEATURE_COLUMNS))

    print("\nLabel distribution:")
    print(result["label"].value_counts())

    print("Missing values:", result.isna().sum().sum())

    print(
        "Processing time:",
        round(elapsed, 2),
        "seconds"
    )

    print("Saved:", output_path)

    return result


def main():

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("===== MODEL V2 DATA PREPARATION =====")

    print("Feature count:", len(FEATURE_COLUMNS))

    if len(FEATURE_COLUMNS) != 37:

        raise ValueError(
            "Expected 37 V2 features"
        )

    datasets = {
        name: load_dataset(name)
        for name in SPLITS
    }

    check_leakage(datasets)

    summary = []

    for name in SPLITS:

        result = prepare_split(
            name,
            datasets[name]
        )

        summary.append({
            "dataset": name,
            "rows": len(result),
            "features": len(FEATURE_COLUMNS),
            "class_0": int(
                (result["label"] == 0).sum()
            ),
            "class_1": int(
                (result["label"] == 1).sum()
            ),
            "domain_groups":
                result["domain_group"].nunique()
        })

    summary_df = pd.DataFrame(summary)

    summary_df.to_csv(
        OUTPUT_DIR / "dataset_summary.csv",
        index=False
    )

    print("\n===== FINAL SUMMARY =====")

    print(
        summary_df.to_string(index=False)
    )

    print("\nV2 dataset preparation completed.")


if __name__ == "__main__":
    main()
