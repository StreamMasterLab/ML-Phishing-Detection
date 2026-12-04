
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.model_selection import GroupShuffleSplit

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

BASE_DIR = ROOT / "data/processed/v2"
OUTPUT_DIR = ROOT / "data/processed/v2_1"

RANDOM_STATE = 42
HOLDOUT_FRACTION = 0.20

COLUMNS = [
    "url",
    "domain_group",
    *FEATURE_COLUMNS,
    "label"
]


def load_original_split(name):

    df = pd.read_csv(
        BASE_DIR / f"{name}.csv"
    )

    if list(df.columns) != COLUMNS:
        raise ValueError(
            f"Column mismatch in {name}"
        )

    return df


def load_candidates():

    df = pd.read_csv(
        OUTPUT_DIR / "reviewed_candidates.csv"
    )

    df = df[
        df["review_status"].eq(
            "source_supported"
        )
        & df["source_supported"].eq(True)
    ].copy()

    if not df["candidate_label"].isin(
        [0, 1]
    ).all():
        raise ValueError("Invalid candidate labels")

    df["url"] = df["url"].map(
        normalize_url
    )

    df["domain_group"] = df["url"].map(
        get_domain_group
    )

    if df["url"].duplicated().any():
        raise ValueError("Duplicate candidate URLs")

    df["label"] = df[
        "candidate_label"
    ].astype(int)

    return df


def separate_candidates(
    candidates,
    original_domains
):

    training_parts = []
    holdout_parts = []

    for label in [0, 1]:

        subset = candidates[
            candidates["label"] == label
        ].copy()

        # Domains already present in the original
        # training dataset cannot enter the holdout.

        existing = subset[
            subset["domain_group"].isin(
                original_domains
            )
        ]

        new_domains = subset[
            ~subset["domain_group"].isin(
                original_domains
            )
        ]

        if new_domains[
            "domain_group"
        ].nunique() < 2:

            raise ValueError(
                f"Insufficient new domains "
                f"for class {label}"
            )

        splitter = GroupShuffleSplit(
            n_splits=1,
            test_size=HOLDOUT_FRACTION,
            random_state=RANDOM_STATE
        )

        train_idx, holdout_idx = next(
            splitter.split(
                new_domains,
                groups=new_domains["domain_group"]
            )
        )

        training_parts.extend([
            existing,
            new_domains.iloc[train_idx]
        ])

        holdout_parts.append(
            new_domains.iloc[holdout_idx]
        )

    training = pd.concat(
        training_parts,
        ignore_index=True
    )

    holdout = pd.concat(
        holdout_parts,
        ignore_index=True
    )

    # Protect holdout domains across both classes.

    holdout_domains = set(
        holdout["domain_group"]
    )

    training = training[
        ~training["domain_group"].isin(
            holdout_domains
        )
    ].copy()

    return training, holdout


def build_features(df):

    records = []

    for row in df.itertuples(index=False):

        features = extract_features(row.url)

        if list(features.keys()) != FEATURE_COLUMNS:

            raise ValueError(
                "Feature order mismatch"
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

            "label": int(row.label)
        })

    return pd.DataFrame(
        records,
        columns=COLUMNS
    )


def check_leakage(first, second, name):

    url_overlap = (
        set(first["url"])
        & set(second["url"])
    )

    domain_overlap = (
        set(first["domain_group"])
        & set(second["domain_group"])
    )

    print(f"\n{name}")

    print("URL overlap:", len(url_overlap))

    print("Domain overlap:", len(domain_overlap))

    if url_overlap or domain_overlap:

        raise RuntimeError(
            f"Leakage detected: {name}"
        )


def validate_dataset(df, name):

    if list(df.columns) != COLUMNS:

        raise ValueError(
            f"Invalid columns in {name}"
        )

    if df.isna().any().any():

        raise ValueError(
            f"Missing values in {name}"
        )

    if df["url"].duplicated().any():

        raise ValueError(
            f"Duplicate URLs in {name}"
        )

    if not np.isfinite(
        df[FEATURE_COLUMNS].to_numpy(dtype=float)
    ).all():

        raise ValueError(
            f"Invalid features in {name}"
        )

    if set(df["label"].unique()) != {0, 1}:

        raise ValueError(
            f"Both classes required in {name}"
        )


def print_summary(name, df):

    print(f"\n===== {name} =====")

    print("Shape:", df.shape)

    print("Features:", len(FEATURE_COLUMNS))

    print(
        "Domain groups:",
        df["domain_group"].nunique()
    )

    print("\nLabel distribution:")

    print(df["label"].value_counts())

    print(
        "Missing values:",
        df.isna().sum().sum()
    )


def main():

    print("===== V2.1 AUGMENTED DATASET =====")

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    train = load_original_split("train")

    validation = load_original_split(
        "validation"
    )

    test = load_original_split("test")

    candidates = load_candidates()

    print(
        "Original training rows:",
        len(train)
    )

    print(
        "Source-supported candidates:",
        len(candidates)
    )

    original_urls = (
        set(train["url"])
        | set(validation["url"])
        | set(test["url"])
    )

    protected_domains = (
        set(validation["domain_group"])
        | set(test["domain_group"])
    )

    candidates = candidates[
        ~candidates["url"].isin(original_urls)
        & ~candidates["domain_group"].isin(
            protected_domains
        )
    ].copy()

    original_domains = (
        set(train["domain_group"])
        | protected_domains
    )

    new_train, modern_holdout = (
        separate_candidates(
            candidates,
            original_domains
        )
    )

    print(
        "Additional training candidates:",
        len(new_train)
    )

    print(
        "Modern holdout candidates:",
        len(modern_holdout)
    )

    print(
        "Candidates excluded during separation:",
        len(candidates)
        - len(new_train)
        - len(modern_holdout)
    )

    print("\nExtracting additional features...")

    new_train_features = build_features(
        new_train
    )

    holdout_features = build_features(
        modern_holdout
    )

    augmented_train = pd.concat(
        [train, new_train_features],
        ignore_index=True
    )

    augmented_train = augmented_train.sample(
        frac=1,
        random_state=RANDOM_STATE
    ).reset_index(drop=True)

    datasets = {

        "train": augmented_train,

        "validation": validation,

        "test": test,

        "modern_holdout": holdout_features
    }

    for name, df in datasets.items():

        validate_dataset(df, name)

    print("\n===== FINAL LEAKAGE CHECKS =====")

    check_leakage(
        augmented_train,
        validation,
        "Training vs validation"
    )

    check_leakage(
        augmented_train,
        test,
        "Training vs test"
    )

    check_leakage(
        validation,
        test,
        "Validation vs test"
    )

    for name in [
        "train",
        "validation",
        "test"
    ]:

        check_leakage(
            datasets[name],
            holdout_features,
            f"{name} vs modern holdout"
        )

    summary = []

    for name, df in datasets.items():

        output = OUTPUT_DIR / f"{name}.csv"

        temporary = output.with_suffix(".tmp")

        df.to_csv(
            temporary,
            index=False
        )

        temporary.replace(output)

        print_summary(name, df)

        summary.append({

            "dataset": name,

            "rows": len(df),

            "features": len(FEATURE_COLUMNS),

            "class_0": int(
                df["label"].eq(0).sum()
            ),

            "class_1": int(
                df["label"].eq(1).sum()
            ),

            "domain_groups":
                df["domain_group"].nunique()
        })

    # Preserve candidate provenance.

    new_train.to_csv(
        OUTPUT_DIR / "training_candidates.csv",
        index=False
    )

    modern_holdout.to_csv(
        OUTPUT_DIR / "holdout_candidates.csv",
        index=False
    )

    summary_df = pd.DataFrame(summary)

    summary_df.to_csv(
        OUTPUT_DIR / "dataset_summary.csv",
        index=False
    )

    print("\n===== FINAL SUMMARY =====")

    print(
        summary_df.to_string(index=False)
    )

    print(
        "\nAdditional labels are source-supported, "
        "not independently verified."
    )

    print(
        "\nV2.1 dataset preparation completed."
    )


if __name__ == "__main__":
    main()
