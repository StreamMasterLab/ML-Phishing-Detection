
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.feature_extraction import (
    normalize_url,
    get_domain_group
)

DATA_DIR = ROOT / "data/processed/v2"
MODERN_DIR = ROOT / "data/raw/modern"
OUTPUT_DIR = ROOT / "data/processed/v2_1"

RANDOM_STATE = 42

MAX_LEGITIMATE_PER_DOMAIN = 200
MAX_PHISHING_PER_DOMAIN = 20

def load_candidates(filename, expected_label):

    df = pd.read_csv(
        MODERN_DIR / filename
    )

    label_column = (
        "candidate_label"
        if "candidate_label" in df.columns
        else "label"
    )

    if not df[label_column].eq(
        expected_label
    ).all():

        raise ValueError(
            f"Unexpected labels in {filename}"
        )

    result = pd.DataFrame({

        "url": df["url"].map(normalize_url),

        "candidate_label": df[label_column].astype(int),

        "source": df["source"],

        "source_file": filename,

        "collection_method": df["collection_method"],

        "collected_at": df["collected_at"],

        "label_verified": False,

        "review_status": "pending"
    })

    result["domain_group"] = (
        result["url"].map(get_domain_group)
    )

    return result

def limit_domains(df, maximum):

    selected = []

    for domain, group in df.groupby(
        "domain_group"
    ):

        sample = group.sample(
            n=min(len(group), maximum),
            random_state=RANDOM_STATE
        )

        selected.append(sample)

    if not selected:
        return df.iloc[0:0].copy()

    return pd.concat(
        selected,
        ignore_index=True
    )

def main():

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("===== V2.1 CANDIDATE PREPARATION =====")

    train = pd.read_csv(
        DATA_DIR / "train.csv"
    )

    validation = pd.read_csv(
        DATA_DIR / "validation.csv"
    )

    test = pd.read_csv(
        DATA_DIR / "test.csv"
    )

    protected_domains = (
        set(validation["domain_group"])
        | set(test["domain_group"])
    )

    existing_urls = (
        set(train["url"])
        | set(validation["url"])
        | set(test["url"])
    )

    legitimate = load_candidates(
        "legitimate_candidates.csv",
        0
    )

    expanded = load_candidates(
        "legitimate_expanded.csv",
        0
    )

    phishing = load_candidates(
        "phishing_candidates.csv",
        1
    )

    candidates = pd.concat(
        [legitimate, expanded, phishing],
        ignore_index=True
    )

    print(
        "Initial candidates:",
        len(candidates)
    )

    # Remove conflicting candidate labels.

    label_counts = (
        candidates.groupby("url")
        ["candidate_label"].nunique()
    )

    conflicts = set(
        label_counts[label_counts > 1].index
    )

    print(
        "Conflicting URLs:",
        len(conflicts)
    )

    candidates = candidates[
        ~candidates["url"].isin(conflicts)
    ].copy()

    # Prefer expanded records when duplicated.

    candidates = candidates.drop_duplicates(
        subset=["url"],
        keep="last"
    )

    print(
        "After deduplication:",
        len(candidates)
    )

    candidates = candidates[
        ~candidates["url"].isin(existing_urls)
    ].copy()

    candidates = candidates[
        ~candidates["domain_group"].isin(
            protected_domains
        )
    ].copy()

    print(
        "After leakage filtering:",
        len(candidates)
    )

    legitimate = candidates[
        candidates["candidate_label"] == 0
    ].copy()

    phishing = candidates[
        candidates["candidate_label"] == 1
    ].copy()

    legitimate = limit_domains(
        legitimate,
        MAX_LEGITIMATE_PER_DOMAIN
    )

    phishing = limit_domains(
        phishing,
        MAX_PHISHING_PER_DOMAIN
    )

    result = pd.concat(
        [legitimate, phishing],
        ignore_index=True
    )

    result = result.sort_values(
        ["candidate_label", "domain_group", "url"]
    ).reset_index(drop=True)

    if result["url"].duplicated().any():
        raise RuntimeError("Duplicate URLs detected")

    if set(result["url"]) & existing_urls:
        raise RuntimeError("URL leakage detected")

    if set(result["domain_group"]) & protected_domains:
        raise RuntimeError("Domain leakage detected")

    output_path = (
        OUTPUT_DIR / "candidate_review.csv"
    )

    if output_path.exists():

        raise FileExistsError(
            "Candidate review file already exists. "
            "Preserve existing review decisions "
            "before regenerating."
        )

    result.to_csv(
        output_path,
        index=False
    )

    print("\n===== FINAL CANDIDATE SUMMARY =====")

    print("Total candidates:", len(result))

    print(
        "Legitimate candidates:",
        len(legitimate)
    )

    print(
        "Phishing candidates:",
        len(phishing)
    )

    print(
        "Legitimate domain groups:",
        legitimate["domain_group"].nunique()
    )

    print(
        "Phishing domain groups:",
        phishing["domain_group"].nunique()
    )

    print(
        "Verified labels:",
        result["label_verified"].sum()
    )

    print("\nSource distribution:")

    print(
        result.groupby(
            ["candidate_label", "source"]
        ).size().to_string()
    )

    print("\nSaved:", output_path)

    print("\nCandidate preparation completed.")

    print(
        "Candidates require label review "
        "before training."
    )

if __name__ == "__main__":
    main()