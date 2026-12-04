
import sys
from pathlib import Path
from datetime import datetime, timezone

import pandas as pd

from tranco import Tranco

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.feature_extraction import (
    get_domain_group
)


OUTPUT_PATH = (
    ROOT / "data/raw/modern/domain_candidates.csv"
)

CACHE_PATH = (
    ROOT / "data/external/research/tranco_cache"
)

TOTAL_DOMAINS = 5000


def main():

    CACHE_PATH.mkdir(
        parents=True,
        exist_ok=True
    )

    tranco = Tranco(
        cache=True,
        cache_dir=str(CACHE_PATH)
    )

    ranking = tranco.list()

    domains = ranking.top(TOTAL_DOMAINS)

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    records = []

    for rank, domain in enumerate(
        domains, start=1
    ):

        try:
            domain = domain.strip().lower()

            domain_group = get_domain_group(
                f"https://{domain}/"
            )

            records.append({
                "rank": rank,
                "domain": domain,
                "domain_group": domain_group,
                "source": "Tranco",
                "list_id": ranking.list_id,
                "collected_at": timestamp,
                "label_verified": False
            })

        except (ValueError, TypeError):
            continue

    if not records:
        raise ValueError(
            "No valid domain candidates collected"
        )

    df = pd.DataFrame(records)

    df = df.drop_duplicates(
        subset=["domain"]
    )

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(
        OUTPUT_PATH,
        index=False
    )

    print("\n===== DOMAIN COLLECTION =====")

    print("Tranco list ID:", ranking.list_id)

    print("Collected domains:", len(df))

    print(
        "Unique domain groups:",
        df["domain_group"].nunique()
    )

    print("Collection time:", timestamp)

    print("\nSaved to:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
