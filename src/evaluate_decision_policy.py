import json
import math
import time

from pathlib import Path

import pandas as pd

from src.predict import PhishingPredictor
from src.contextual_security import ContextualSecurityAnalyzer
from src.decision_engine import HybridDecisionEngine


ROOT = Path(__file__).resolve().parent.parent

MODEL_DIRECTORY = ROOT / "models" / "v2_1"

OUTPUT_DIRECTORY = ROOT / "reports" / "decision_policy_v2_2"

POLICIES = [
    "P0_baseline",
    "P1_unrestricted",
    "P2_context_aware",
    "P3_conservative",
    "P4_strict"
]

DATASETS = {
    "original_test": (
        "reports/v2_1/test_comparison.csv",
        "v2_1_score"
    ),
    "modern_holdout": (
        "reports/v2_1/modern_holdout_comparison.csv",
        "v2_1_score"
    ),
    "synthetic_queries": (
        "reports/v2_1/query_comparison.csv",
        "v2_1_score"
    )
}

NO_THREAT = {
    "known_threat": False,
    "fresh_threat_match": False,
    "sources": [],
    "fresh_sources": []
}

ORDINARY_OBSERVATIONS = {
    "NUMERIC_PATH_SEGMENTS",
    "QUERY_PARAMETERS",
    "DIGITS_OUTSIDE_HOSTNAME"
}


def proposed_decisions(
    baseline,
    evidence,
    score,
    context
):
    decisions = {
        policy: baseline
        for policy in POLICIES
    }

    if baseline != "WARN" or evidence != "ml_only":
        return decisions

    decisions["P1_unrestricted"] = "ADVISORY"

    observations = {
        item["code"]
        for item in context["contextual_observations"]
    }

    eligible = (
        context["is_https"]
        and not context["has_security_signals"]
        and context["hostname_digits"] == 0
        and bool(
            observations.intersection(
                ORDINARY_OBSERVATIONS
            )
        )
    )

    if eligible:
        decisions["P2_context_aware"] = "ADVISORY"

        if score < 0.70:
            decisions["P3_conservative"] = "ADVISORY"

        if score < 0.60:
            decisions["P4_strict"] = "ADVISORY"

    return decisions


def evaluate_dataset(
    name,
    filename,
    score_column,
    predictor,
    analyzer
):
    df = pd.read_csv(ROOT / filename)

    required = {
        "url",
        "label",
        "domain_group",
        score_column
    }

    missing = required.difference(df.columns)

    if missing:
        raise ValueError(
            f"Missing columns: {sorted(missing)}"
        )

    if not df["label"].isin([0, 1]).all():
        raise ValueError("Unexpected dataset labels")

    if df["url"].isna().any():
        raise ValueError("Missing URLs")

    records = []

    start = time.perf_counter()

    print("\nEvaluating:", name)
    print("Total URLs:", len(df))

    for index, row in enumerate(
        df.itertuples(index=False),
        start=1
    ):
        url = row.url
        score = float(getattr(row, score_column))

        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError("Invalid cached ML score")

        record = {
            "dataset": name,
            "label": int(row.label),
            "domain_group": row.domain_group,
            "ml_score": score
        }

        try:
            context = analyzer.analyze(url)

            ml_result = {
                "suspicious_prediction":
                    score >= predictor.threshold
            }

            baseline, _ = HybridDecisionEngine.decide(
                ml_result,
                NO_THREAT,
                context
            )

            evidence = HybridDecisionEngine.classify_evidence(
                ml_result,
                NO_THREAT,
                context
            )

            record["evidence_type"] = evidence

            record["high_signals"] = (
                context["high_signal_count"]
            )

            record["medium_signals"] = (
                context["medium_signal_count"]
            )

            record["low_signals"] = (
                context["low_signal_count"]
            )

            record.update(
                proposed_decisions(
                    baseline,
                    evidence,
                    score,
                    context
                )
            )

        except Exception as exc:
            record["evidence_type"] = "analysis_failure"
            record["error_type"] = type(exc).__name__

            for policy in POLICIES:
                record[policy] = "UNABLE_TO_VERIFY"

        records.append(record)

        if index % 1000 == 0:
            print(f"Processed {index}/{len(df)}")

    elapsed = time.perf_counter() - start

    print(f"Completed in {elapsed:.2f} seconds")

    return pd.DataFrame(records)


def percentage(numerator, denominator):
    if denominator == 0:
        return None

    return round(
        numerator / denominator * 100,
        4
    )


def summarize(df):
    summaries = []

    legitimate = df["label"] == 0
    phishing = df["label"] == 1

    warning_decisions = {
        "WARN",
        "BLOCK_CANDIDATE"
    }

    baseline_warning = df["P0_baseline"].isin(
        warning_decisions
    )

    for policy in POLICIES:
        warnings = df[policy].isin(
            warning_decisions
        )

        advisories = df[policy] == "ADVISORY"

        failures = (
            df[policy] == "UNABLE_TO_VERIFY"
        )

        fp = int((legitimate & warnings).sum())
        tp = int((phishing & warnings).sum())

        reduced_fp = int(
            (
                legitimate
                & baseline_warning
                & advisories
            ).sum()
        )

        downgraded_phishing = int(
            (
                phishing
                & baseline_warning
                & advisories
            ).sum()
        )

        legitimate_count = int(legitimate.sum())
        phishing_count = int(phishing.sum())

        summaries.append({
            "dataset": df["dataset"].iloc[0],
            "policy": policy,
            "total_urls": len(df),
            "legitimate_urls": legitimate_count,
            "phishing_urls": phishing_count,
            "legitimate_warnings": fp,
            "phishing_warnings": tp,
            "legitimate_warning_rate_pct":
                percentage(fp, legitimate_count),
            "phishing_warning_rate_pct":
                percentage(tp, phishing_count),
            "legitimate_warnings_removed": reduced_fp,
            "phishing_warnings_downgraded":
                downgraded_phishing,
            "phishing_allowed": int(
                (phishing & (df[policy] == "ALLOW")).sum()
            ),
            "phishing_advisories": int(
                (phishing & advisories).sum()
            ),
            "phishing_without_warning": int(
                (phishing & ~warnings & ~failures).sum()
            ),
            "analysis_failures": int(failures.sum())
        })

    return summaries


def main():
    predictor = PhishingPredictor(
        model_path=MODEL_DIRECTORY
    )

    analyzer = ContextualSecurityAnalyzer()

    if predictor.model_version != "2.1":
        raise RuntimeError("Expected model V2.1")

    print("=" * 70)
    print("DECISION POLICY V2.2 EVALUATION")
    print("=" * 70)

    print("Model:", predictor.model_name)
    print("Model version:", predictor.model_version)
    print("Feature version:", predictor.feature_version)
    print("Candidate threshold:", predictor.threshold)
    print("Label mapping verified:",
          predictor.label_mapping_verified)

    print("Threat intelligence: disabled for evaluation")
    print("Website access: disabled")
    print("SHAP explanations: disabled")

    OUTPUT_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True
    )

    all_results = []
    all_summaries = []

    for name, configuration in DATASETS.items():
        filename, score_column = configuration

        results = evaluate_dataset(
            name,
            filename,
            score_column,
            predictor,
            analyzer
        )

        all_results.append(results)

        all_summaries.extend(
            summarize(results)
        )

    combined = pd.concat(
        all_results,
        ignore_index=True
    )

    summary = pd.DataFrame(all_summaries)

    combined.to_csv(
        OUTPUT_DIRECTORY / "policy_results.csv",
        index=False
    )

    summary.to_csv(
        OUTPUT_DIRECTORY / "policy_summary.csv",
        index=False
    )

    evidence = (
        combined.groupby([
            "dataset",
            "label",
            "evidence_type"
        ])
        .size()
        .reset_index(name="count")
    )

    evidence.to_csv(
        OUTPUT_DIRECTORY / "evidence_summary.csv",
        index=False
    )

    configuration = {
        "model_version": predictor.model_version,
        "feature_version": predictor.feature_version,
        "candidate_threshold": predictor.threshold,
        "label_mapping_verified":
            predictor.label_mapping_verified,
        "policy_status": "experimental",
        "live_threat_intelligence": False,
        "cached_model_scores": True,
        "website_accessed": False,
        "application_policy_modified": False
    }

    (
        OUTPUT_DIRECTORY / "evaluation_config.json"
    ).write_text(
        json.dumps(configuration, indent=4),
        encoding="utf-8"
    )

    columns = [
        "dataset",
        "policy",
        "legitimate_warnings",
        "phishing_warnings",
        "legitimate_warnings_removed",
        "phishing_warnings_downgraded",
        "analysis_failures"
    ]

    print("\nPOLICY COMPARISON")

    print(
        summary[columns].to_string(index=False)
    )

    print("\nEVIDENCE DISTRIBUTION")
    print(evidence.to_string(index=False))

    print("\nReports:", OUTPUT_DIRECTORY)
    print("SUCCESS: Offline evaluation completed.")


if __name__ == "__main__":
    main()
