"""Genera la matriz de cobertura y el estado de validación por lenguaje/framework."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
MIN_VALIDATED_SUPPORT = 30
MIN_VALIDATED_CI_LOW = 0.5
MIN_LOW_SUPPORT = 10


def validation_status(test_support: int, ci_low: object) -> str:
    if test_support < MIN_LOW_SUPPORT:
        return "not validated"
    if test_support < MIN_VALIDATED_SUPPORT:
        return "low support"
    try:
        if float(ci_low) >= MIN_VALIDATED_CI_LOW:
            return "validated"
    except (TypeError, ValueError):
        return "not validated"
    return "insufficient performance"


def _ci(metrics: dict) -> tuple[object, object]:
    interval = metrics.get("f1_macro_ci95") or ["", ""]
    return (interval + ["", ""])[0], (interval + ["", ""])[1]


def _rows(
    grouped: pd.DataFrame,
    name_column: str,
    metrics: dict,
    extra: dict | None = None,
) -> list[dict]:
    rows = []
    for name, group in grouped.groupby(name_column):
        split_counts = group["split"].value_counts().to_dict()
        scores = metrics.get(str(name), {})
        ci_low, ci_high = _ci(scores)
        row = {
            name_column: name,
            "records": int(len(group)),
            "train": int(split_counts.get("train", 0)),
            "val": int(split_counts.get("val", 0)),
            "test": int(split_counts.get("test", 0)),
            "test_f1_macro": scores.get("f1_macro", ""),
            "f1_ci95_low": ci_low,
            "f1_ci95_high": ci_high,
            "test_recall_vulnerable": scores.get("recall_vulnerable", ""),
            "validation_status": validation_status(
                int(split_counts.get("test", 0)), ci_low
            ),
        }
        if extra:
            row.update(extra(group))
        rows.append(row)
    return rows


def build(
    dataset_path: Path = ROOT / "data/vulnerabilities.csv",
    splits_path: Path = ROOT / "data/splits.csv",
    assessment_path: Path = ROOT / "reports/assessment.json",
    reports: Path = ROOT / "reports",
) -> tuple[pd.DataFrame, pd.DataFrame]:
    data = pd.read_csv(dataset_path).fillna("")
    if "framework" not in data.columns:
        data["framework"] = ""
    splits = pd.read_csv(splits_path, dtype=str)
    merged = data.merge(splits, on="record_id", how="left")
    assessment = (
        json.loads(assessment_path.read_text(encoding="utf-8"))
        if assessment_path.is_file()
        else {}
    )
    language_metrics = assessment.get("binary_test_by_language", {})
    framework_metrics = assessment.get("binary_test_by_framework", {})

    language_rows = _rows(
        merged,
        "language",
        language_metrics,
        lambda group: {
            "frameworks": int(
                group["framework"].astype(str).replace("", pd.NA).nunique()
            )
        },
    )
    language_frame = pd.DataFrame(language_rows).sort_values("records", ascending=False)

    framework_source = merged[merged["framework"].astype(str).str.strip().ne("")]
    framework_rows = _rows(
        framework_source,
        "framework",
        framework_metrics,
        lambda group: {
            "languages": ", ".join(sorted(str(x) for x in group["language"].unique()))
        },
    )
    framework_frame = pd.DataFrame(framework_rows).sort_values(
        "records", ascending=False
    )

    reports.mkdir(parents=True, exist_ok=True)
    language_frame.to_csv(reports / "coverage_languages.csv", index=False, encoding="utf-8")
    framework_frame.to_csv(reports / "coverage_frameworks.csv", index=False, encoding="utf-8")
    return language_frame, framework_frame


def main() -> int:
    parser = argparse.ArgumentParser(description="Genera la matriz de cobertura")
    parser.add_argument("--dataset", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--splits", type=Path, default=ROOT / "data/splits.csv")
    parser.add_argument("--assessment", type=Path, default=ROOT / "reports/assessment.json")
    parser.add_argument("--reports", type=Path, default=ROOT / "reports")
    args = parser.parse_args()
    languages, frameworks = build(args.dataset, args.splits, args.assessment, args.reports)
    print(f"Lenguajes: {len(languages)}; frameworks: {len(frameworks)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
