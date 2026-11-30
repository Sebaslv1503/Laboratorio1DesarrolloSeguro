"""Genera la matriz de cobertura por lenguaje y framework."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def _metrics(assessment: dict, section: str, key: str) -> dict:
    return assessment.get(section, {}).get(key, {})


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
    assessment = json.loads(assessment_path.read_text(encoding="utf-8")) if assessment_path.is_file() else {}
    language_metrics = assessment.get("binary_test_by_language", {})
    framework_metrics = assessment.get("binary_test_by_framework", {})

    language_rows = []
    for language, group in merged.groupby("language"):
        split_counts = group["split"].value_counts().to_dict()
        metrics = language_metrics.get(str(language), {})
        language_rows.append(
            {
                "language": language,
                "records": int(len(group)),
                "train": int(split_counts.get("train", 0)),
                "val": int(split_counts.get("val", 0)),
                "test": int(split_counts.get("test", 0)),
                "frameworks": int(group["framework"].astype(str).replace("", pd.NA).nunique()),
                "test_f1_macro": metrics.get("f1_macro", ""),
                "test_recall_vulnerable": metrics.get("recall_vulnerable", ""),
                "validated": "sí" if metrics else "no",
            }
        )
    language_frame = pd.DataFrame(language_rows).sort_values("records", ascending=False)

    framework_rows = []
    for framework, group in merged[merged["framework"].astype(str).str.strip().ne("")].groupby("framework"):
        split_counts = group["split"].value_counts().to_dict()
        metrics = framework_metrics.get(str(framework), {})
        framework_rows.append(
            {
                "framework": framework,
                "records": int(len(group)),
                "languages": ", ".join(sorted(str(x) for x in group["language"].unique())),
                "train": int(split_counts.get("train", 0)),
                "val": int(split_counts.get("val", 0)),
                "test": int(split_counts.get("test", 0)),
                "test_f1_macro": metrics.get("f1_macro", ""),
                "test_recall_vulnerable": metrics.get("recall_vulnerable", ""),
                "validated": "sí" if metrics else "no",
            }
        )
    framework_frame = pd.DataFrame(framework_rows).sort_values("records", ascending=False)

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
