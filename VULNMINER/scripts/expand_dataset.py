"""Amplía el corpus con lenguajes y frameworks del corpus público de Semgrep."""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from vulnminer.dataset import clean_dataset, load_dataset
from vulnminer.splitting import build_split_manifest, validate_splits, write_split_manifest

DEFAULT_LANGUAGES = (
    "Go",
    "Ruby",
    "PHP",
    "C#",
    "Kotlin",
    "Rust",
    "Swift",
    "Scala",
    "Bash",
    "Terraform",
    "C",
    "C++",
)


def _load_builder():
    spec = importlib.util.spec_from_file_location(
        "vulnminer_build_dataset", ROOT / "scripts/build_dataset.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _infer_framework(row: pd.Series, builder) -> str:
    current = str(row.get("framework", "")).strip()
    if current:
        return current
    provenance = str(row.get("provenance", ""))
    source = str(row.get("source_id", ""))
    language = str(row.get("language", ""))
    if provenance == "Semgrep Community Rules":
        path = source.removeprefix("semgrep:")
        path = path.rsplit(":L", 1)[0]
        return builder.framework_from_path(path, language)
    if provenance == "OWASP Benchmark Java 1.2":
        return "Java Servlet"
    if provenance == "OWASP Benchmark Python 0.1":
        return "Python Web"
    if provenance == "synthetic-controlled":
        return "Configuration"
    return ""


def expand(
    dataset: Path,
    semgrep_root: Path,
    languages: set[str],
    output: Path,
    report_path: Path,
    splits_path: Path,
    seed: int,
    semgrep_commit: str,
) -> dict:
    builder = _load_builder()
    existing = load_dataset(dataset)
    existing["framework"] = existing.apply(
        lambda row: _infer_framework(row, builder), axis=1
    )
    extracted = builder.extract_semgrep_rules(semgrep_root)
    added = [row for row in extracted if row["language"] in languages]
    controlled = [
        builder.make_row(
            code,
            language_name,
            vulnerable,
            cwes,
            "synthetic-controlled",
            f"controlled:framework:{framework}:{index}",
            f"controlled:framework:{framework}:{index}",
            True,
            framework,
        )
        for index, (framework, language_name, vulnerable, cwes, code) in enumerate(
            builder.CONTROLLED_FRAMEWORK_CASES
        )
    ]
    added.extend(controlled)
    combined = pd.concat(
        [existing, pd.DataFrame(added, columns=existing.columns)],
        ignore_index=True,
    )
    cleaned, quality = clean_dataset(combined)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".tmp")
    cleaned.to_csv(temporary, index=False, encoding="utf-8")
    temporary.replace(output)

    manifest = build_split_manifest(cleaned, seed)
    write_split_manifest(manifest, splits_path)
    split_summary = validate_splits(cleaned, manifest)
    report = {
        "dataset": str(dataset),
        "output": str(output),
        "semgrep_root": str(semgrep_root),
        "semgrep_commit": semgrep_commit,
        "requested_languages": sorted(languages),
        "input_records": int(len(existing)),
        "extracted_semgrep_records": int(len(extracted)),
        "added_records": int(len(added)),
        "added_by_language": {
            str(k): int(v) for k, v in pd.Series([r["language"] for r in added]).value_counts().items()
        },
        "added_by_framework": {
            str(k): int(v) for k, v in pd.Series([r["framework"] for r in added]).value_counts().items()
        },
        "output_records": int(len(cleaned)),
        "labels": {str(k): int(v) for k, v in cleaned["label"].value_counts().items()},
        "languages": {str(k): int(v) for k, v in cleaned["language"].value_counts().items()},
        "frameworks": {str(k): int(v) for k, v in cleaned["framework"].value_counts().items()},
        "cleanup": quality,
        "splits": split_summary,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Añade lenguajes/frameworks del corpus Semgrep y regenera la partición"
    )
    parser.add_argument("--dataset", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--output", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--semgrep-root", type=Path, required=True)
    parser.add_argument("--report", type=Path, default=ROOT / "reports/expansion_report.json")
    parser.add_argument("--splits", type=Path, default=ROOT / "data/splits.csv")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--languages",
        default=",".join(DEFAULT_LANGUAGES),
        help="lista separada por coma de lenguajes nuevos",
    )
    parser.add_argument("--semgrep-commit", default="desconocido")
    args = parser.parse_args()
    languages = {
        value.strip() for value in args.languages.split(",") if value.strip()
    }
    report = expand(
        args.dataset,
        args.semgrep_root,
        languages,
        args.output,
        args.report,
        args.splits,
        args.seed,
        args.semgrep_commit,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
