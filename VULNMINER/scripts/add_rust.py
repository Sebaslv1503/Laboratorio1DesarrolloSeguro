"""Añade los casos Rust etiquetados del corpus Semgrep."""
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


def _load_builder():
    spec = importlib.util.spec_from_file_location(
        "vulnminer_build_dataset", ROOT / "scripts/build_dataset.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def run(
    dataset: Path,
    semgrep_root: Path,
    output: Path,
    report_path: Path,
    splits: Path,
    seed: int,
    commit: str,
) -> dict:
    builder = _load_builder()
    existing = load_dataset(dataset)
    extracted = builder.extract_semgrep_rules(semgrep_root)
    added = [row for row in extracted if row["language"] == "Rust"]
    combined = pd.concat(
        [existing, pd.DataFrame(added, columns=existing.columns)], ignore_index=True
    )
    cleaned, quality = clean_dataset(combined)
    temporary = output.with_suffix(output.suffix + ".tmp")
    cleaned.to_csv(temporary, index=False, encoding="utf-8")
    temporary.replace(output)
    manifest = build_split_manifest(cleaned, seed)
    write_split_manifest(manifest, splits)
    summary = validate_splits(cleaned, manifest)
    report = {
        "dataset": str(dataset),
        "output": str(output),
        "semgrep_root": str(semgrep_root),
        "semgrep_commit": commit,
        "input_records": int(len(existing)),
        "added_records": int(len(added)),
        "added_by_framework": {
            str(k): int(v) for k, v in pd.Series([r["framework"] for r in added]).value_counts().items()
        },
        "output_records": int(len(cleaned)),
        "languages": {str(k): int(v) for k, v in cleaned["language"].value_counts().items()},
        "cleanup": quality,
        "splits": summary,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Añade Rust desde Semgrep")
    parser.add_argument("--dataset", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--output", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--semgrep-root", type=Path, required=True)
    parser.add_argument("--report", type=Path, default=ROOT / "reports/rust_report.json")
    parser.add_argument("--splits", type=Path, default=ROOT / "data/splits.csv")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--semgrep-commit", default="desconocido")
    args = parser.parse_args()
    report = run(
        args.dataset,
        args.semgrep_root,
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
