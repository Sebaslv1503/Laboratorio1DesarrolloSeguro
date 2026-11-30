"""SEMMA Sample: deduplica el corpus y persiste la partición reproducible."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnminer.dataset import clean_dataset, load_dataset, write_quality_report
from vulnminer.splitting import build_split_manifest, validate_splits, write_split_manifest


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Deduplica snippets ambiguos y genera data/splits.csv"
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=ROOT / "data/vulnerabilities.csv",
        help="CSV etiquetado de entrada",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "data/vulnerabilities.csv",
        help="CSV limpio de salida",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=ROOT / "reports/dataset_quality.json",
        help="Reporte de calidad y registros descartados",
    )
    parser.add_argument(
        "--splits",
        type=Path,
        default=ROOT / "data/splits.csv",
        help="Manifiesto record_id -> split",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--no-splits",
        action="store_true",
        help="No regenerar el manifiesto de particiones",
    )
    args = parser.parse_args()

    data = load_dataset(args.input)
    if not {"record_id", "code", "label", "cwe"}.issubset(data.columns):
        raise SystemExit("El CSV no tiene las columnas mínimas esperadas")

    cleaned, report = clean_dataset(data)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_suffix(args.output.suffix + ".tmp")
    cleaned.to_csv(temporary, index=False, encoding="utf-8")
    temporary.replace(args.output)
    write_quality_report(report, args.report)

    if not args.no_splits:
        manifest = build_split_manifest(cleaned, args.seed)
        write_split_manifest(manifest, args.splits)
        report["splits"] = validate_splits(cleaned, manifest)
        write_quality_report(report, args.report)

    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
