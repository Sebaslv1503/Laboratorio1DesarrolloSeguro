"""Añade casos públicos etiquetados de FastAPI y Next.js."""
from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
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


def _commit(root: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() or "desconocido"


def _document_function(text: str) -> str:
    start = text.index("async def get_document(")
    end = text.find("\n@app.", start)
    return text[start:end if end != -1 else None].strip()


def cases(
    ssti_root: Path | None,
    auth_root: Path | None,
    next_root: Path | None,
    builder,
) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    provenance = "Public framework examples"
    metadata: dict[str, str] = {}
    if ssti_root:
        main = ssti_root / "main.py"
        text = main.read_text(encoding="utf-8", errors="replace")
        commit = _commit(ssti_root)
        metadata["fastapi_ssti"] = commit
        vulnerable = 'output = Jinja2.from_string("Welcome " + username + "!").render()'
        safe = 'output = Jinja2.from_string("Welcome {{ user_name }}!").render(user_name=username)'
        for label, snippet in (("vulnerable", vulnerable), ("safe", safe)):
            if snippet in text:
                rows.append(
                    builder.make_row(
                        snippet,
                        "Python",
                        label == "vulnerable",
                        [1336],
                        provenance,
                        f"https://github.com/TheWation/PythonSSTI@{commit}:main.py:{label}",
                        f"public:fastapi-ssti:{label}",
                        False,
                        "FastAPI",
                    )
                )
    if auth_root:
        main = auth_root / "app/main.py"
        text = main.read_text(encoding="utf-8", errors="replace")
        function = _document_function(text)
        commit = _commit(auth_root)
        metadata["fastapi_auth"] = commit
        rows.append(
            builder.make_row(
                function,
                "Python",
                True,
                [863],
                provenance,
                f"https://github.com/MattUebel/vulnerability-example@{commit}:app/main.py:get_document",
                "public:fastapi-auth:get_document",
                False,
                "FastAPI",
            )
        )
    if next_root:
        package = next_root / "package.json"
        package.read_text(encoding="utf-8", errors="replace")
        commit = _commit(next_root)
        metadata["nextjs"] = commit
        vulnerable = '{"name": "next-app", "dependencies": {"next": "15.2.2", "react": "19.0.0"}}'
        safe = '{"name": "next-app", "dependencies": {"next": "15.2.3", "react": "19.0.0"}}'
        for label, snippet, cwe in (
            ("vulnerable", vulnerable, 1395),
            ("safe", safe, 1395),
        ):
            rows.append(
                builder.make_row(
                    snippet,
                    "Configuration",
                    label == "vulnerable",
                    [cwe],
                    provenance,
                    f"https://github.com/azu/nextjs-cve-2025-29927-poc@{commit}:package.json:{label}",
                    "public:nextjs:cve-2025-29927",
                    False,
                    "Next.js",
                )
            )
        vulnerable_2024 = '{"name": "next-app", "dependencies": {"next": "14.1.0", "react": "18.2.0"}}'
        safe_2024 = '{"name": "next-app", "dependencies": {"next": "14.1.1", "react": "18.2.0"}}'
        for label, snippet in (("vulnerable", vulnerable_2024), ("safe", safe_2024)):
            rows.append(
                builder.make_row(
                    snippet,
                    "Configuration",
                    label == "vulnerable",
                    [1395],
                    provenance,
                    f"https://github.com/advisories/GHSA-7gfc-8cq8-5j4h:{label}",
                    "public:nextjs:cve-2024-34351",
                    False,
                    "Next.js",
                )
            )
    return rows, metadata


def run(
    dataset: Path,
    ssti_root: Path | None,
    auth_root: Path | None,
    next_root: Path | None,
    output: Path,
    report_path: Path,
    splits: Path,
    seed: int,
) -> dict:
    builder = _load_builder()
    existing = load_dataset(dataset)
    added, metadata = cases(ssti_root, auth_root, next_root, builder)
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
        "added_records": int(len(added)),
        "added_by_framework": {
            str(k): int(v)
            for k, v in pd.Series([r["framework"] for r in added]).value_counts().items()
        },
        "sources": metadata,
        "output_records": int(len(cleaned)),
        "cleanup": quality,
        "splits": summary,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Añade casos públicos FastAPI/Next.js")
    parser.add_argument("--dataset", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--output", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--ssti-root", type=Path)
    parser.add_argument("--auth-root", type=Path)
    parser.add_argument("--next-root", type=Path)
    parser.add_argument("--report", type=Path, default=ROOT / "reports/framework_public_report.json")
    parser.add_argument("--splits", type=Path, default=ROOT / "data/splits.csv")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    report = run(
        args.dataset,
        args.ssti_root,
        args.auth_root,
        args.next_root,
        args.output,
        args.report,
        args.splits,
        args.seed,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
