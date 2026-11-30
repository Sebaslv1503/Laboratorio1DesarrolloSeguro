"""Añade funciones etiquetadas del Juliet Test Suite 1.3 (C/C++)."""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from vulnminer.dataset import clean_dataset, load_dataset
from vulnminer.splitting import build_split_manifest, validate_splits, write_split_manifest

FUNCTION_RE = re.compile(
    r"(?m)^[ \t]*(?:static[ \t]+)?(?:[A-Za-z_][\w:<>,*& \t]*?[ \t*]+)"
    r"([A-Za-z_]\w*)[ \t]*\([^;{}]*\)[ \t\r\n]*\{"
)
CWE_RE = re.compile(r"/CWE(\d+)_")


def _matching_brace(text: str, opening: int) -> int | None:
    depth = 0
    index = opening
    quote = ""
    line_comment = False
    block_comment = False
    while index < len(text):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(text) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
            index += 1
            continue
        if block_comment:
            if char == "*" and nxt == "/":
                block_comment = False
                index += 2
                continue
            index += 1
            continue
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char == "/" and nxt == "/":
            line_comment = True
            index += 2
            continue
        if char == "/" and nxt == "*":
            block_comment = True
            index += 2
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _functions(text: str) -> list[tuple[str, str]]:
    functions = []
    for match in FUNCTION_RE.finditer(text):
        name = match.group(1)
        closing = _matching_brace(text, match.end() - 1)
        if closing is None:
            continue
        functions.append((name, text[match.start(): closing + 1]))
    return functions


def _select_evenly(paths: list[Path], limit: int) -> list[Path]:
    if limit <= 0 or len(paths) <= limit:
        return paths
    step = max(1, len(paths) // limit)
    return paths[::step][:limit]


def _load_builder():
    spec = importlib.util.spec_from_file_location(
        "vulnminer_build_dataset", ROOT / "scripts/build_dataset.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _extract(root: Path, suffix: str, language: str, builder, max_files: int, max_functions: int) -> list[dict]:
    rows: list[dict] = []
    testcases = root / "testcases"
    for cwe_dir in sorted(testcases.glob("CWE*")):
        match = CWE_RE.search(cwe_dir.as_posix() + "/")
        if not match:
            continue
        cwe = int(match.group(1))
        files = _select_evenly(sorted(cwe_dir.rglob(f"*{suffix}")), max_files)
        for path in files:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            vulnerable: list[tuple[str, str]] = []
            safe: list[tuple[str, str]] = []
            for name, body in _functions(text):
                lowered = name.lower()
                if "bad" in lowered and "good" not in lowered:
                    vulnerable.append((name, body))
                elif "good" in lowered:
                    safe.append((name, body))
            for label, items in (("vulnerable", vulnerable), ("safe", safe)):
                for name, body in items[:max_functions]:
                    if len(re.sub(r"\s+", "", body)) < 40:
                        continue
                    rel = path.relative_to(root).as_posix()
                    rows.append(
                        builder.make_row(
                            body,
                            language,
                            label == "vulnerable",
                            [cwe],
                            "Juliet Test Suite 1.3",
                            f"juliet:{language}:{rel}:{name}",
                            f"juliet:{rel}",
                            False,
                            language,
                        )
                    )
    return rows


def run(
    dataset: Path,
    juliet_c: Path | None,
    juliet_cpp: Path | None,
    output: Path,
    report_path: Path,
    splits: Path,
    seed: int,
    max_files: int,
    max_functions: int,
) -> dict:
    builder = _load_builder()
    existing = load_dataset(dataset)
    added: list[dict] = []
    if juliet_c:
        added.extend(_extract(juliet_c, ".c", "C", builder, max_files, max_functions))
    if juliet_cpp:
        added.extend(_extract(juliet_cpp, ".cpp", "C++", builder, max_files, max_functions))
    combined = pd.concat(
        [existing, pd.DataFrame(added, columns=existing.columns)], ignore_index=True
    )
    cleaned, quality = clean_dataset(combined)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".tmp")
    cleaned.to_csv(temporary, index=False, encoding="utf-8")
    temporary.replace(output)

    manifest = build_split_manifest(cleaned, seed)
    write_split_manifest(manifest, splits)
    split_summary = validate_splits(cleaned, manifest)
    report = {
        "dataset": str(dataset),
        "output": str(output),
        "juliet_c": str(juliet_c) if juliet_c else None,
        "juliet_cpp": str(juliet_cpp) if juliet_cpp else None,
        "input_records": int(len(existing)),
        "added_records": int(len(added)),
        "added_by_language": {
            str(k): int(v)
            for k, v in pd.Series([row["language"] for row in added]).value_counts().items()
        },
        "added_by_cwe": {
            str(k): int(v)
            for k, v in pd.Series([row["cwe"] for row in added]).value_counts().items()
        },
        "output_records": int(len(cleaned)),
        "labels": {str(k): int(v) for k, v in cleaned["label"].value_counts().items()},
        "languages": {str(k): int(v) for k, v in cleaned["language"].value_counts().items()},
        "cleanup": quality,
        "splits": split_summary,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Añade Juliet Test Suite C/C++")
    parser.add_argument("--dataset", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--output", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--juliet-c-root", type=Path)
    parser.add_argument("--juliet-cpp-root", type=Path)
    parser.add_argument("--report", type=Path, default=ROOT / "reports/juliet_report.json")
    parser.add_argument("--splits", type=Path, default=ROOT / "data/splits.csv")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-files-per-cwe", type=int, default=3)
    parser.add_argument("--max-functions-per-file", type=int, default=4)
    args = parser.parse_args()
    if not args.juliet_c_root and not args.juliet_cpp_root:
        raise SystemExit("Indique --juliet-c-root y/o --juliet-cpp-root")
    report = run(
        args.dataset,
        args.juliet_c_root,
        args.juliet_cpp_root,
        args.output,
        args.report,
        args.splits,
        args.seed,
        args.max_files_per_cwe,
        args.max_functions_per_file,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
