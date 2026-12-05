"""SEMMA Assess: gráficos de evaluación y sensibilidad al umbral."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score
from sklearn.preprocessing import MultiLabelBinarizer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from vulnminer.splitting import load_or_create_splits, split_frames


def _confusion_matrix(assessment: dict, target: Path) -> None:
    matrix = np.array(assessment["binary_test"]["confusion_matrix_labels_safe_vulnerable"])
    figure, axis = plt.subplots(figsize=(5.4, 4.6))
    image = axis.imshow(matrix, cmap="Blues")
    axis.set_xticks([0, 1], ["Predicho: seguro", "Predicho: vulnerable"])
    axis.set_yticks([0, 1], ["Real: seguro", "Real: vulnerable"])
    axis.set_title("Matriz de confusión — prueba independiente")
    for (row, column), value in np.ndenumerate(matrix):
        axis.text(column, row, str(int(value)), ha="center", va="center", fontsize=14)
    figure.colorbar(image, ax=axis, fraction=0.046, pad=0.04)
    figure.tight_layout()
    figure.savefig(target, dpi=150, bbox_inches="tight")
    plt.close(figure)


def _category_bars(metrics: pd.DataFrame, standard: str, target: Path) -> None:
    subset = metrics[metrics["standard"] == standard].copy()
    subset = subset[subset["status"] == "evaluada"]
    subset = subset.sort_values("f1")
    if subset.empty:
        return
    figure, axis = plt.subplots(figsize=(8.5, max(3.0, 0.5 * len(subset) + 1.5)))
    colors = ["#0f766e" if value >= 0.7 else "#b45309" if value >= 0.4 else "#b91c1c" for value in subset["f1"]]
    axis.barh(subset["category"], subset["f1"], color=colors)
    for position, (_, row) in enumerate(subset.iterrows()):
        axis.text(
            min(1.0, row["f1"]) + 0.01,
            position,
            f"{row['f1']:.3f} (n={int(row['test_public_support'])})",
            va="center",
            fontsize=8,
        )
    axis.set_xlim(0, 1.12)
    axis.set_xlabel("F1 en prueba")
    axis.set_title(f"F1 por categoría — {standard}")
    figure.tight_layout()
    figure.savefig(target, dpi=150)
    plt.close(figure)


def _split_comparison(assessment: dict, target: Path) -> None:
    rows = [
        ("Entrenamiento", assessment["binary_train_eval"]),
        ("Validación", assessment["binary_validation_best"]),
        ("Prueba", assessment["binary_test"]),
    ]
    labels = [name for name, _ in rows]
    accuracy = [metrics["accuracy"] for _, metrics in rows]
    f1 = [metrics["f1_macro"] for _, metrics in rows]
    positions = np.arange(len(labels))
    width = 0.36
    figure, axis = plt.subplots(figsize=(7.5, 4.2))
    axis.bar(positions - width / 2, accuracy, width, label="Exactitud", color="#2563eb")
    axis.bar(positions + width / 2, f1, width, label="F1 macro", color="#0f766e")
    axis.set_xticks(positions, labels)
    axis.set_ylim(0, 1.05)
    axis.set_ylabel("Valor")
    axis.set_title("Comparación de particiones — clasificador binario")
    axis.legend(loc="lower right")
    for position, (value_a, value_f) in enumerate(zip(accuracy, f1)):
        axis.text(position - width / 2, value_a + 0.01, f"{value_a:.3f}", ha="center", fontsize=8)
        axis.text(position + width / 2, value_f + 0.01, f"{value_f:.3f}", ha="center", fontsize=8)
    figure.tight_layout()
    figure.savefig(target, dpi=150)
    plt.close(figure)


def _error_bars(error_report: dict, target: Path) -> None:
    by_language = error_report.get("by_language", {})
    if not by_language:
        return
    names = sorted(by_language, key=lambda name: by_language[name]["errors"], reverse=True)
    false_positives = [by_language[name]["false_positives"] for name in names]
    false_negatives = [by_language[name]["false_negatives"] for name in names]
    positions = np.arange(len(names))
    figure, axis = plt.subplots(figsize=(7.5, 4.0))
    axis.bar(positions, false_positives, label="Falsos positivos", color="#b45309")
    axis.bar(positions, false_negatives, bottom=false_positives, label="Falsos negativos", color="#1d4ed8")
    axis.set_xticks(positions, names, rotation=20, ha="right")
    axis.set_ylabel("Errores")
    axis.set_title("Errores por lenguaje en prueba")
    axis.legend()
    figure.tight_layout()
    figure.savefig(target, dpi=150)
    plt.close(figure)


def _threshold_curve(
    bundle_path: Path,
    dataset_path: Path,
    splits_path: Path,
    target: Path,
    seed: int = 42,
) -> dict[str, object] | None:
    if not bundle_path.is_file():
        return None
    bundle = joblib.load(bundle_path)
    data = pd.read_csv(dataset_path).fillna("")
    manifest = load_or_create_splits(data, splits_path, seed=seed)
    _, _, test = split_frames(data, manifest)
    vulnerable = test[test["label"] == "vulnerable"].reset_index(drop=True)
    codes = vulnerable["code"].astype(str)
    thresholds = np.arange(0.20, 0.71, 0.05)
    figure, axis = plt.subplots(figsize=(7.5, 4.2))
    curves: dict[str, object] = {"thresholds": [round(float(x), 2) for x in thresholds]}
    for prefix, key, color in (
        ("owasp", "owasp_model", "#0f766e"),
        ("api", "api_model", "#b45309"),
    ):
        model = bundle.get(key)
        classes = bundle.get(f"{prefix}_classes") or bundle.get(f"evaluated_{prefix}")
        if model is None or not classes:
            continue
        probabilities = model.predict_proba(codes)
        binarizer = MultiLabelBinarizer(classes=classes).fit([[]])
        true = binarizer.transform(
            [
                [tag for tag in str(value).split(";") if tag in classes]
                for value in vulnerable[f"{prefix}_categories"]
            ]
        )
        active = np.where(true.sum(axis=0) > 0)[0]
        micro, macro = [], []
        for threshold in thresholds:
            predicted = (probabilities >= threshold).astype(int)
            micro.append(
                float(f1_score(true, predicted, average="micro", zero_division=0))
            )
            macro.append(
                float(
                    f1_score(
                        true[:, active],
                        predicted[:, active],
                        average="macro",
                        zero_division=0,
                    )
                )
            )
        axis.plot(thresholds, micro, marker="o", color=color, label=f"{prefix.upper()} F1 micro")
        axis.plot(thresholds, macro, marker="s", linestyle="--", color=color, alpha=0.65, label=f"{prefix.upper()} F1 macro activo")
        curves[prefix] = {
            "micro": [round(value, 4) for value in micro],
            "macro_active": [round(value, 4) for value in macro],
        }
    axis.set_xlabel("Umbral de probabilidad")
    axis.set_ylabel("F1")
    axis.set_ylim(0, 1.02)
    axis.set_title("Sensibilidad al umbral multietiqueta")
    axis.legend(fontsize=8)
    figure.tight_layout()
    figure.savefig(target, dpi=150)
    plt.close(figure)
    return curves


def main() -> int:
    parser = argparse.ArgumentParser(description="Genera gráficos de evaluación")
    parser.add_argument("--reports", type=Path, default=ROOT / "reports")
    parser.add_argument("--model", type=Path, default=ROOT / "models/vulnminer.joblib")
    parser.add_argument("--dataset", type=Path, default=ROOT / "data/vulnerabilities.csv")
    parser.add_argument("--splits", type=Path, default=ROOT / "data/splits.csv")
    parser.add_argument("--skip-threshold", action="store_true")
    args = parser.parse_args()

    assessment = json.loads((args.reports / "assessment.json").read_text(encoding="utf-8"))
    metrics = pd.read_csv(args.reports / "owasp_metrics.csv")
    error_report = json.loads((args.reports / "error_analysis.json").read_text(encoding="utf-8"))

    generated: dict[str, str] = {}
    _confusion_matrix(assessment, args.reports / "confusion_matrix.png")
    generated["confusion_matrix"] = "confusion_matrix.png"
    _category_bars(metrics, "OWASP Top 10:2025", args.reports / "owasp_category_f1.png")
    generated["owasp_category_f1"] = "owasp_category_f1.png"
    _category_bars(metrics, "OWASP API Security Top 10:2023", args.reports / "api_category_f1.png")
    generated["api_category_f1"] = "api_category_f1.png"
    _split_comparison(assessment, args.reports / "split_comparison.png")
    generated["split_comparison"] = "split_comparison.png"
    _error_bars(error_report, args.reports / "errors_by_language.png")
    generated["errors_by_language"] = "errors_by_language.png"

    curves = None
    if not args.skip_threshold:
        curves = _threshold_curve(
            args.model, args.dataset, args.splits, args.reports / "threshold_sensitivity.png"
        )
        if curves:
            generated["threshold_sensitivity"] = "threshold_sensitivity.png"

    payload = {"generated": generated, "threshold_curves": curves}
    (args.reports / "plots.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
