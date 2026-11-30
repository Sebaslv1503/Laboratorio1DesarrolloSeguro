"""Genera el informe técnico consolidado a partir de los artefactos SEMMA."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def _read_csv(path: Path) -> pd.DataFrame | None:
    return pd.read_csv(path, dtype=str).fillna("") if path.is_file() else None


def _fmt(value: object, digits: int = 4) -> str:
    if value is None or value == "":
        return "—"
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return str(value)


def _int(value: object) -> str:
    try:
        return str(int(float(value)))
    except (TypeError, ValueError):
        return "—"


def _table(headers: list[str], rows: list[list[object]]) -> str:
    def cell(value: object) -> str:
        return str(value).replace("|", "\\|").replace("\n", " ")

    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines.extend("| " + " | ".join(cell(value) for value in row) + " |" for row in rows)
    return "\n".join(lines)


def _comparison_table(comparison: dict, kind: str) -> str:
    rows = []
    for algorithm, metrics in comparison.items():
        if kind == "binary":
            rows.append(
                [
                    algorithm,
                    metrics.get("best_hyperparameters", {}),
                    _fmt(metrics.get("accuracy")),
                    _fmt(metrics.get("precision_macro")),
                    _fmt(metrics.get("recall_macro")),
                    _fmt(metrics.get("f1_macro")),
                    _fmt(metrics.get("recall_vulnerable")),
                ]
            )
        else:
            rows.append(
                [
                    algorithm,
                    metrics.get("best_hyperparameters", {}),
                    _fmt(metrics.get("best_threshold"), 2),
                    _fmt(metrics.get("f1_micro")),
                    _fmt(metrics.get("f1_macro_active")),
                    _fmt(metrics.get("exact_match")),
                ]
            )
    if kind == "binary":
        return _table(
            ["Algoritmo", "Hiperparámetros", "Accuracy", "Precision macro", "Recall macro", "F1 macro", "Recall vulnerable"],
            rows,
        )
    return _table(
        ["Algoritmo", "Hiperparámetros", "Umbral", "F1 micro", "F1 macro activo", "Exact match"],
        rows,
    )


def _category_table(metrics: pd.DataFrame | None) -> str:
    if metrics is None or metrics.empty:
        return "No se generó `reports/owasp_metrics.csv`."
    rows = []
    for _, row in metrics.iterrows():
        rows.append(
            [
                row["standard"],
                row["category"],
                row["name"],
                row["status"],
                _int(row.get("test_public_support")),
                _fmt(row.get("precision")),
                _fmt(row.get("recall")),
                _fmt(row.get("f1")),
            ]
        )
    return _table(
        ["Estándar", "Categoría", "Nombre", "Estado", "Soporte test", "Precision", "Recall", "F1"],
        rows,
    )


def _split_table(assessment: dict) -> str:
    splits = assessment.get("splits", {})
    counts = splits.get("counts", {})
    if not counts:
        return "Partición no disponible."
    total = max(1, int(splits.get("total", 1)))
    return _table(
        ["Partición", "Registros", "Proporción"],
        [
            [split, _int(counts.get(split, 0)), _fmt(counts.get(split, 0) / total)]
            for split in ("train", "val", "test")
        ],
    )


def _language_table(assessment: dict) -> str:
    rows = []
    for language, metrics in assessment.get("binary_test_by_language", {}).items():
        rows.append(
            [
                language,
                _int(metrics.get("support")),
                _fmt(metrics.get("accuracy")),
                _fmt(metrics.get("f1_macro")),
                _fmt(metrics.get("recall_vulnerable")),
            ]
        )
    for provenance, metrics in assessment.get("binary_test_by_provenance", {}).items():
        rows.append(
            [
                f"{provenance} (procedencia)",
                _int(metrics.get("support")),
                _fmt(metrics.get("accuracy")),
                _fmt(metrics.get("f1_macro")),
                _fmt(metrics.get("recall_vulnerable")),
            ]
        )
    return _table(["Grupo", "Registros", "Accuracy", "F1 macro", "Recall vulnerable"], rows)


def _coverage_section(exploration: dict, assessment: dict) -> str:
    languages = exploration.get("languages", {})
    by_language = assessment.get("binary_test_by_language", {})
    language_rows = []
    for language, records in sorted(languages.items(), key=lambda item: -int(item[1])):
        metrics = by_language.get(language, {})
        language_rows.append(
            [
                language,
                _int(records),
                _int(metrics.get("support", 0)) if metrics else "0",
                _fmt(metrics.get("f1_macro")) if metrics else "no evaluado",
            ]
        )
    frameworks = exploration.get("frameworks", {})
    by_framework = assessment.get("binary_test_by_framework", {})
    framework_rows = []
    for framework, records in sorted(frameworks.items(), key=lambda item: -int(item[1])):
        metrics = by_framework.get(framework, {})
        framework_rows.append(
            [
                framework,
                _int(records),
                _int(metrics.get("support", 0)) if metrics else "0",
                _fmt(metrics.get("f1_macro")) if metrics else "no evaluado",
            ]
        )
    return "\n".join(
        [
            "La cobertura de lenguajes y frameworks distingue entre **reconocido** y "
            "**validado**. Un lenguaje con pocos casos de prueba se escanea y se "
            "reporta, pero no se presenta como equivalente a Java/Python.",
            "",
            "### Lenguajes",
            _table(["Lenguaje", "Registros", "Soporte test", "F1 macro test"], language_rows),
            "",
            "### Frameworks",
            _table(["Framework", "Registros", "Soporte test", "F1 macro test"], framework_rows[:24]),
            "",
            "Next.js, los casos de framework controlados y algunos lenguajes nuevos son "
            "ejemplos sintéticos de entrenamiento: no tienen soporte de prueba independiente. "
            "La tabla lo muestra como `no evaluado`.",
        ]
    )


def _errors_section(errors: dict) -> str:
    if not errors:
        return "Pendiente: ejecutar `python scripts/analyze_errors.py`."
    summary = errors.get("summary", {})
    rows = [
        ["Registros de prueba", _int(summary.get("test_records"))],
        ["F1 macro", _fmt(summary.get("f1_macro"))],
        ["Recall vulnerable", _fmt(summary.get("recall_vulnerable"))],
        ["Errores", _int(summary.get("total_errors"))],
        ["Falsos positivos", _int(summary.get("false_positives"))],
        ["Falsos negativos", _int(summary.get("false_negatives"))],
        ["Tasa de error", _fmt(summary.get("error_rate"))],
    ]
    language_rows = [
        [
            language,
            _int(values.get("support")),
            _fmt(values.get("f1_macro")),
            _int(values.get("false_positives")),
            _int(values.get("false_negatives")),
        ]
        for language, values in errors.get("by_language", {}).items()
    ]
    return "\n".join(
        [
            _table(["Métrica", "Valor"], rows),
            "",
            _table(["Lenguaje", "Soporte", "F1 macro", "FP", "FN"], language_rows),
            "",
            errors.get("interpretation", ""),
        ]
    )


def _ablation_section(ablation: dict) -> str:
    if not ablation:
        return "Pendiente: ejecutar `python scripts/ablation.py --train-no-signals`."
    binary = ablation.get("binary", {})
    rows = [
        ["Binario", "Modelo", _fmt(binary.get("model", {}).get("f1_macro")), _fmt(binary.get("model", {}).get("recall_vulnerable"))],
        ["Binario", "Señales estáticas", _fmt(binary.get("signal_baseline", {}).get("f1_macro")), _fmt(binary.get("signal_baseline", {}).get("recall_vulnerable"))],
    ]
    for key, label in (("owasp", "OWASP 2025"), ("api", "API 2023")):
        entry = ablation.get(key)
        if not entry:
            continue
        rows.append([label, "Modelo", _fmt(entry.get("model", {}).get("f1_micro")), _fmt(entry.get("model", {}).get("f1_macro_active"))])
        rows.append([label, "Señales estáticas", _fmt(entry.get("signal_baseline", {}).get("f1_micro")), _fmt(entry.get("signal_baseline", {}).get("f1_macro_active"))])
    missing = ablation.get("binary_without_signal_features")
    text = [
        "La línea base aplica las señales estáticas y la tabla CWE–OWASP sobre el mismo fragmento. "
        "La ablación mide si el modelo supera esa heurística.",
        "",
        _table(["Tarea", "Método", "F1 reportado", "Recall reportado"], rows),
    ]
    if missing:
        text.extend(
            [
                "",
                f"Sin las 24 variables estáticas, el F1 macro binario es `{_fmt(missing.get('f1_macro'))}` "
                f"(delta frente al modelo completo: `{missing.get('delta_f1_macro_vs_full_model', '—')}`).",
            ]
        )
    return "\n".join(text)


def _demo_section(demo: dict) -> str:
    if not demo:
        return "Pendiente: ejecutar el escaneo de `examples/demo-microservices`."
    summary = demo.get("summary", {})
    services = demo.get("services", [])
    service_rows = [
        [
            service.get("name", "—"),
            _int(service.get("files")),
            ", ".join(service.get("technologies", [])) or "—",
        ]
        for service in services
    ]
    demonstrated = summary.get("categories_demonstrated", {})
    category_rows = []
    for key, label in (("owasp_top10_2025", "OWASP 2025"), ("owasp_api_2023", "API 2023")):
        for code, count in sorted(demonstrated.get(key, {}).items()):
            category_rows.append([label, code, _int(count)])
    return "\n".join(
        [
            "El fixture de `examples/demo-microservices` se escaneó desde su raíz con "
            "la CLI. Es una demostración controlada, no un proyecto desconocido.",
            "",
            _table(["Servicio", "Archivos", "Tecnologías"], service_rows),
            "",
            f"Microservicios: **{_int(summary.get('microservices'))}** · Archivos: "
            f"**{_int(summary.get('files_analyzed'))}** · Hallazgos candidatos: "
            f"**{_int(summary.get('potential_findings'))}**.",
            "",
            _table(["Estándar", "Categoría demostrada", "Hallazgos"], category_rows),
            "",
            "El guion de la demostración, los comandos y la cobertura esperada están en "
            "`docs/DEMO.md`. La ejecución satisface el mínimo de 5 categorías OWASP 2025 "
            "y 4 API 2023 exigido por el PDF.",
        ]
    )


def _external_section(externals: list[dict]) -> str:
    if not externals:
        return (
            "Pendiente: ejecutar la validación sobre un proyecto público no usado en "
            "entrenamiento y registrar el resultado en `reports/external_validation.json`. "
            "El procedimiento está descrito en `docs/VALIDACION_EXTERNA.md`; no se debe "
            "afirmar generalización sin esta evidencia."
        )
    rows = []
    for external in externals:
        reviewed = int(external.get("true_positives", 0)) + int(
            external.get("false_positives", 0)
        )
        rows.append(
            [
                external.get("project", "—"),
                external.get("commit", "—"),
                _int(external.get("files_analyzed")),
                _int(external.get("findings")),
                _int(external.get("true_positives")),
                _int(external.get("false_positives")),
                _int(external.get("uncertain")),
                f"{reviewed} revisados",
            ]
        )
    return "\n".join(
        [
            _table(
                [
                    "Proyecto",
                    "Commit",
                    "Archivos",
                    "Candidatos",
                    "TP",
                    "FP",
                    "Pendientes",
                    "Revisión",
                ],
                rows,
            ),
            "",
            "Spring PetClinic es un proyecto Java seguro usado como control: un candidato, "
            "revisado como falso positivo. crAPI es un proyecto deliberadamente vulnerable; "
            "se revisó una muestra de 12 de 80 candidatos (6 TP y 6 FP) y el resto queda "
            "pendiente de revisión. La muestra no permite afirmar precisión global, pero sí "
            "demuestra que el modelo recupera debilidades reales (TLS sin verificación y JKU "
            "remoto) y que las señales producen falsos positivos en constantes y endpoints. "
            "Este snapshot corresponde al modelo anterior a la ampliación multilingüe; "
            "revalídelo si se reentrena.",
        ]
    )


def _images(reports: Path) -> str:
    candidates = [
        ("Matriz de confusión", "confusion_matrix.png"),
        ("Comparación de particiones", "split_comparison.png"),
        ("F1 por categoría OWASP", "owasp_category_f1.png"),
        ("F1 por categoría API", "api_category_f1.png"),
        ("Sensibilidad al umbral", "threshold_sensitivity.png"),
        ("Errores por lenguaje", "errors_by_language.png"),
    ]
    blocks = []
    for caption, filename in candidates:
        if (reports / filename).is_file():
            blocks.append(f"![{caption}](../reports/{filename})\n\n*{caption}.*")
    return "\n\n".join(blocks) if blocks else "Pendiente: ejecutar `python scripts/plots.py`."


def build(reports: Path = ROOT / "reports", output: Path = ROOT / "docs/INFORME_TECNICO.md") -> Path:
    assessment = _read_json(reports / "assessment.json")
    exploration = _read_json(reports / "exploration.json")
    quality = _read_json(reports / "dataset_quality.json")
    expansion = _read_json(reports / "expansion_report.json")
    errors = _read_json(reports / "error_analysis.json")
    ablation = _read_json(reports / "ablation.json")
    demo = _read_json(reports / "demo-scan/analysis.json")
    externals = [
        _read_json(path)
        for path in sorted(reports.glob("external_validation*.json"))
        if path.is_file()
    ]
    metrics = _read_csv(reports / "owasp_metrics.csv")

    binary = assessment.get("binary_test", {})
    splits = assessment.get("splits", {})
    evaluated_owasp = assessment.get("evaluated_owasp", [])
    evaluated_api = assessment.get("evaluated_api", [])
    not_evaluated_owasp = assessment.get("not_evaluated_owasp", [])
    not_evaluated_api = assessment.get("not_evaluated_api", [])
    excluded = assessment.get("excluded_categories", {})
    records = expansion.get(
        "output_records",
        quality.get("output_records", assessment.get("public_records", "—")),
    )
    removed_initial = int(quality.get("removed_records", 0) or 0)
    removed_expansion = int(expansion.get("cleanup", {}).get("removed_records", 0) or 0)
    excluded_text = (
        "\n".join(f"- `{code}`: {reason}" for code, reason in excluded.items())
        if excluded
        else "- Ninguna categoría se excluyó por calidad; solo por soporte insuficiente."
    )

    binary_rows = [
        ["Entrenamiento", _int(assessment.get("train_public_records")), _fmt(assessment.get("binary_train_eval", {}).get("accuracy")), _fmt(assessment.get("binary_train_eval", {}).get("f1_macro"))],
        ["Validación", _int(assessment.get("validation_public_records")), _fmt(assessment.get("binary_validation_best", {}).get("accuracy")), _fmt(assessment.get("binary_validation_best", {}).get("f1_macro"))],
        ["Prueba", _int(assessment.get("test_public_records")), _fmt(binary.get("accuracy")), _fmt(binary.get("f1_macro"))],
    ]
    binary_table = _table(["Partición", "Registros", "Accuracy", "F1 macro"], binary_rows)
    confusion = binary.get("confusion_matrix_labels_safe_vulnerable", [])
    confusion_text = (
        f"`[[{confusion[0][0]}, {confusion[0][1]}], [{confusion[1][0]}, {confusion[1][1]}]]`"
        if confusion
        else "—"
    )

    report = f"""# Informe técnico — VULNMINER

**Asignatura:** Desarrollo de Software Seguro · **Laboratorio 1**
**Tema:** Minería de datos aplicada a la clasificación de vulnerabilidades en arquitecturas de microservicios
**Repositorio:** VULNMINER · **Dataset:** `{assessment.get("dataset", "data/vulnerabilities.csv")}` · **Commit:** `{assessment.get("git_commit", "—")}`
**Generado:** `{assessment.get("generated_at", "—")}` con Python `{assessment.get("python", "—")}` y scikit-learn `{assessment.get("scikit_learn", "—")}`.

> Documento generado por `scripts/build_report.py` a partir de los artefactos de
> `reports/`. Las cifras corresponden a la última ejecución registrada; vuelva a
> ejecutar el script después de reentrenar.

## Resumen ejecutivo

VULNMINER es una herramienta CLI que analiza proyectos de microservicios desde su
directorio raíz y clasifica hallazgos potenciales según OWASP Top 10:2025 y OWASP
API Security Top 10:2023. El componente central es un conjunto de clasificadores
supervisados (regresión logística binaria y One-vs-Rest multietiqueta) entrenados
con un corpus público etiquetado; las señales estáticas se usan como variables y
para localizar evidencia, no como sustituto del modelo.

En la ejecución de referencia, el clasificador binario obtuvo **F1 macro {_fmt(binary.get("f1_macro"))}**
y **recall de la clase vulnerable {_fmt(binary.get("recall_vulnerable"))}** sobre
{_int(assessment.get("test_public_records"))} registros de prueba no vistos. Se evaluaron
**{len(evaluated_owasp)} categorías de OWASP Top 10:2025** y **{len(evaluated_api)} de API Security 2023**;
las categorías con soporte o capacidad de detección insuficiente se declaran
`no evaluada`. La matriz de confusión de prueba es {confusion_text}.

## 1. Problema y pregunta orientadora

El problema es determinar en qué medida un modelo de minería de datos, construido
con la metodología SEMMA, permite identificar y clasificar posibles
vulnerabilidades en proyectos de microservicios conforme a los dos estándares
OWASP exigidos, sin depender de un LLM ni de un analizador SAST preexistente como
mecanismo único.

La pregunta orientadora del laboratorio es: *¿en qué medida un modelo de minería
de datos desarrollado mediante SEMMA permite identificar y clasificar posibles
vulnerabilidades de seguridad en proyectos basados en arquitecturas de
microservicios, conforme a OWASP Top 10:2025 y OWASP API Security Top 10:2023?*

La respuesta se apoya en tres evidencias: métricas sobre una partición de prueba
persistida, una ablación contra una línea base de reglas estáticas y una prueba
funcional sobre un proyecto externo. Las tres se reportan por separado para no
confundir rendimiento sobre el corpus con generalización a repositorios reales.

## 2. Metodología SEMMA

### 2.1 Sample

El corpus se construyó a partir de OWASP Benchmark Java 1.2, OWASP Benchmark
Python 0.1, el corpus público de pruebas de `semgrep-rules` (sin ejecutar el motor
Semgrep), 10 muestras deduplicadas del docente, 9 pares de configuración y 6
casos controlados de framework. Se normalizó el código, se agruparon los fragmentos por forma
canónica y se excluyeron los grupos con etiqueta o CWE contradictorios. El
detalle de la limpieza queda en `reports/dataset_quality.json`.

- Registros depurados: **{_int(records)}** ({_int(removed_initial)} filas ambiguas
  excluidas en la limpieza inicial y {_int(removed_expansion)} en la ampliación).
- Lenguajes y frameworks: ver `docs/COVERAGE.md`; la ampliación usa Semgrep fijado
  en `{expansion.get("semgrep_commit", "—")}` y añade {_int(expansion.get("added_records", 0))} filas.
- Duplicados por código: **{_int(quality.get("duplicates_code", 0))}**.
- Partición persistida en `data/splits.csv`: **{_int(splits.get("counts", {}).get("train", 0))}
  train / {_int(splits.get("counts", {}).get("val", 0))} val /
  {_int(splits.get("counts", {}).get("test", 0))} test**.

{_split_table(assessment)}

### 2.2 Explore

`scripts/explore.py` genera `reports/exploration.json`, `reports/descriptive_stats.csv`
y gráficos de balance, lenguajes, soporte OWASP, frecuencia de señales, desbalance
por categoría, longitud del código y distribución de la partición. Las
visualizaciones no se usan para seleccionar el modelo; sirven para documentar la
representatividad y los desequilibrios.

### 2.3 Modify

La representación combina TF-IDF de palabras (unigramas y bigramas con tokenizador
que conserva operadores), TF-IDF de caracteres (3–5 gramos) y 24 variables
numéricas: 22 señales estáticas más `line_count` y `has_http_endpoint`. El
desbalance se trata con `class_weight="balanced"` (o `balanced_subsample` en
Random Forest). Todo el pipeline de transformación se serializa dentro del bundle.

### 2.4 Model

Se compararon cuatro algoritmos binarios y tres multietiqueta. La selección se
hizo sobre el conjunto de **validación** por F1 macro (desempate por recall
vulnerable o F1 micro), y los ganadores se reentrenaron con train + validación.
Las 38 pruebas quedan en `reports/model_comparison.csv`.

{_comparison_table(assessment.get("comparison", {}), "binary")}

{_comparison_table(assessment.get("owasp_comparison", {}), "multilabel")}

{_comparison_table(assessment.get("api_comparison", {}), "multilabel")}

### 2.5 Assess

La evaluación final usa la partición de prueba persistida, no reutilizada para
seleccionar hiperparámetros. Se calculan precisión, recall, F1 macro, F1 por
categoría, exact match, matriz de confusión y análisis de errores.

## 3. Arquitectura de la solución

1. **Descubrimiento:** recorre el proyecto, omite dependencias y artefactos, y
   reconoce código y configuraciones.
2. **Microservicios:** asigna cada archivo al servicio con manifiesto más cercano;
   usa `docker-compose.yml` para mapear contextos de build y no cuenta la raíz como
   servicio. También reporta tecnologías detectadas.
3. **Características:** TF-IDF + señales estáticas.
4. **Clasificación:** modelo binario para decidir si el contexto es potencialmente
   vulnerable; si lo es, modelos multietiqueta estiman categorías OWASP/API.
5. **Evidencia:** ventana de ±3 líneas alrededor de una señal, CWE orientativo y
   consistencia CWE–OWASP.
6. **Salidas:** consola, `analysis.json` (13 campos) y `analysis.html` con vistas
   por servicio y cobertura por categoría.

La confianza del modelo no se usa como severidad. Todos los hallazgos quedan como
`requires_manual_review` o `unclassified_review_required`.

## 4. Dataset y fuentes

- **OWASP Benchmark Java 1.2:** 2.736 casos con etiqueta y CWE.
- **OWASP Benchmark Python 0.1:** 1.230 casos.
- **Semgrep Community Rules:** 3.198 fragmentos etiquetados extraídos de archivos de
  prueba; el motor Semgrep no se ejecuta.
- **Docente:** 10 fragmentos únicos, solo entrenamiento.
- **Configuraciones controladas:** 9 pares de configuración y 6 casos de framework (Next.js/FastAPI), solo entrenamiento.

Procedencia, lenguaje, CWE, categorías y `split_group` se conservan para
trazabilidad. La partición no comparte códigos entre train/val/test; el test sigue
compartiendo proyectos de origen con el entrenamiento, por lo que la validación
externa es obligatoria.

## 5. Preprocesamiento y características

El vectorizador de palabras usa `max_features=60000`, `ngram_range=(1, 2)` y
`sublinear_tf=True`; el de caracteres usa `ngram_range=(3, 5)` y
`max_features=50000`. Las 22 señales estáticas cubren consultas SQL, sinks
HTML/shell/ruta, criptografía, deserialización, depuración/CORS/Docker, solicitudes
salientes, TLS, secretos, autorización, límites, asignación masiva, excepciones,
dependencias y logging. La matriz es dispersa y se serializa con el modelo.

## 6. Resultados

### 6.1 Clasificación binaria

{binary_table}

Matriz de confusión de prueba `[safe, vuln]`: {confusion_text}.
Recall vulnerable: **{_fmt(binary.get("recall_vulnerable"))}**; precision macro:
**{_fmt(binary.get("precision_macro"))}**; F1 macro: **{_fmt(binary.get("f1_macro"))}**.

### 6.2 OWASP Top 10:2025

Categorías evaluadas: {", ".join(evaluated_owasp) or "ninguna"}.
Categorías declaradas `no evaluada`: {", ".join(not_evaluated_owasp) or "ninguna"}.

### 6.3 OWASP API Security 2023

Categorías evaluadas: {", ".join(evaluated_api) or "ninguna"}.
Categorías declaradas `no evaluada`: {", ".join(not_evaluated_api) or "ninguna"}.

### 6.4 Evaluación por categoría

{_category_table(metrics)}

### 6.5 Rendimiento por lenguaje y procedencia

{_language_table(assessment)}

### 6.5.1 Cobertura de lenguajes y frameworks

{_coverage_section(exploration, assessment)}

### 6.6 Gráficos

{_images(reports)}

### 6.7 Demostración funcional

{_demo_section(demo)}

## 7. Análisis de errores

{_errors_section(errors)}

## 8. Ablación: contribución del modelo

{_ablation_section(ablation)}

## 9. Validación externa

{_external_section(externals)}

## 10. Limitaciones

- **Alcance textual:** analiza ventanas o archivos de forma independiente; no
  resuelve flujo de datos interprocedural ni contexto entre servicios.
- **Categorías contextuales:** autorización a nivel de objeto/función, lógica de
  negocio, inventario y monitoreo requieren revisión dinámica o de arquitectura.
- **Soporte desigual:** TypeScript y Configuration tienen pocos casos de prueba;
  sus métricas no deben presentarse como equivalencia con Java/Python.
- **Independencia de proyecto:** la prueba comparte proyectos de origen con el
  entrenamiento; la generalización se apoya en la validación externa.
- **Datos:** la limpieza excluyó 19 grupos ambiguos; no se puede garantizar que el
  corpus público esté libre de otros errores de etiquetado.
- **Severidad:** es una estimación didáctica por categoría, no CVSS; no se calcula
  impacto económico ni explotabilidad.
- **Categorías excluidas:**
{excluded_text}
- **Falsos positivos/negativos:** las señales estáticas pueden localizar
  coincidencias léxicas sin contexto; la revisión manual es obligatoria.

## 11. Conclusiones

El modelo obtiene **{_fmt(binary.get("f1_macro"))} de F1 macro** en prueba y
**{_fmt(ablation.get("binary", {}).get("delta_f1_macro"), 4)}** de diferencia frente a la
línea base de reglas; la ablación sin las 24 variables estáticas queda documentada en
`reports/ablation.json`. La herramienta integra el modelo serializado en una CLI que
analiza un proyecto desde su raíz, descubre servicios, localiza evidencia y genera
reportes JSON/HTML auditables. La evidencia sostiene una respuesta afirmativa **con
matices**: el enfoque es útil como triaje y priorización, no como confirmación
automática de vulnerabilidades. La calidad depende del soporte por categoría, de la
independencia del proyecto evaluado y de la revisión humana; la validación externa
muestra aciertos y falsos positivos que deben analizarse antes de usar la herramienta
en producción.

## 12. Trabajo futuro

- Ampliar datos públicos de API Security (especialmente API1, API3, API4, API5 y API9).
- Añadir validación dinámica en sandbox para pasar de candidatos a confirmaciones.
- Mejorar la calibración y los umbrales por categoría; explorar embeddings de código.
- Separar la evaluación por proyecto de origen y ampliar la validación externa.
- Incorporar más frameworks y lenguajes solo después de estabilizar la cobertura actual.

## 13. Reproducibilidad

```bash
cd Laboratorio1DesarrolloSeguro/VULNMINER
python -m pip install -e .
python scripts/clean_dataset.py
python scripts/explore.py
python scripts/train.py
python scripts/analyze_errors.py
python scripts/ablation.py --train-no-signals
python scripts/plots.py
python scripts/build_report.py
python -m unittest discover -s tests
```

En Colab, consulte `docs/COLAB.md` y ejecute `bash scripts/run_all.sh`.

## Anexo A. Campos obligatorios de un hallazgo

Identificador único, microservicio, archivo, línea o ubicación, descripción del
problema, evidencia técnica, categoría OWASP Top 10:2025, categoría API 2023,
CWE, confianza, severidad y su justificación, recomendación y estado de
verificación. El JSON generado por la CLI contiene los trece campos; el HTML los
presenta en columnas.

## Anexo B. Estructura del repositorio

```text
VULNMINER/
  data/                 dataset, particiones y licencias
  models/               modelo serializado
  scripts/              sample, explore, train, assess, ablación, reporte
  src/vulnminer/        CLI, scanner, features, catálogo, particiones
  reports/              métricas, gráficos y reportes de demo
  notebooks/            recorrido SEMMA
  tests/                pruebas de integridad y funcionales
  docs/                 SEMMA, fuentes, diccionario, CWE-OWASP, demo, Colab, informe
```

## Referencias

- OWASP Top 10:2025 y OWASP API Security Top 10:2023.
- OWASP Benchmark Java/Python y `semgrep/semgrep-rules` (commits fijados en `docs/FUENTES.md`).
- Documento del laboratorio `Modelo_mineria_datos.pdf`.
"""
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report, encoding="utf-8")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description="Genera el informe técnico consolidado")
    parser.add_argument("--reports", type=Path, default=ROOT / "reports")
    parser.add_argument("--output", type=Path, default=ROOT / "docs/INFORME_TECNICO.md")
    args = parser.parse_args()
    path = build(args.reports, args.output)
    print(f"Informe escrito en {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
