# SEMMA: ejecución, ajuste de hiperparámetros y resultados

Ejecución sobre el corpus ampliado (`data/vulnerabilities.csv`, 9.312 registros) y
la partición persistida en `data/splits.csv`. Los artefactos completos están en
`reports/`; la cobertura por lenguaje/framework está en `docs/COVERAGE.md`.

## 1. Sample

El corpus original integraba OWASP Benchmark Java 1.2, OWASP Benchmark Python 0.1,
el corpus público de casos de prueba de **Semgrep Community Rules** (sin ejecutar
el motor Semgrep), 10 muestras del docente y 9 pares de configuración. Después se
amplió con lenguajes y frameworks nuevos:

- 2.307 filas añadidas: 2.301 del corpus Semgrep fijado en
  `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` y 6 casos controlados de Next.js y
  FastAPI.
- 178 filas ambiguas o duplicadas descartadas en la depuración posterior.
- Resultado: **9.312 registros** (`5.208` vulnerables, `4.104` seguros), sin códigos
  duplicados.
- Partición: **6.586 train / 1.420 val / 1.306 test**; el train incluye 6.561
  registros públicos y 25 filas docente/sintéticas. Sin códigos compartidos entre
  particiones.

Detalle en `reports/dataset_quality.json` (limpieza inicial) y
`reports/expansion_report.json` (ampliación).

## 2. Explore

`scripts/explore.py` produce `reports/exploration.json`,
`reports/descriptive_stats.csv`, `reports/split_distribution.csv`,
`reports/framework_distribution.csv` y gráficos de etiquetas, lenguajes,
frameworks, soporte OWASP, frecuencia de señales, desbalance, longitud y
partición.

Lenguajes: Java 3.379; Python 2.753; JavaScript 708; Ruby 636; Go 510; PHP 290;
Terraform 280; Configuration 262; C# 202; Scala 120; TypeScript 87; Kotlin 47;
Bash 32; Swift 6. Frameworks inferidos: Flask 246, Django 261, Express 218,
Spring Boot 134, Rails 343, Laravel 42, FastAPI 7, Next.js 3, NestJS 2, Angular 8,
además de las etiquetas genéricas por lenguaje.

El desbalance es fuerte por categoría: A05 concentra 2.297 casos públicos y A10
solo 3; API8 tiene 288 y API1/API5 solo 9/7. Los lenguajes nuevos tienen soporte
desigual y no se presentan como equivalentes a Java/Python.

## 3. Modify

`src/vulnminer/features.py` combina:

- TF-IDF de palabras (unigramas y bigramas, tokenizador que conserva operadores y
  símbolos, `max_features=60000`, `sublinear_tf=True`).
- TF-IDF de caracteres (3–5 gramos, `max_features=50000`, `sublinear_tf=True`).
- 24 variables numéricas: 22 señales estáticas + `line_count` + `has_http_endpoint`.

Las señales son variables del modelo y también localizan evidencia; se priorizan
por especificidad. El desbalance se maneja con `class_weight="balanced"`
(`balanced_subsample` en Random Forest).

## 4. Model

38 pruebas de validación (16 binarias, 11 OWASP, 11 API). Selección por F1 macro en
validación, desempate por recall vulnerable o F1 micro. Ganadores:

| Tarea | Ganador | Hiperparámetros | Umbral | Validación |
|---|---|---|---:|---:|
| Binario | Regresión logística | `C=4.0`, `class_weight=balanced` | 0,55 | F1 macro 0,8226 |
| OWASP 2025 | OvR regresión logística | `C=4.0`, `class_weight=balanced` | 0,50 | macro activo 0,8227 |
| API 2023 | OvR SVM calibrado | `C=0.25`, `class_weight=balanced` | 0,40 | macro activo 0,6821 |

Modelo y pipelines serializados en `models/vulnminer.joblib` con hashes del dataset
y partición, umbrales, seed, versión de scikit-learn y estado de categorías.
**API3:2023 se declara `no evaluada`** por F1 cercano al azar; las demás categorías
sin soporte también.

## 5. Assess

### Clasificación binaria (prueba independiente, 1.306 registros)

| Partición | Registros | Accuracy | Precision macro | Recall macro | F1 macro | Recall vulnerable |
|---|---:|---:|---:|---:|---:|---:|
| Entrenamiento público | 6.561 | 0,9663 | 0,9655 | 0,9663 | 0,9659 | 0,9665 |
| Validación | 1.420 | 0,8254 | 0,8211 | 0,8254 | 0,8226 | 0,8250 |
| **Prueba** | **1.306** | **0,8492** | **0,8456** | **0,8480** | **0,8467** | **0,8564** |

Matriz de confusión `[safe, vuln]`: `[[471, 90], [107, 638]]`; 197 errores
(90 falsos positivos, 107 falsos negativos).

### Multietiqueta en prueba

- **OWASP Top 10:2025 (6 evaluadas):** F1 micro 0,8896; F1 macro activo 0,8397;
  exact match 0,8497. A01 0,7963; A02 0,8333; A04 0,9119; A05 0,9413; A07 0,7742;
  A08 0,7812. `no evaluada`: A03, A06, A09, A10.
- **OWASP API Security 2023 (4 evaluadas):** F1 micro 0,7500; F1 macro activo
  0,6543; exact match 0,9289. API2 0,7755; API7 0,4375; API8 0,9213; API10 0,4828.
  `no evaluada`: API1, API3, API4, API5, API6, API9.

### Por lenguaje y framework

| Lenguaje | Test | F1 macro |
|---|---:|---:|
| Java | 497 | 0,9294 |
| Python | 406 | 0,8325 |
| JavaScript | 105 | 0,7437 |
| Ruby | 86 | 0,7790 |
| Go | 70 | 0,6559 |
| PHP | 36 | 0,7243 |
| Terraform | 41 | 0,6095 |
| Configuration | 30 | 0,5971 |
| C# | 17 | 0,7167 |
| Scala | 12 | 0,5804 |
| TypeScript | 3 | 0,4000 |
| Kotlin | 3 | 1,0000 |

Bash y Swift no tienen casos de prueba independientes. En frameworks, Java
Servlet 0,9706; Python Web 0,9039; Flask 0,7424; Express 0,7000; Rails 0,7393;
Django 0,5935; Spring Boot 0,4000; Next.js/FastAPI aparecen solo con casos
controlados y no se presentan como validados. Detalle en
`reports/coverage_languages.csv`, `reports/coverage_frameworks.csv` y
`docs/COVERAGE.md`.

### Errores y ablación

`reports/error_analysis.md` resume los 197 errores por lenguaje, procedencia y CWE,
con ejemplos. `reports/ablation.md` compara con una línea base de señales + tabla
CWE–OWASP:

- Binario: modelo 0,8467 vs señales 0,4657 (**+0,3810** de F1 macro).
- OWASP: modelo 0,8896 vs señales 0,3446 (**+0,5450** de F1 micro).
- API: modelo 0,7500 vs señales 0,3867 (**+0,3633** de F1 micro).
- Sin las 24 variables estáticas: F1 binario 0,8267 (**−0,0200** frente al modelo).

### Gráficos y validación externa

`reports/confusion_matrix.png`, `owasp_category_f1.png`, `api_category_f1.png`,
`split_comparison.png`, `threshold_sensitivity.png`, `errors_by_language.png`.

La validación externa (`docs/VALIDACION_EXTERNA.md`) corresponde al modelo anterior
a la ampliación: Spring PetClinic (1 FP) y crAPI (muestra de 12: 6 TP, 6 FP, 68
pendientes). Debe revalidarse si se usa el modelo ampliado para afirmar
generalización.

La demostración (`docs/DEMO.md`) mantiene 5 servicios, 14 archivos y evidencia de
6 categorías OWASP Top 10:2025 y 4 API Security 2023.
