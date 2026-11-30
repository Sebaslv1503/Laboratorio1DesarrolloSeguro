# Informe técnico — VULNMINER

**Asignatura:** Desarrollo de Software Seguro · **Laboratorio 1**
**Tema:** Minería de datos aplicada a la clasificación de vulnerabilidades en arquitecturas de microservicios
**Repositorio:** VULNMINER · **Dataset:** `data/vulnerabilities.csv` · **Commit:** `c1678f374091504b01a65093ba5f3b2c18105988`
**Generado:** `2026-11-30T22:30:34.412477+00:00` con Python `3.13.18` y scikit-learn `1.9.1`.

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

En la ejecución de referencia, el clasificador binario obtuvo **F1 macro 0.8816**
y **recall de la clase vulnerable 0.9114** sobre
1534 registros de prueba no vistos. Se evaluaron
**6 categorías de OWASP Top 10:2025** y **4 de API Security 2023**;
las categorías con soporte o capacidad de detección insuficiente se declaran
`no evaluada`. La matriz de confusión de prueba es `[[603, 107], [73, 751]]`.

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

- Registros depurados: **10899**; en total se excluyeron **260
  filas ambiguas o duplicadas** a lo largo de la limpieza inicial y las ampliaciones.
- Lenguajes y frameworks: ver `docs/COVERAGE.md` y `docs/VALIDATION_POLICY.md`.
  Las fuentes ampliadas son Semgrep (incluido Rust), Juliet C/C++ y ejemplos públicos
  de FastAPI/Next.js; cada una tiene licencia y procedencia en `data/licenses/` y
  `docs/FUENTES.md`.
- Duplicados por código: **0**.
- Partición persistida en `data/splits.csv`: **7700
  train / 1665 val /
  1534 test**.

| Partición | Registros | Proporción |
|---|---|---|
| train | 7700 | 0.7065 |
| val | 1665 | 0.1528 |
| test | 1534 | 0.1407 |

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

| Algoritmo | Hiperparámetros | Accuracy | Precision macro | Recall macro | F1 macro | Recall vulnerable |
|---|---|---|---|---|---|---|
| logistic_regression | {'C': 4.0} | 0.8444 | 0.8426 | 0.8438 | 0.8431 | 0.8504 |
| linear_svm | {'C': 2.0} | 0.8583 | 0.8596 | 0.8537 | 0.8558 | 0.8996 |
| random_forest | {'n_estimators': 150, 'max_depth': 40} | 0.8378 | 0.8526 | 0.8267 | 0.8315 | 0.9378 |
| complement_nb | {'alpha': 0.1} | 0.6781 | 0.6787 | 0.6651 | 0.6652 | 0.7948 |

| Algoritmo | Hiperparámetros | Umbral | F1 micro | F1 macro activo | Exact match |
|---|---|---|---|---|---|
| ovr_logistic_regression | {'C': 4.0} | 0.45 | 0.8682 | 0.8322 | 0.8264 |
| ovr_linear_svm | {'C': 1.0} | 0.50 | 0.8515 | 0.8163 | 0.8002 |
| ovr_complement_nb | {'alpha': 0.1} | 0.55 | 0.7471 | 0.6610 | 0.6572 |

| Algoritmo | Hiperparámetros | Umbral | F1 micro | F1 macro activo | Exact match |
|---|---|---|---|---|---|
| ovr_logistic_regression | {'C': 4.0} | 0.45 | 0.8030 | 0.7584 | 0.9432 |
| ovr_linear_svm | {'C': 1.0} | 0.40 | 0.7789 | 0.7433 | 0.9323 |
| ovr_complement_nb | {'alpha': 1.0} | 0.35 | 0.5267 | 0.4314 | 0.8766 |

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
- **Juliet Test Suite 1.3:** 1.554 funciones C/C++ etiquetadas por CWE, con licencia CC0.
- **Rust de Semgrep:** 26 filas etiquetadas; soporte de prueba insuficiente.
- **Ejemplos públicos FastAPI/Next.js:** 7 filas (SSTI, autorización y versiones vulnerables de Next.js).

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

| Partición | Registros | Accuracy | F1 macro |
|---|---|---|---|
| Entrenamiento | 7675 | 0.9763 | 0.9762 |
| Validación | 1665 | 0.8583 | 0.8558 |
| Prueba | 1534 | 0.8827 | 0.8816 |

Matriz de confusión de prueba `[safe, vuln]`: `[[603, 107], [73, 751]]`.
Recall vulnerable: **0.9114**; precision macro:
**0.8837**; F1 macro: **0.8816**.

### 6.2 OWASP Top 10:2025

Categorías evaluadas: A01:2025, A02:2025, A04:2025, A05:2025, A07:2025, A08:2025.
Categorías declaradas `no evaluada`: A03:2025, A06:2025, A09:2025, A10:2025.

### 6.3 OWASP API Security 2023

Categorías evaluadas: API10:2023, API2:2023, API7:2023, API8:2023.
Categorías declaradas `no evaluada`: API1:2023, API3:2023, API4:2023, API5:2023, API6:2023, API9:2023.

### 6.4 Evaluación por categoría

| Estándar | Categoría | Nombre | Estado | Soporte test | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| OWASP Top 10:2025 | A01:2025 | Broken Access Control | evaluada | 113 | 0.8115 | 0.8761 | 0.8426 |
| OWASP Top 10:2025 | A02:2025 | Security Misconfiguration | evaluada | 36 | 0.7778 | 0.7778 | 0.7778 |
| OWASP Top 10:2025 | A03:2025 | Software Supply Chain Failures | no evaluada | 0 | — | — | — |
| OWASP Top 10:2025 | A04:2025 | Cryptographic Failures | evaluada | 172 | 0.9375 | 0.9593 | 0.9483 |
| OWASP Top 10:2025 | A05:2025 | Injection | evaluada | 350 | 0.9490 | 0.9571 | 0.9531 |
| OWASP Top 10:2025 | A06:2025 | Insecure Design | no evaluada | 0 | — | — | — |
| OWASP Top 10:2025 | A07:2025 | Authentication Failures | evaluada | 41 | 0.7959 | 0.9512 | 0.8667 |
| OWASP Top 10:2025 | A08:2025 | Software or Data Integrity Failures | evaluada | 33 | 0.7576 | 0.7576 | 0.7576 |
| OWASP Top 10:2025 | A09:2025 | Security Logging and Alerting Failures | no evaluada | 3 | — | — | — |
| OWASP Top 10:2025 | A10:2025 | Mishandling of Exceptional Conditions | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API1:2023 | Broken Object Level Authorization | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API2:2023 | Broken Authentication | evaluada | 42 | 0.8000 | 0.9524 | 0.8696 |
| OWASP API Security Top 10:2023 | API3:2023 | Broken Object Property Level Authorization | no evaluada | 12 | — | — | — |
| OWASP API Security Top 10:2023 | API4:2023 | Unrestricted Resource Consumption | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API5:2023 | Broken Function Level Authorization | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API6:2023 | Unrestricted Access to Sensitive Business Flows | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API7:2023 | Server Side Request Forgery | evaluada | 18 | 0.6923 | 0.5000 | 0.5806 |
| OWASP API Security Top 10:2023 | API8:2023 | Security Misconfiguration | evaluada | 43 | 0.9250 | 0.8605 | 0.8916 |
| OWASP API Security Top 10:2023 | API9:2023 | Improper Inventory Management | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API10:2023 | Unsafe Consumption of APIs | evaluada | 8 | 0.5385 | 0.8750 | 0.6667 |

### 6.5 Rendimiento por lenguaje y procedencia

| Grupo | Registros | Accuracy | F1 macro | Recall vulnerable |
|---|---|---|---|---|
| C | 173 | 0.9884 | 0.9873 | 1.0000 |
| C# | 17 | 0.8235 | 0.7733 | 1.0000 |
| C++ | 54 | 1.0000 | 1.0000 | 1.0000 |
| Configuration | 30 | 0.7000 | 0.6827 | 0.7778 |
| Go | 70 | 0.8286 | 0.6764 | 0.9815 |
| Java | 497 | 0.9437 | 0.9436 | 0.9533 |
| JavaScript | 105 | 0.6952 | 0.6701 | 0.8095 |
| Kotlin | 3 | 1.0000 | 1.0000 | 1.0000 |
| PHP | 36 | 0.7778 | 0.7500 | 0.9091 |
| Python | 406 | 0.8547 | 0.8539 | 0.8584 |
| Ruby | 86 | 0.8023 | 0.8021 | 0.8571 |
| Rust | 1 | 1.0000 | 1.0000 | 1.0000 |
| Scala | 12 | 0.5833 | 0.5556 | 0.8333 |
| Terraform | 41 | 0.9024 | 0.7230 | 0.9211 |
| TypeScript | 3 | 0.6667 | 0.4000 | 0.6667 |
| Juliet Test Suite 1.3 (procedencia) | 227 | 0.9912 | 0.9908 | 1.0000 |
| OWASP Benchmark Java 1.2 (procedencia) | 409 | 0.9804 | 0.9804 | 0.9953 |
| OWASP Benchmark Python 0.1 (procedencia) | 183 | 0.9235 | 0.9190 | 0.9545 |
| Semgrep Community Rules (procedencia) | 715 | 0.7818 | 0.7588 | 0.8497 |

### 6.5.1 Cobertura de lenguajes y frameworks

La cobertura distingue **reconocido**, **con datos** y **validado**. El estado sigue la política de `docs/VALIDATION_POLICY.md`: `validated` exige soporte de prueba ≥ 30 y un límite inferior del IC bootstrap ≥ 0.50.

### Lenguajes
| Lenguaje | Registros | Soporte test | F1 macro | IC 95% inf. | IC 95% sup. | Estado |
|---|---|---|---|---|---|---|
| Java | 3379 | 497 | 0.9436 | 0.9235 | 0.9637 | validated |
| Python | 2756 | 406 | 0.8539 | 0.8190 | 0.8884 | validated |
| C | 1165 | 173 | 0.9873 | 0.9650 | 1.0000 | validated |
| JavaScript | 708 | 105 | 0.6701 | 0.5722 | 0.7576 | validated |
| Ruby | 636 | 86 | 0.8021 | 0.7171 | 0.8835 | validated |
| Go | 510 | 70 | 0.6764 | 0.5238 | 0.8111 | validated |
| C++ | 389 | 54 | 1.0000 | 1.0000 | 1.0000 | validated |
| PHP | 290 | 36 | 0.7500 | 0.5669 | 0.8831 | validated |
| Terraform | 280 | 41 | 0.7230 | 0.4605 | 0.9376 | insufficient performance |
| Configuration | 266 | 30 | 0.6827 | 0.4750 | 0.8566 | insufficient performance |
| C# | 202 | 17 | 0.7733 | 0.4333 | 1.0000 | low support |
| Scala | 120 | 12 | 0.5556 | 0.2500 | 0.8286 | low support |
| TypeScript | 87 | 3 | 0.4000 | 0.0000 | 1.0000 | not validated |
| Kotlin | 47 | 3 | 1.0000 | 1.0000 | 1.0000 | not validated |
| Bash | 32 | 0 | — | — | — | not validated |
| Rust | 26 | 1 | 1.0000 | 0.0000 | 0.0000 | not validated |
| Swift | 6 | 0 | — | — | — | not validated |

### Frameworks
| Framework | Registros | Soporte test | F1 macro | IC 95% inf. | IC 95% sup. | Estado |
|---|---|---|---|---|---|---|
| Java Servlet | 2736 | 409 | 0.9804 | 0.9658 | 0.9926 | validated |
| Python Web | 1230 | 183 | 0.9190 | 0.8780 | 0.9584 | validated |
| C | 1165 | 173 | 0.9873 | 0.9650 | 1.0000 | validated |
| Python | 927 | 115 | 0.8231 | 0.7523 | 0.8927 | validated |
| JavaScript | 520 | 86 | 0.6720 | 0.5670 | 0.7770 | validated |
| Java | 516 | 84 | 0.7857 | 0.6972 | 0.8681 | validated |
| Go | 510 | 70 | 0.6764 | 0.5238 | 0.8111 | validated |
| C++ | 389 | 54 | 1.0000 | 1.0000 | 1.0000 | validated |
| Rails | 343 | 39 | 0.7636 | 0.6144 | 0.8941 | validated |
| Ruby | 293 | 47 | 0.8291 | 0.7151 | 0.9151 | validated |
| Terraform | 280 | 41 | 0.7230 | 0.4605 | 0.9376 | insufficient performance |
| Django | 261 | 74 | 0.6329 | 0.5035 | 0.7465 | validated |
| Configuration | 255 | 29 | 0.7071 | 0.5054 | 0.8752 | low support |
| PHP | 248 | 36 | 0.7500 | 0.5669 | 0.8831 | validated |
| Flask | 246 | 12 | 0.6975 | 0.3684 | 1.0000 | low support |
| Express | 218 | 19 | 0.6316 | 0.3942 | 0.8403 | low support |
| C# | 202 | 17 | 0.7733 | 0.4333 | 1.0000 | low support |
| Spring Boot | 134 | 5 | 0.2857 | 0.0000 | 0.4444 | not validated |
| Scala | 120 | 12 | 0.5556 | 0.2500 | 0.8286 | low support |
| Pyramid | 77 | 22 | 0.8472 | 0.4762 | 1.0000 | low support |
| Kotlin | 47 | 3 | 1.0000 | 1.0000 | 1.0000 | not validated |
| Laravel | 42 | 0 | — | — | — | not validated |
| TypeScript | 41 | 3 | 0.4000 | 0.0000 | 1.0000 | not validated |
| Bash | 32 | 0 | — | — | — | not validated |
| Rust | 26 | 1 | 1.0000 | 0.0000 | 0.0000 | not validated |
| FastAPI | 10 | 0 | — | — | — | not validated |
| Angular | 8 | 0 | — | — | — | not validated |
| Next.js | 7 | 0 | — | — | — | not validated |
| Swift | 6 | 0 | — | — | — | not validated |

Los casos controlados de Next.js/FastAPI y los lenguajes con pocos casos pueden aparecer como `low support` o `not validated`; es el resultado esperado, no un defecto del modelo. El F1 alto de C/C++ procede de las plantillas regulares de Juliet y no demuestra generalización a repositorios C/C++ reales.

### 6.6 Gráficos

![Matriz de confusión](../reports/confusion_matrix.png)

*Matriz de confusión.*

![Comparación de particiones](../reports/split_comparison.png)

*Comparación de particiones.*

![F1 por categoría OWASP](../reports/owasp_category_f1.png)

*F1 por categoría OWASP.*

![F1 por categoría API](../reports/api_category_f1.png)

*F1 por categoría API.*

![Sensibilidad al umbral](../reports/threshold_sensitivity.png)

*Sensibilidad al umbral.*

![Errores por lenguaje](../reports/errors_by_language.png)

*Errores por lenguaje.*

### 6.7 Demostración funcional

El fixture de `examples/demo-microservices` se escaneó desde su raíz con la CLI. Es una demostración controlada, no un proyecto desconocido.

| Servicio | Archivos | Tecnologías |
|---|---|---|
| api-gateway | 2 | Node.js |
| auth-service | 2 | Express, Node.js |
| order-service | 2 | FastAPI, Python |
| product-service | 5 | Java, Spring Boot |
| user-service | 2 | FastAPI, Python |

Microservicios: **5** · Archivos: **14** · Hallazgos candidatos: **12**.

| Estándar | Categoría demostrada | Hallazgos |
|---|---|---|
| OWASP 2025 | A01:2025 | 2 |
| OWASP 2025 | A02:2025 | 4 |
| OWASP 2025 | A04:2025 | 2 |
| OWASP 2025 | A05:2025 | 2 |
| OWASP 2025 | A07:2025 | 1 |
| OWASP 2025 | A08:2025 | 1 |
| API 2023 | API10:2023 | 1 |
| API 2023 | API2:2023 | 1 |
| API 2023 | API7:2023 | 1 |
| API 2023 | API8:2023 | 4 |

El guion de la demostración, los comandos y la cobertura esperada están en `docs/DEMO.md`. La ejecución satisface el mínimo de 5 categorías OWASP 2025 y 4 API 2023 exigido por el PDF.

## 7. Análisis de errores

| Métrica | Valor |
|---|---|
| Registros de prueba | 1534 |
| F1 macro | 0.8816 |
| Recall vulnerable | 0.9114 |
| Errores | 180 |
| Falsos positivos | 107 |
| Falsos negativos | 73 |
| Tasa de error | 0.1173 |

| Lenguaje | Soporte | F1 macro | FP | FN |
|---|---|---|---|---|
| C | 173 | 0.9873 | 2 | 0 |
| C# | 17 | 0.7733 | 3 | 0 |
| C++ | 54 | 1.0000 | 0 | 0 |
| Configuration | 30 | 0.6827 | 5 | 4 |
| Go | 70 | 0.6764 | 11 | 1 |
| Java | 497 | 0.9436 | 16 | 12 |
| JavaScript | 105 | 0.6701 | 20 | 12 |
| Kotlin | 3 | 1.0000 | 0 | 0 |
| PHP | 36 | 0.7500 | 6 | 2 |
| Python | 406 | 0.8539 | 28 | 31 |
| Ruby | 86 | 0.8021 | 11 | 6 |
| Rust | 1 | 1.0000 | 0 | 0 |
| Scala | 12 | 0.5556 | 4 | 1 |
| Terraform | 41 | 0.7230 | 1 | 3 |
| TypeScript | 3 | 0.4000 | 0 | 1 |

Los falsos negativos concentran el riesgo operativo (vulnerabilidades no reportadas); los falsos positivos afectan la confianza y deben revisarse. La brecha entre OWASP Benchmark y Semgrep (0.98 vs 0.75 F1 macro en la ejecución de referencia) muestra que el rendimiento depende de la familia de datos; por eso se exige la validación externa.

## 8. Ablación: contribución del modelo

La línea base aplica las señales estáticas y la tabla CWE–OWASP sobre el mismo fragmento. La ablación mide si el modelo supera esa heurística.

| Tarea | Método | F1 reportado | Recall reportado |
|---|---|---|---|
| Binario | Modelo | 0.8816 | 0.9114 |
| Binario | Señales estáticas | 0.4536 | 0.1784 |
| OWASP 2025 | Modelo | 0.9128 | 0.8577 |
| OWASP 2025 | Señales estáticas | 0.2968 | 0.3127 |
| API 2023 | Modelo | 0.8194 | 0.7521 |
| API 2023 | Señales estáticas | 0.3611 | 0.2093 |

Sin las 24 variables estáticas, el F1 macro binario es `0.8379` (delta frente al modelo completo: `-0.0437`).

## 9. Validación externa

| Proyecto | Commit | Archivos | Candidatos | TP | FP | Pendientes | Revisión |
|---|---|---|---|---|---|---|---|
| spring-petclinic | 388d37d5d3cce226533390f700ccbfde332b4abe | 175 | 3 | 0 | 3 | 0 | 3 revisados |
| crapi | b5fc307f3e5f875809b095b771108ef342a33724 | 424 | 87 | 6 | 6 | 75 | 12 revisados |


Se revisaron 15 candidatos: 6 TP y 9 FP; quedan 75 pendientes. Spring PetClinic es el control seguro; crAPI es el proyecto deliberadamente vulnerable. La muestra no permite afirmar precisión global, pero muestra que el modelo recupera debilidades reales (TLS sin verificación y JKU remoto) y que las señales producen falsos positivos en constantes y endpoints. El JSON incluye el hash del modelo; el informe advierte si no coincide.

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
- `API3:2023`: Soporte público suficiente, pero F1 de validación 0.13 y de prueba 0.12: el clasificador no distingue esta categoría con evidencia suficiente. Se excluye del modelo final y se declara no evaluada; requiere datos adicionales o validación contextual.
- **Falsos positivos/negativos:** las señales estáticas pueden localizar
  coincidencias léxicas sin contexto; la revisión manual es obligatoria.

## 11. Conclusiones

El modelo obtiene **0.8816 de F1 macro** en prueba y
**0.4279** de diferencia frente a la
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
