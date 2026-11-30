# Informe técnico — VULNMINER

**Asignatura:** Desarrollo de Software Seguro · **Laboratorio 1**
**Tema:** Minería de datos aplicada a la clasificación de vulnerabilidades en arquitecturas de microservicios
**Repositorio:** VULNMINER · **Dataset:** `data/vulnerabilities.csv` · **Commit:** `fc821f6c1356fca346830d776681d4f085454a6a`
**Generado:** `2026-11-30T20:40:29.703993+00:00` con Python `3.14.10` y scikit-learn `1.9.1`.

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

En la ejecución de referencia, el clasificador binario obtuvo **F1 macro 0.8467**
y **recall de la clase vulnerable 0.8564** sobre
1306 registros de prueba no vistos. Se evaluaron
**6 categorías de OWASP Top 10:2025** y **4 de API Security 2023**;
las categorías con soporte o capacidad de detección insuficiente se declaran
`no evaluada`. La matriz de confusión de prueba es `[[471, 90], [107, 638]]`.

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

- Registros depurados: **9312** (38 filas ambiguas
  excluidas en la limpieza inicial y 178 en la ampliación).
- Lenguajes y frameworks: ver `docs/COVERAGE.md`; la ampliación usa Semgrep fijado
  en `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` y añade 2307 filas.
- Duplicados por código: **0**.
- Partición persistida en `data/splits.csv`: **6586
  train / 1420 val /
  1306 test**.

| Partición | Registros | Proporción |
|---|---|---|
| train | 6586 | 0.7073 |
| val | 1420 | 0.1525 |
| test | 1306 | 0.1402 |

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
| logistic_regression | {'C': 4.0} | 0.8254 | 0.8211 | 0.8254 | 0.8226 | 0.8250 |
| linear_svm | {'C': 2.0} | 0.8218 | 0.8453 | 0.7991 | 0.8077 | 0.9498 |
| random_forest | {'n_estimators': 150, 'max_depth': 40} | 0.8127 | 0.8210 | 0.7955 | 0.8018 | 0.9094 |
| complement_nb | {'alpha': 0.1} | 0.6986 | 0.6926 | 0.6816 | 0.6839 | 0.7944 |

| Algoritmo | Hiperparámetros | Umbral | F1 micro | F1 macro activo | Exact match |
|---|---|---|---|---|---|
| ovr_logistic_regression | {'C': 4.0} | 0.50 | 0.8788 | 0.8227 | 0.8237 |
| ovr_linear_svm | {'C': 1.0} | 0.50 | 0.8680 | 0.8163 | 0.8115 |
| ovr_complement_nb | {'alpha': 0.1} | 0.55 | 0.7663 | 0.6697 | 0.6610 |

| Algoritmo | Hiperparámetros | Umbral | F1 micro | F1 macro activo | Exact match |
|---|---|---|---|---|---|
| ovr_logistic_regression | {'C': 4.0} | 0.50 | 0.7608 | 0.6636 | 0.9302 |
| ovr_linear_svm | {'C': 0.25} | 0.40 | 0.7473 | 0.6821 | 0.9217 |
| ovr_complement_nb | {'alpha': 1.0} | 0.55 | 0.4933 | 0.4222 | 0.8580 |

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

| Partición | Registros | Accuracy | F1 macro |
|---|---|---|---|
| Entrenamiento | 6561 | 0.9663 | 0.9659 |
| Validación | 1420 | 0.8254 | 0.8226 |
| Prueba | 1306 | 0.8492 | 0.8467 |

Matriz de confusión de prueba `[safe, vuln]`: `[[471, 90], [107, 638]]`.
Recall vulnerable: **0.8564**; precision macro:
**0.8456**; F1 macro: **0.8467**.

### 6.2 OWASP Top 10:2025

Categorías evaluadas: A01:2025, A02:2025, A04:2025, A05:2025, A07:2025, A08:2025.
Categorías declaradas `no evaluada`: A03:2025, A06:2025, A09:2025, A10:2025.

### 6.3 OWASP API Security 2023

Categorías evaluadas: API10:2023, API2:2023, API7:2023, API8:2023.
Categorías declaradas `no evaluada`: API1:2023, API3:2023, API4:2023, API5:2023, API6:2023, API9:2023.

### 6.4 Evaluación por categoría

| Estándar | Categoría | Nombre | Estado | Soporte test | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| OWASP Top 10:2025 | A01:2025 | Broken Access Control | evaluada | 110 | 0.8113 | 0.7818 | 0.7963 |
| OWASP Top 10:2025 | A02:2025 | Security Misconfiguration | evaluada | 39 | 0.7778 | 0.8974 | 0.8333 |
| OWASP Top 10:2025 | A03:2025 | Software Supply Chain Failures | no evaluada | 0 | — | — | — |
| OWASP Top 10:2025 | A04:2025 | Cryptographic Failures | evaluada | 170 | 0.9434 | 0.8824 | 0.9119 |
| OWASP Top 10:2025 | A05:2025 | Injection | evaluada | 346 | 0.9554 | 0.9277 | 0.9413 |
| OWASP Top 10:2025 | A06:2025 | Insecure Design | no evaluada | 0 | — | — | — |
| OWASP Top 10:2025 | A07:2025 | Authentication Failures | evaluada | 41 | 0.6923 | 0.8780 | 0.7742 |
| OWASP Top 10:2025 | A08:2025 | Software or Data Integrity Failures | evaluada | 36 | 0.8929 | 0.6944 | 0.7812 |
| OWASP Top 10:2025 | A09:2025 | Security Logging and Alerting Failures | no evaluada | 3 | — | — | — |
| OWASP Top 10:2025 | A10:2025 | Mishandling of Exceptional Conditions | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API1:2023 | Broken Object Level Authorization | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API2:2023 | Broken Authentication | evaluada | 41 | 0.6667 | 0.9268 | 0.7755 |
| OWASP API Security Top 10:2023 | API3:2023 | Broken Object Property Level Authorization | no evaluada | 12 | — | — | — |
| OWASP API Security Top 10:2023 | API4:2023 | Unrestricted Resource Consumption | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API5:2023 | Broken Function Level Authorization | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API6:2023 | Unrestricted Access to Sensitive Business Flows | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API7:2023 | Server Side Request Forgery | evaluada | 18 | 0.5000 | 0.3889 | 0.4375 |
| OWASP API Security Top 10:2023 | API8:2023 | Security Misconfiguration | evaluada | 46 | 0.9535 | 0.8913 | 0.9213 |
| OWASP API Security Top 10:2023 | API9:2023 | Improper Inventory Management | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API10:2023 | Unsafe Consumption of APIs | evaluada | 8 | 0.3333 | 0.8750 | 0.4828 |

### 6.5 Rendimiento por lenguaje y procedencia

| Grupo | Registros | Accuracy | F1 macro | Recall vulnerable |
|---|---|---|---|---|
| C# | 17 | 0.7647 | 0.7167 | 0.9091 |
| Configuration | 30 | 0.6333 | 0.5971 | 0.7368 |
| Go | 70 | 0.7857 | 0.6559 | 0.9608 |
| Java | 497 | 0.9296 | 0.9294 | 0.9101 |
| JavaScript | 105 | 0.7619 | 0.7437 | 0.8060 |
| Kotlin | 3 | 1.0000 | 1.0000 | 1.0000 |
| PHP | 36 | 0.7500 | 0.7243 | 0.8636 |
| Python | 406 | 0.8325 | 0.8325 | 0.7926 |
| Ruby | 86 | 0.7791 | 0.7790 | 0.8293 |
| Scala | 12 | 0.5833 | 0.5804 | 0.6667 |
| Terraform | 41 | 0.8780 | 0.6095 | 0.8974 |
| TypeScript | 3 | 0.6667 | 0.4000 | 0.6667 |
| OWASP Benchmark Java 1.2 (procedencia) | 409 | 0.9707 | 0.9706 | 0.9621 |
| OWASP Benchmark Python 0.1 (procedencia) | 183 | 0.9126 | 0.9039 | 0.8485 |
| Semgrep Community Rules (procedencia) | 714 | 0.7633 | 0.7402 | 0.8098 |

### 6.5.1 Cobertura de lenguajes y frameworks

La cobertura de lenguajes y frameworks distingue entre **reconocido** y **validado**. Un lenguaje con pocos casos de prueba se escanea y se reporta, pero no se presenta como equivalente a Java/Python.

### Lenguajes
| Lenguaje | Registros | Soporte test | F1 macro test |
|---|---|---|---|
| Java | 3379 | 497 | 0.9294 |
| Python | 2753 | 406 | 0.8325 |
| JavaScript | 708 | 105 | 0.7437 |
| Ruby | 636 | 86 | 0.7790 |
| Go | 510 | 70 | 0.6559 |
| PHP | 290 | 36 | 0.7243 |
| Terraform | 280 | 41 | 0.6095 |
| Configuration | 262 | 30 | 0.5971 |
| C# | 202 | 17 | 0.7167 |
| Scala | 120 | 12 | 0.5804 |
| TypeScript | 87 | 3 | 0.4000 |
| Kotlin | 47 | 3 | 1.0000 |
| Bash | 32 | 0 | no evaluado |
| Swift | 6 | 0 | no evaluado |

### Frameworks
| Framework | Registros | Soporte test | F1 macro test |
|---|---|---|---|
| Java Servlet | 2736 | 409 | 0.9706 |
| Python Web | 1230 | 183 | 0.9039 |
| Python | 927 | 117 | 0.7848 |
| JavaScript | 520 | 90 | 0.7504 |
| Java | 516 | 74 | 0.7421 |
| Go | 510 | 70 | 0.6559 |
| Rails | 343 | 39 | 0.7393 |
| Ruby | 293 | 47 | 0.8071 |
| Terraform | 280 | 41 | 0.6095 |
| Django | 261 | 71 | 0.5935 |
| Configuration | 255 | 29 | 0.6184 |
| PHP | 248 | 36 | 0.7243 |
| Flask | 246 | 17 | 0.7424 |
| Express | 218 | 15 | 0.7000 |
| C# | 202 | 17 | 0.7167 |
| Spring Boot | 134 | 15 | 0.4000 |
| Scala | 120 | 12 | 0.5804 |
| Pyramid | 77 | 18 | 1.0000 |
| Kotlin | 47 | 3 | 1.0000 |
| Laravel | 42 | 0 | no evaluado |
| TypeScript | 41 | 3 | 0.4000 |
| Bash | 32 | 0 | no evaluado |
| Angular | 8 | 0 | no evaluado |
| FastAPI | 7 | 0 | no evaluado |
| Swift | 6 | 0 | no evaluado |
| Next.js | 3 | 0 | no evaluado |

Next.js, los casos de framework controlados y algunos lenguajes nuevos son ejemplos sintéticos de entrenamiento: no tienen soporte de prueba independiente. La tabla lo muestra como `no evaluado`.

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

Microservicios: **5** · Archivos: **14** · Hallazgos candidatos: **11**.

| Estándar | Categoría demostrada | Hallazgos |
|---|---|---|
| OWASP 2025 | A01:2025 | 1 |
| OWASP 2025 | A02:2025 | 4 |
| OWASP 2025 | A04:2025 | 2 |
| OWASP 2025 | A05:2025 | 1 |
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
| Registros de prueba | 1306 |
| F1 macro | 0.8467 |
| Recall vulnerable | 0.8564 |
| Errores | 197 |
| Falsos positivos | 90 |
| Falsos negativos | 107 |
| Tasa de error | 0.1508 |

| Lenguaje | Soporte | F1 macro | FP | FN |
|---|---|---|---|---|
| C# | 17 | 0.7167 | 3 | 1 |
| Configuration | 30 | 0.5971 | 6 | 5 |
| Go | 70 | 0.6559 | 13 | 2 |
| Java | 497 | 0.9294 | 11 | 24 |
| JavaScript | 105 | 0.7437 | 12 | 13 |
| Kotlin | 3 | 1.0000 | 0 | 0 |
| PHP | 36 | 0.7243 | 6 | 3 |
| Python | 406 | 0.8325 | 23 | 45 |
| Ruby | 86 | 0.7790 | 12 | 7 |
| Scala | 12 | 0.5804 | 3 | 2 |
| Terraform | 41 | 0.6095 | 1 | 4 |
| TypeScript | 3 | 0.4000 | 0 | 1 |

Los falsos negativos concentran el riesgo operativo (vulnerabilidades no reportadas); los falsos positivos afectan la confianza y deben revisarse. La brecha entre OWASP Benchmark y Semgrep (0.98 vs 0.75 F1 macro en la ejecución de referencia) muestra que el rendimiento depende de la familia de datos; por eso se exige la validación externa.

## 8. Ablación: contribución del modelo

La línea base aplica las señales estáticas y la tabla CWE–OWASP sobre el mismo fragmento. La ablación mide si el modelo supera esa heurística.

| Tarea | Método | F1 reportado | Recall reportado |
|---|---|---|---|
| Binario | Modelo | 0.8467 | 0.8564 |
| Binario | Señales estáticas | 0.4657 | 0.2255 |
| OWASP 2025 | Modelo | 0.8896 | 0.8397 |
| OWASP 2025 | Señales estáticas | 0.3446 | 0.3669 |
| API 2023 | Modelo | 0.7500 | 0.6543 |
| API 2023 | Señales estáticas | 0.3867 | 0.2316 |

Sin las 24 variables estáticas, el F1 macro binario es `0.8267` (delta frente al modelo completo: `-0.02`).

## 9. Validación externa

| Proyecto | Commit | Archivos | Candidatos | TP | FP | Pendientes | Revisión |
|---|---|---|---|---|---|---|---|
| spring-petclinic | e20f0ec1d4d9073ce08001c2abb98b6c53fcfda0 | 137 | 1 | 0 | 1 | 0 | 1 revisados |
| crapi | b5fc307f3e5f875809b095b771108ef342a33724 | 376 | 80 | 6 | 6 | 68 | 12 revisados |

Spring PetClinic es un proyecto Java seguro usado como control: un candidato, revisado como falso positivo. crAPI es un proyecto deliberadamente vulnerable; se revisó una muestra de 12 de 80 candidatos (6 TP y 6 FP) y el resto queda pendiente de revisión. La muestra no permite afirmar precisión global, pero sí demuestra que el modelo recupera debilidades reales (TLS sin verificación y JKU remoto) y que las señales producen falsos positivos en constantes y endpoints. Este snapshot corresponde al modelo anterior a la ampliación multilingüe; revalídelo si se reentrena.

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

El modelo obtiene **0.8467 de F1 macro** en prueba y
**0.3810** de diferencia frente a la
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
