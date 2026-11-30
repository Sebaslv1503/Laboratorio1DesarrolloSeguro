# Informe técnico — VULNMINER

**Asignatura:** Desarrollo de Software Seguro · **Laboratorio 1**
**Tema:** Minería de datos aplicada a la clasificación de vulnerabilidades en arquitecturas de microservicios
**Repositorio:** VULNMINER · **Dataset:** `data/vulnerabilities.csv` · **Commit:** `d54ea92452c8610ff1e30599068c22d8b6a46819`
**Generado:** `2026-11-30T19:52:36.183300+00:00` con Python `3.14.10` y scikit-learn `1.9.1`.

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

En la ejecución de referencia, el clasificador binario obtuvo **F1 macro 0.8657**
y **recall de la clase vulnerable 0.8660** sobre
1041 registros de prueba no vistos. Se evaluaron
**6 categorías de OWASP Top 10:2025** y **4 de API Security 2023**;
las categorías con soporte o capacidad de detección insuficiente se declaran
`no evaluada`. La matriz de confusión de prueba es `[[411, 63], [76, 491]]`.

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
Semgrep), 10 muestras deduplicadas del docente y 9 pares controlados de
configuración. Se normalizó el código, se agruparon los fragmentos por forma
canónica y se excluyeron los grupos con etiqueta o CWE contradictorios. El
detalle de la limpieza queda en `reports/dataset_quality.json`.

- Registros depurados: **7183**
  (38 filas ambiguas excluidas).
- Duplicados por código: **0**.
- Partición persistida en `data/splits.csv`: **5051
  train / 1091 val /
  1041 test**.

| Partición | Registros | Proporción |
|---|---|---|
| train | 5051 | 0.7032 |
| val | 1091 | 0.1519 |
| test | 1041 | 0.1449 |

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
| logistic_regression | {'C': 4.0} | 0.8524 | 0.8511 | 0.8527 | 0.8517 | 0.8499 |
| linear_svm | {'C': 2.0} | 0.7874 | 0.8192 | 0.7724 | 0.7744 | 0.9444 |
| random_forest | {'n_estimators': 150, 'max_depth': 40} | 0.8515 | 0.8611 | 0.8439 | 0.8476 | 0.9309 |
| complement_nb | {'alpha': 0.1} | 0.7021 | 0.7027 | 0.6936 | 0.6945 | 0.7909 |

| Algoritmo | Hiperparámetros | Umbral | F1 micro | F1 macro activo | Exact match |
|---|---|---|---|---|---|
| ovr_logistic_regression | {'C': 4.0} | 0.45 | 0.8923 | 0.8148 | 0.8583 |
| ovr_linear_svm | {'C': 2.0} | 0.45 | 0.8840 | 0.8161 | 0.8381 |
| ovr_complement_nb | {'alpha': 0.1} | 0.55 | 0.7393 | 0.6240 | 0.6391 |

| Algoritmo | Hiperparámetros | Umbral | F1 micro | F1 macro activo | Exact match |
|---|---|---|---|---|---|
| ovr_logistic_regression | {'C': 1.0} | 0.40 | 0.7176 | 0.5640 | 0.9376 |
| ovr_linear_svm | {'C': 0.25} | 0.40 | 0.6923 | 0.5381 | 0.9325 |
| ovr_complement_nb | {'alpha': 0.1} | 0.55 | 0.2538 | 0.2609 | 0.6695 |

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
- **Configuraciones controladas:** 9 pares, solo entrenamiento.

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
| Entrenamiento | 5032 | 0.9706 | 0.9704 |
| Validación | 1091 | 0.8524 | 0.8517 |
| Prueba | 1041 | 0.8665 | 0.8657 |

Matriz de confusión de prueba `[safe, vuln]`: `[[411, 63], [76, 491]]`.
Recall vulnerable: **0.8660**; precision macro:
**0.8651**; F1 macro: **0.8657**.

### 6.2 OWASP Top 10:2025

Categorías evaluadas: A01:2025, A02:2025, A04:2025, A05:2025, A07:2025, A08:2025.
Categorías declaradas `no evaluada`: A03:2025, A06:2025, A09:2025, A10:2025.

### 6.3 OWASP API Security 2023

Categorías evaluadas: API10:2023, API2:2023, API7:2023, API8:2023.
Categorías declaradas `no evaluada`: API1:2023, API3:2023, API4:2023, API5:2023, API6:2023, API9:2023.

### 6.4 Evaluación por categoría

| Estándar | Categoría | Nombre | Estado | Soporte test | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| OWASP Top 10:2025 | A01:2025 | Broken Access Control | evaluada | 77 | 0.9815 | 0.6883 | 0.8092 |
| OWASP Top 10:2025 | A02:2025 | Security Misconfiguration | evaluada | 26 | 0.8276 | 0.9231 | 0.8727 |
| OWASP Top 10:2025 | A03:2025 | Software Supply Chain Failures | no evaluada | 0 | — | — | — |
| OWASP Top 10:2025 | A04:2025 | Cryptographic Failures | evaluada | 141 | 0.9710 | 0.9504 | 0.9606 |
| OWASP Top 10:2025 | A05:2025 | Injection | evaluada | 284 | 0.9153 | 0.9507 | 0.9326 |
| OWASP Top 10:2025 | A06:2025 | Insecure Design | no evaluada | 0 | — | — | — |
| OWASP Top 10:2025 | A07:2025 | Authentication Failures | evaluada | 12 | 0.5882 | 0.8333 | 0.6897 |
| OWASP Top 10:2025 | A08:2025 | Software or Data Integrity Failures | evaluada | 27 | 1.0000 | 0.6667 | 0.8000 |
| OWASP Top 10:2025 | A09:2025 | Security Logging and Alerting Failures | no evaluada | 0 | — | — | — |
| OWASP Top 10:2025 | A10:2025 | Mishandling of Exceptional Conditions | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API1:2023 | Broken Object Level Authorization | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API2:2023 | Broken Authentication | evaluada | 12 | 0.5882 | 0.8333 | 0.6897 |
| OWASP API Security Top 10:2023 | API3:2023 | Broken Object Property Level Authorization | no evaluada | 6 | — | — | — |
| OWASP API Security Top 10:2023 | API4:2023 | Unrestricted Resource Consumption | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API5:2023 | Broken Function Level Authorization | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API6:2023 | Unrestricted Access to Sensitive Business Flows | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API7:2023 | Server Side Request Forgery | evaluada | 12 | 0.6000 | 0.5000 | 0.5455 |
| OWASP API Security Top 10:2023 | API8:2023 | Security Misconfiguration | evaluada | 29 | 0.7429 | 0.8966 | 0.8125 |
| OWASP API Security Top 10:2023 | API9:2023 | Improper Inventory Management | no evaluada | 0 | — | — | — |
| OWASP API Security Top 10:2023 | API10:2023 | Unsafe Consumption of APIs | evaluada | 6 | 1.0000 | 0.5000 | 0.6667 |

### 6.5 Rendimiento por lenguaje y procedencia

| Grupo | Registros | Accuracy | F1 macro | Recall vulnerable |
|---|---|---|---|---|
| Configuration | 30 | 0.6667 | 0.6652 | 0.5789 |
| Java | 497 | 0.9336 | 0.9334 | 0.9389 |
| JavaScript | 105 | 0.6667 | 0.6483 | 0.7015 |
| Python | 406 | 0.8522 | 0.8517 | 0.8565 |
| TypeScript | 3 | 0.6667 | 0.4000 | 0.6667 |
| OWASP Benchmark Java 1.2 (procedencia) | 409 | 0.9756 | 0.9755 | 0.9716 |
| OWASP Benchmark Python 0.1 (procedencia) | 183 | 0.9235 | 0.9165 | 0.8788 |
| Semgrep Community Rules (procedencia) | 449 | 0.7439 | 0.7235 | 0.7862 |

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

Microservicios: **5** · Archivos: **14** · Hallazgos candidatos: **9**.

| Estándar | Categoría demostrada | Hallazgos |
|---|---|---|
| OWASP 2025 | A01:2025 | 1 |
| OWASP 2025 | A02:2025 | 2 |
| OWASP 2025 | A04:2025 | 2 |
| OWASP 2025 | A05:2025 | 1 |
| OWASP 2025 | A07:2025 | 1 |
| OWASP 2025 | A08:2025 | 1 |
| API 2023 | API10:2023 | 1 |
| API 2023 | API2:2023 | 1 |
| API 2023 | API7:2023 | 1 |
| API 2023 | API8:2023 | 2 |

El guion de la demostración, los comandos y la cobertura esperada están en `docs/DEMO.md`. La ejecución satisface el mínimo de 5 categorías OWASP 2025 y 4 API 2023 exigido por el PDF.

## 7. Análisis de errores

| Métrica | Valor |
|---|---|
| Registros de prueba | 1041 |
| F1 macro | 0.8657 |
| Recall vulnerable | 0.8660 |
| Errores | 139 |
| Falsos positivos | 63 |
| Falsos negativos | 76 |
| Tasa de error | 0.1335 |

| Lenguaje | Soporte | F1 macro | FP | FN |
|---|---|---|---|---|
| Configuration | 30 | 0.6652 | 2 | 8 |
| Java | 497 | 0.9334 | 17 | 16 |
| JavaScript | 105 | 0.6483 | 15 | 20 |
| Python | 406 | 0.8517 | 29 | 31 |
| TypeScript | 3 | 0.4000 | 0 | 1 |

Los falsos negativos concentran el riesgo operativo (vulnerabilidades no reportadas); los falsos positivos afectan la confianza y deben revisarse. La brecha entre OWASP Benchmark y Semgrep (0.98 vs 0.75 F1 macro en la ejecución de referencia) muestra que el rendimiento depende de la familia de datos; por eso se exige la validación externa.

## 8. Ablación: contribución del modelo

La línea base aplica las señales estáticas y la tabla CWE–OWASP sobre el mismo fragmento. La ablación mide si el modelo supera esa heurística.

| Tarea | Método | F1 reportado | Recall reportado |
|---|---|---|---|
| Binario | Modelo | 0.8657 | 0.8660 |
| Binario | Señales estáticas | 0.4487 | 0.1834 |
| OWASP 2025 | Modelo | 0.9106 | 0.8441 |
| OWASP 2025 | Señales estáticas | 0.2861 | 0.2828 |
| API 2023 | Modelo | 0.7258 | 0.6786 |
| API 2023 | Señales estáticas | 0.1408 | 0.1471 |

Sin las 24 variables estáticas, el F1 macro binario es `0.8349` (delta frente al modelo completo: `-0.0308`).

## 9. Validación externa

| Proyecto | Commit | Archivos | Candidatos | TP | FP | Pendientes | Revisión |
|---|---|---|---|---|---|---|---|
| spring-petclinic | e20f0ec1d4d9073ce08001c2abb98b6c53fcfda0 | 137 | 1 | 0 | 1 | 0 | 1 revisados |
| crapi | b5fc307f3e5f875809b095b771108ef342a33724 | 376 | 80 | 6 | 6 | 68 | 12 revisados |

Spring PetClinic es un proyecto Java seguro usado como control: un candidato, revisado como falso positivo. crAPI es un proyecto deliberadamente vulnerable; se revisó una muestra de 12 de 80 candidatos (6 TP y 6 FP) y el resto queda pendiente de revisión. La muestra no permite afirmar precisión global, pero sí demuestra que el modelo recupera debilidades reales (TLS sin verificación y JKU remoto) y que las señales producen falsos positivos en constantes y endpoints.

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

El modelo obtiene **0.8657 de F1 macro** en prueba y
**0.4170** de diferencia frente a la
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
