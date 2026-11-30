# SEMMA: ejecución, ajuste de hiperparámetros y resultados

Ejecución de referencia sobre `data/vulnerabilities.csv` (7.183 registros) y la
partición persistida en `data/splits.csv`. Los artefactos completos están en
`reports/`; este documento resume el procedimiento y las cifras.

## 1. Sample

`scripts/build_dataset.py` integra tres fuentes públicas etiquetadas con CWE
(**OWASP Benchmark Java 1.2**, **OWASP Benchmark Python 0.1** y el corpus público de
casos de prueba **Semgrep Community Rules**, sin ejecutar el motor Semgrep), más 10
muestras deduplicadas del docente y 9 pares controlados de configuración
(`synthetic=true`).

`scripts/clean_dataset.py` normaliza el código para agrupar, fusiona duplicados
idénticos y excluye grupos con etiqueta o CWE contradictorios. En la ejecución de
referencia se excluyeron **19 grupos (38 filas)**, registrados en
`reports/dataset_quality.json`. Resultado:

- **7.183 registros**: 3.904 vulnerables y 3.279 seguros.
- **7.183 códigos únicos**; 0 duplicados por código.
- **Partición** (`data/splits.csv`): **5.051 train / 1.091 val / 1.041 test**.
  El train incluye 5.032 registros públicos más 19 filas del docente/sintéticas,
  que nunca entran en validación ni prueba.
- Sin códigos compartidos entre particiones; los tests lo verifican.

## 2. Explore

```bash
python scripts/explore.py
```

Produce `reports/exploration.json`, `reports/descriptive_stats.csv`,
`reports/split_distribution.csv` y los gráficos:

- `distribucion_etiquetas.png`, `distribucion_lenguajes.png`,
  `distribucion_owasp.png`;
- `frecuencia_senales.png`, `desbalance_categorias.png`;
- `longitud_codigo.png`, `distribucion_particiones.png`.

El corpus cubre Java (3.379), Python (2.750), JavaScript (705), Configuration (262)
y TypeScript (87). El desbalance global es moderado (54,4 % vulnerable / 45,6 %
seguro), pero por categoría es fuerte: A05 tiene 1.899 casos públicos y A10 solo 1;
API8 tiene 213 y API1/API5 solo 3. Esa cola determina qué categorías se pueden
evaluar.

## 3. Modify

`src/vulnminer/features.py` construye una representación numérica combinando:

- **TF-IDF de palabras** (unigramas y bigramas, tokenizador que conserva operadores
  y símbolos de código, `max_features=60000`, `sublinear_tf=True`).
- **TF-IDF de caracteres** (`ngram_range=(3, 5)`, `max_features=50000`,
  `sublinear_tf=True`).
- **24 variables numéricas**: 22 señales estáticas + `line_count` +
  `has_http_endpoint`.

Las señales son variables de entrada del modelo; también localizan evidencia y se
priorizan por especificidad. El desbalance se aborda con
`class_weight="balanced"` (`balanced_subsample` en Random Forest).

## 4. Model

`scripts/train.py` carga la partición persistida (o la genera con la misma semilla)
y ejecuta **38 pruebas de validación**: 16 binarias, 11 OWASP y 11 API. La selección
usa F1 macro en validación, con desempate por recall vulnerable (binario) o F1 micro
(multietiqueta). Los ganadores se reentrenan con train + validación.

| Tarea | Ganador | Hiperparámetros | Umbral | F1 validación |
|---|---|---|---:|---:|
| Binario | Regresión logística | `C=4.0`, `class_weight=balanced` | 0,55 | 0,8517 |
| OWASP 2025 | OvR SVM calibrado | `C=2.0`, `class_weight=balanced` | 0,45 | 0,8161 (macro activo) |
| API 2023 | OvR regresión logística | `C=1.0`, `class_weight=balanced` | 0,40 | 0,5640 (macro activo) |

Comparación completa en `reports/model_comparison.csv`. Los modelos y sus pipelines
se serializan en `models/vulnminer.joblib` junto con hashes del dataset y la
partición, umbrales, seed y versión de scikit-learn.

Política de calidad: **API3:2023 se declara `no evaluada`** aunque tiene soporte
suficiente, porque su F1 fue 0,13 en validación y 0,12 en prueba. No se presenta una
categoría cercana al azar. Las restantes categorías sin soporte también quedan
`no evaluada`.

## 5. Assess

### Clasificación binaria (prueba independiente, 1.041 registros)

| Partición | Registros | Accuracy | Precision macro | Recall macro | F1 macro | Recall vulnerable |
|---|---:|---:|---:|---:|---:|---:|
| Entrenamiento público | 5.032 | 0,9706 | — | — | 0,9704 | — |
| Validación | 1.091 | 0,8524 | 0,8511 | 0,8527 | 0,8517 | 0,8499 |
| **Prueba** | **1.041** | **0,8665** | **0,8651** | **0,8665** | **0,8657** | **0,8660** |

Matriz de confusión `[safe, vuln]`: `[[411, 63], [76, 491]]`; 139 errores
(63 falsos positivos y 76 falsos negativos).

### Multietiqueta en prueba

- **OWASP Top 10:2025 (6 evaluadas):** F1 micro 0,9106, F1 macro activo 0,8441,
  exact match 0,8924. A01 0,8092; A02 0,8727; A04 0,9606; A05 0,9326; A07 0,6897;
  A08 0,8000. `no evaluada`: A03, A06, A09, A10.
- **OWASP API Security 2023 (4 evaluadas):** F1 micro 0,7258, F1 macro activo 0,6786,
  exact match 0,9453. API2 0,6897; API7 0,5455; API8 0,8125; API10 0,6667.
  `no evaluada`: API1, API3, API4, API5, API6, API9.

### Por lenguaje y procedencia

Java F1 0,9334; Python 0,8517; JavaScript 0,6483; Configuration 0,6652; TypeScript
0,4000 (solo 3 casos). Por procedencia: Benchmark Java 0,9755; Benchmark Python
0,9165; Semgrep 0,7235. La brecha confirma que el rendimiento depende de la familia
de datos y justifica la validación externa.

### Análisis de errores y ablación

`reports/error_analysis.md` resume los 139 errores por lenguaje, procedencia y CWE,
con ejemplos. Los falsos negativos se concentran en JavaScript, Python y
Configuration; los falsos positivos, en señales léxicas sin contexto.

`reports/ablation.md` compara el modelo con una línea base de señales + tabla
CWE–OWASP:

- Binario: modelo 0,8657 vs señales 0,4487 (**+0,4170** de F1 macro).
- OWASP: modelo 0,9106 vs señales 0,2861 (**+0,6244** de F1 micro).
- API: modelo 0,7258 vs señales 0,1408 (**+0,5850** de F1 micro).
- Sin las 24 variables estáticas, el F1 binario baja a 0,8349 (**−0,0308**).

### Gráficos y validación externa

`reports/confusion_matrix.png`, `owasp_category_f1.png`, `api_category_f1.png`,
`split_comparison.png`, `threshold_sensitivity.png` y `errors_by_language.png`.

La validación externa está documentada en `docs/VALIDACION_EXTERNA.md`:
Spring PetClinic (control seguro): 1 candidato, 1 FP. crAPI (vulnerable): 80
candidatos; muestra de 12 revisados, 6 TP y 6 FP, 68 pendientes. La herramienta es
útil como triaje, no como confirmación automática.
