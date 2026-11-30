# SEMMA: ejecución, ajuste de hiperparámetros y resultados

Ejecución sobre el corpus ampliado (`data/vulnerabilities.csv`, **10.899 registros**)
y la partición persistida en `data/splits.csv`. Artefactos completos en `reports/`;
cobertura y estados de validación en `docs/COVERAGE.md` y
`docs/VALIDATION_POLICY.md`.

## 1. Sample

El corpus parte de OWASP Benchmark Java 1.2, OWASP Benchmark Python 0.1, el corpus
público de pruebas de Semgrep Community Rules (sin ejecutar el motor Semgrep), 10
muestras del docente y 9 pares de configuración. Después se amplió con:

- **2.307 filas** de Semgrep (nuevos lenguajes y frameworks) y **6 casos
  controlados** de Next.js/FastAPI.
- **1.554 funciones** del Juliet Test Suite 1.3 (C y C++), licencia CC0.
- **26 filas Rust** del corpus Semgrep.
- **7 casos públicos** de FastAPI/Next.js (SSTI, autorización y versiones
  vulnerables de Next.js).
- La depuración descartó 178 + 44 filas ambiguas o duplicadas.

Resultado:

- **10.899 registros**: 5.749 vulnerables y 5.150 seguros; 0 códigos duplicados.
- **Partición:** 7.700 train / 1.665 val / 1.534 test. El train incluye 7.675
  públicos y 25 filas docente/sintéticas; no hay códigos compartidos.
- La partición se genera con `scripts/clean_dataset.py`/los scripts de ampliación
  y se persiste en `data/splits.csv`.

## 2. Explore

`scripts/explore.py` produce `exploration.json`, `descriptive_stats.csv`,
`split_distribution.csv`, `framework_distribution.csv` y gráficos de etiquetas,
lenguajes, frameworks, soporte OWASP, señales, desbalance, longitud y partición.

Lenguajes: Java 3.379; Python 2.756; C 1.165; JavaScript 708; Ruby 636; Go 510;
C++ 389; PHP 290; Terraform 280; Configuration 266; C# 202; Scala 120; TypeScript
87; Kotlin 47; Bash 32; Rust 26; Swift 6.

Frameworks inferidos: Java Servlet, Python Web, C, Python, JavaScript, Java, Go,
C++, Rails, Ruby, Terraform, Django, Flask, Express, C#, Spring Boot, Scala,
Pyramid, Kotlin, Laravel, TypeScript, Bash, Rust, FastAPI, Angular, Next.js y
Swift.

El desbalance por categoría es fuerte: A05 tiene 2.297 casos públicos y A10 solo
3; API8 288 y API1/API5 9/7. Los lenguajes nuevos tienen soporte desigual; la
política de validación evita presentarlos como equivalentes a Java/Python.

## 3. Modify

`src/vulnminer/features.py` combina TF-IDF de palabras (1–2 gramos, 60.000
features), TF-IDF de caracteres (3–5 gramos, 50.000) y 24 variables numéricas (22
señales estáticas + `line_count` + `has_http_endpoint`). El desbalance se trata
con `class_weight="balanced"` (`balanced_subsample` en Random Forest).

## 4. Model

38 pruebas de validación: 16 binarias, 11 OWASP y 11 API. Selección por F1 macro
en validación, desempate por recall vulnerable o F1 micro.

| Tarea | Ganador | Hiperparámetros | Umbral | Validación |
|---|---|---|---:|---:|
| Binario | SVM lineal calibrado | `C=2.0`, `class_weight=balanced` | 0,55 | F1 macro 0,8558 |
| OWASP 2025 | OvR regresión logística | `C=4.0`, `class_weight=balanced` | 0,45 | macro activo 0,8322 |
| API 2023 | OvR regresión logística | `C=4.0`, `class_weight=balanced` | 0,45 | macro activo 0,7584 |

El bundle incluye pipelines, clases, umbrales, hashes del dataset/partición, seed,
versión de scikit-learn y estados de categorías. **API3:2023** se declara `no
evaluada` por F1 cercano al azar; las categorías con poco soporte también.

## 5. Assess

### Clasificación binaria (prueba independiente, 1.534 registros)

| Partición | Registros | Accuracy | Precision macro | Recall macro | F1 macro | Recall vulnerable |
|---|---:|---:|---:|---:|---:|---:|
| Entrenamiento público | 7.675 | 0,9762 | — | — | 0,9762 | — |
| Validación | 1.665 | 0,8558 | — | — | 0,8558 | — |
| **Prueba** | **1.534** | **0,8827** | **0,8837** | **0,8804** | **0,8816** | **0,9114** |

Matriz de confusión `[safe, vuln]`: `[[603, 107], [73, 751]]`; 180 errores
(107 falsos positivos y 73 falsos negativos).

### Multietiqueta en prueba

- **OWASP Top 10:2025 (6 evaluadas):** F1 micro 0,9128; F1 macro activo 0,8577;
  exact match 0,8811. A01 0,8426; A02 0,7778; A04 0,9483; A05 0,9531; A07 0,8667;
  A08 0,7576. `no evaluada`: A03, A06, A09, A10.
- **OWASP API Security 2023 (4 evaluadas):** F1 micro 0,8194; F1 macro activo
  0,7521; exact match 0,9527. API2 0,8696; API7 0,5806; API8 0,8916; API10 0,6667.
  `no evaluada`: API1, API3, API4, API5, API6, API9.

### Cobertura validada

Con la política `docs/VALIDATION_POLICY.md` (test ≥ 30 y límite inferior del IC
bootstrap ≥ 0,50):

| Lenguaje | Test | F1 | IC 95 % inf. | Estado |
|---|---:|---:|---:|---|
| Java | 497 | 0,9436 | 0,9235 | validated |
| Python | 406 | 0,8539 | 0,8190 | validated |
| C | 173 | 0,9873 | 0,9650 | validated |
| JavaScript | 105 | 0,6701 | 0,5722 | validated |
| Ruby | 86 | 0,8021 | 0,7171 | validated |
| Go | 70 | 0,6764 | 0,5238 | validated |
| C++ | 54 | 1,0000 | 1,0000 | validated |
| PHP | 36 | 0,7500 | 0,5669 | validated |
| Terraform | 41 | 0,7230 | 0,4605 | insufficient performance |
| Configuration | 30 | 0,6827 | 0,4750 | insufficient performance |
| C# | 17 | 0,7733 | 0,4333 | low support |
| Scala | 12 | 0,5556 | 0,2500 | low support |
| TypeScript | 3 | 0,4000 | 0,0000 | not validated |
| Kotlin | 3 | 1,0000 | 1,0000 | not validated |
| Rust | 1 | 1,0000 | 0,0000 | not validated |
| Bash/Swift | 0 | — | — | not validated |

C/C++ salen de Juliet, con plantillas muy regulares y familias de CWE compartidas;
su F1 alto no demuestra generalización a proyectos C/C++ reales. La tabla completa
y los frameworks están en `docs/COVERAGE.md`.

### Errores, ablación y validación externa

`reports/error_analysis.md` resume los 180 errores por lenguaje, procedencia y CWE.
`reports/ablation.md` compara con la línea base de señales + CWE:

- Binario: modelo 0,8816 vs señales 0,4536 (**+0,4279** de F1 macro).
- OWASP: modelo 0,9128 vs señales 0,2968 (**+0,6160** de F1 micro).
- API: modelo 0,8194 vs señales 0,3611 (**+0,4583** de F1 micro).
- Sin las 24 variables estáticas: F1 binario 0,8379 (**−0,0437**).

La validación externa actual (`docs/VALIDACION_EXTERNA.md`) es: Spring PetClinic
(3 candidatos, 3 FP) y crAPI (87 candidatos; muestra de 12: 6 TP, 6 FP, 75
pendientes). El JSON lleva el hash del modelo. La demostración mantiene 5
servicios, 14 archivos, 12 candidatos y 6 categorías OWASP + 4 API.
