# Diccionario de datos (`data/vulnerabilities.csv`)

| Campo | Tipo | Significado |
|---|---|---|
| `record_id` | texto | Identificador SHA-256 truncado derivado del código normalizado, CWE principal y etiqueta. |
| `code` | texto | Fragmento de código fuente o archivo de configuración limpio (sin comentarios de anotación). |
| `language` | texto | Lenguaje o tipo de archivo: `Java`, `Python`, `JavaScript`, `TypeScript`, `Go`, `Ruby`, `PHP`, `C#`, `Kotlin`, `Scala`, `Bash`, `Terraform`, `Swift`, `C`, `C++`, `Rust` o `Configuration`. |
| `framework` | texto | Framework inferido de la ruta de la regla Semgrep (Flask, Django, Express, Spring Boot, Rails, Laravel, Next.js, FastAPI, NestJS, Angular, etc.); vacío si no se puede determinar. |
| `label` | categoría | `vulnerable` o `safe`, según la fuente original. |
| `cwe` | entero/texto | Identificador CWE principal asociado al caso. |
| `owasp_categories` | lista separada por `;` | Categorías OWASP Top 10:2025 derivadas de la tabla documentada CWE–OWASP (`docs/CWE_OWASP.md`). Vacío para `safe`. |
| `api_categories` | lista separada por `;` | Categorías OWASP API Security Top 10:2023 derivadas de la tabla documentada. Vacío si no aplica o para `safe`. |
| `provenance` | texto | Fuente: `OWASP Benchmark Java 1.2`, `OWASP Benchmark Python 0.1`, `Semgrep Community Rules`, `Juliet Test Suite 1.3`, `Public framework examples`, `Dataset profesor (muestra deduplicada)` o `synthetic-controlled`. |
| `source_id` | texto | Identificador trazable del archivo y línea o caso upstream. |
| `split_group` | texto | Clave de agrupación por archivo de caso/regla usada para construir la partición; no es la partición final. |
| `synthetic` | booleano | Indica si el ejemplo fue redactado como caso controlado (`true`: solo se usa en entrenamiento, nunca en prueba). |

## Particiones (`data/splits.csv`)

| Campo | Tipo | Significado |
|---|---|---|
| `record_id` | texto | Clave del registro en `data/vulnerabilities.csv`. |
| `split` | categoría | `train`, `val` o `test`. Las filas sintéticas y del docente siempre están en `train`. |

El manifiesto se genera con `python scripts/clean_dataset.py` a partir de la partición estratificada por fuente, lenguaje y categoría, agrupada por `split_group` y con semilla 42. No puede haber un mismo código en dos particiones; los tests lo verifican. El procedimiento de limpieza elimina grupos ambiguos (etiqueta o CWE contradictorios) y registra el detalle en `reports/dataset_quality.json`.

Las correspondencias CWE–OWASP son orientativas y documentadas; una misma debilidad CWE puede corresponder simultáneamente a ambos estándares OWASP.
