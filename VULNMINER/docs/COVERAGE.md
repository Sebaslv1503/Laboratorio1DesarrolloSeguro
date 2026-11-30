# Cobertura de lenguajes y frameworks

La cobertura distingue tres cosas que no son equivalentes:

1. **Reconocido:** el scanner detecta la extensión, el manifiesto o el framework.
2. **Con datos:** el dataset contiene ejemplos etiquetados de ese lenguaje/framework.
3. **Validado:** existen casos de prueba independientes suficientes y métricas por
   lenguaje/framework. Un lenguaje con pocas filas se reconoce, pero no se presenta
   como calidad equivalente a Java/Python.

## Lenguajes

| Lenguaje | Registros | Scanner | Estado |
|---|---:|---|---|
| Java | 3.379 | sí | validado (F1 alto) |
| Python | 2.753 | sí | validado |
| JavaScript | 708 | sí | validado parcialmente |
| Ruby | 636 | sí | reconocido; soporte de prueba limitado |
| Go | 510 | sí | reconocido; soporte de prueba limitado |
| PHP | 290 | sí | reconocido; soporte de prueba limitado |
| Terraform | 280 | sí | reconocido; soporte de prueba limitado |
| Configuration | 262 | sí | validado parcialmente |
| C# | 202 | sí | reconocido; soporte de prueba limitado |
| Scala | 120 | sí | reconocido; soporte de prueba limitado |
| TypeScript | 87 | sí | reconocido; solo 3 casos de prueba |
| Kotlin | 47 | sí | reconocido; sin prueba independiente |
| Bash | 32 | sí | reconocido; sin prueba independiente |
| Swift | 6 | sí | reconocido; sin prueba independiente |
| Rust | 0 | sí | reconocido por extensión; sin datos etiquetados |
| C/C++ | 0 | sí | reconocido por extensión; sin datos etiquetados |

Los recuentos salen de `reports/expansion_report.json` y
`reports/coverage_languages.csv`. La F1 por lenguaje está en
`reports/assessment.json` y en el informe técnico.

## Frameworks

| Framework | Registros | Origen |
|---|---:|---|
| Java Servlet | 2.736 | Benchmark Java |
| Python Web | 1.230 | Benchmark Python |
| Rails | 343 | Semgrep (Ruby) |
| Django | 261 | Semgrep (Python) |
| Flask | 246 | Semgrep (Python) |
| Express | 218 | Semgrep (JavaScript) |
| Spring Boot | 134 | Semgrep (Java) |
| Laravel | 42 | Semgrep (PHP) |
| Angular | 8 | Semgrep (TypeScript/JavaScript) |
| FastAPI | 7 | 4 públicos + 3 controlados |
| Next.js | 3 | controlados (entrenamiento) |
| NestJS | 2 | Semgrep |

El resto de filas usa el lenguaje como etiqueta de framework (`Python`,
`JavaScript`, `Java`, etc.) cuando la ruta de la regla no identifica un framework.
La tabla completa está en `reports/coverage_frameworks.csv`.

**Next.js y FastAPI** incluyen casos controlados de entrenamiento; no tienen una
contraparte de prueba independiente. La cobertura es de reconocimiento y
entrenamiento, no de calidad validada.

## Fixture de frameworks

`examples/frameworks/` contiene cuatro servicios mínimos (Next.js, Flask, Spring
Boot y FastAPI) más un `docker-compose.yml`. El escaneo de referencia detecta los
cuatro servicios y sus tecnologías:

| Servicio | Tecnologías detectadas |
|---|---|
| `nextjs-web` | Next.js, Node.js, React |
| `flask-service` | Flask, Python |
| `spring-service` | Java, Spring Boot |
| `fastapi-service` | FastAPI, Python |

Es un fixture de reconocimiento y validación cualitativa, no un conjunto de
entrenamiento. El corpus sigue siendo de fragmentos de código; no hay etiquetas a
nivel de servicio completo. Para entrenar con microservicios completos haría falta
un corpus etiquetado por servicio, revisión manual y una evaluación separada.

## Reproducir la ampliación

```bash
git clone https://github.com/semgrep/semgrep-rules.git /tmp/semgrep-rules
git -C /tmp/semgrep-rules checkout a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2

python scripts/expand_dataset.py \
  --semgrep-root /tmp/semgrep-rules \
  --semgrep-commit a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2

python scripts/train.py
python scripts/coverage_report.py
python scripts/explore.py
python scripts/build_report.py
```

`expand_dataset.py` conserva las filas existentes, infiere `framework`, añade los
lenguajes nuevos, deduplica y regenera `data/splits.csv`. El reporte de la operación
queda en `reports/expansion_report.json`.
