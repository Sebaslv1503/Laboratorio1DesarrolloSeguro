# Cobertura de lenguajes y frameworks

La cobertura distingue **reconocido**, **con datos** y **validado**. El estado
sigue [`docs/VALIDATION_POLICY.md`](VALIDATION_POLICY.md): `validated` exige
soporte de prueba ≥ 30 y límite inferior del IC bootstrap 95 % de F1 macro ≥ 0,50;
`low support` cubre 10–29 casos; por debajo de 10 es `not validated`.

## Lenguajes

| Lenguaje | Registros | Test | F1 test | IC 95 % inf. | Estado |
|---|---:|---:|---:|---:|---|
| Java | 3379 | 497 | 0.944 | 0.923 | validated |
| Python | 2756 | 406 | 0.854 | 0.819 | validated |
| C | 1165 | 173 | 0.987 | 0.965 | validated |
| JavaScript | 708 | 105 | 0.670 | 0.572 | validated |
| Ruby | 636 | 86 | 0.802 | 0.717 | validated |
| Go | 510 | 70 | 0.676 | 0.524 | validated |
| C++ | 389 | 54 | 1.000 | 1.000 | validated |
| PHP | 290 | 36 | 0.750 | 0.567 | validated |
| Terraform | 280 | 41 | 0.723 | 0.461 | insufficient performance |
| Configuration | 266 | 30 | 0.683 | 0.475 | insufficient performance |
| C# | 202 | 17 | 0.773 | 0.433 | low support |
| Scala | 120 | 12 | 0.556 | 0.250 | low support |
| TypeScript | 87 | 3 | 0.400 | 0.000 | not validated |
| Kotlin | 47 | 3 | 1.000 | 1.000 | not validated |
| Bash | 32 | 0 | — | — | not validated |
| Rust | 26 | 1 | 1.000 | 0.000 | not validated |
| Swift | 6 | 0 | — | — | not validated |

El alto F1 de C/C++ procede de Juliet, que usa plantillas de test muy regulares y
comparte familias de CWE entre archivos; no demuestra generalización a proyectos
C/C++ reales. Las filas C/C++ de seguridad de memoria no tienen categoría OWASP
mapeada y entrenan principalmente el clasificador binario.

## Frameworks

| Framework | Registros | Test | F1 test | IC 95 % inf. | Estado |
|---|---:|---:|---:|---:|---|
| Java Servlet | 2736 | 409 | 0.980 | 0.966 | validated |
| Python Web | 1230 | 183 | 0.919 | 0.878 | validated |
| C | 1165 | 173 | 0.987 | 0.965 | validated |
| Python | 927 | 115 | 0.823 | 0.752 | validated |
| JavaScript | 520 | 86 | 0.672 | 0.567 | validated |
| Java | 516 | 84 | 0.786 | 0.697 | validated |
| Go | 510 | 70 | 0.676 | 0.524 | validated |
| C++ | 389 | 54 | 1.000 | 1.000 | validated |
| Rails | 343 | 39 | 0.764 | 0.614 | validated |
| Ruby | 293 | 47 | 0.829 | 0.715 | validated |
| Terraform | 280 | 41 | 0.723 | 0.461 | insufficient performance |
| Django | 261 | 74 | 0.633 | 0.503 | validated |
| Configuration | 255 | 29 | 0.707 | 0.505 | low support |
| PHP | 248 | 36 | 0.750 | 0.567 | validated |
| Flask | 246 | 12 | 0.697 | 0.368 | low support |
| Express | 218 | 19 | 0.632 | 0.394 | low support |
| C# | 202 | 17 | 0.773 | 0.433 | low support |
| Spring Boot | 134 | 5 | 0.286 | 0.000 | not validated |
| Scala | 120 | 12 | 0.556 | 0.250 | low support |
| Pyramid | 77 | 22 | 0.847 | 0.476 | low support |
| Kotlin | 47 | 3 | 1.000 | 1.000 | not validated |
| Laravel | 42 | 0 | — | — | not validated |
| TypeScript | 41 | 3 | 0.400 | 0.000 | not validated |
| Bash | 32 | 0 | — | — | not validated |
| Rust | 26 | 1 | 1.000 | 0.000 | not validated |
| FastAPI | 10 | 0 | — | — | not validated |
| Angular | 8 | 0 | — | — | not validated |
| Next.js | 7 | 0 | — | — | not validated |
| Swift | 6 | 0 | — | — | not validated |

Next.js, FastAPI y varios frameworks con pocos casos aparecen como
`low support` o `not validated`; es el resultado correcto, no un defecto.
Spring Boot tiene solo 5 casos de prueba y F1 bajo; no se presenta como validado.

## Fixture de frameworks

`examples/frameworks/` contiene servicios mínimos de Next.js, Flask, Spring Boot y
FastAPI. El escaneo de referencia detecta los cuatro servicios y sus tecnologías:

| Servicio | Tecnologías |
|---|---|
| `nextjs-web` | Next.js, Node.js, React |
| `flask-service` | Flask, Python |
| `spring-service` | Java, Spring Boot |
| `fastapi-service` | FastAPI, Python |

Es un fixture de reconocimiento y validación cualitativa, no un conjunto de
entrenamiento. El corpus y las métricas son de **fragmentos/archivos**; en este
alcance **no se evalúa el microservicio completo** ni existe un manifiesto de
validación por servicio. La identificación de servicios es una heurística de
inventario y atribución de hallazgos, no una predicción del modelo.

## Reproducir las ampliaciones

```bash
git clone https://github.com/semgrep/semgrep-rules.git /tmp/semgrep-rules
git -C /tmp/semgrep-rules checkout a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
python scripts/expand_dataset.py --semgrep-root /tmp/semgrep-rules \
  --semgrep-commit a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2

python scripts/add_juliet.py \
  --juliet-c-root /tmp/juliet-test-suite-c \
  --juliet-cpp-root /tmp/juliet-test-suite-cpp

python scripts/add_rust.py --semgrep-root /tmp/semgrep-rules \
  --semgrep-commit a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2

python scripts/add_public_framework_cases.py \
  --ssti-root /tmp/PythonSSTI \
  --auth-root /tmp/vulnerability-example \
  --next-root /tmp/nextjs-cve-2025-29927-poc

python scripts/train.py
python scripts/coverage_report.py
python scripts/build_report.py
```
