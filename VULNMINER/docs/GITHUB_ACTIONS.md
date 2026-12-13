# Integración con GitHub Actions

El flujo [`.github/workflows/vulnminer-pr.yml`](../.github/workflows/vulnminer-pr.yml)
analiza **solo los archivos cambiados** en un pull request, genera un reporte
Markdown y publica (o actualiza) un comentario en el PR:

> La solicitud/PR de @autor ha sido analizada. …

El comentario incluye el resumen, las categorías demostradas y, por cada hallazgo,
servicio, archivo:línea, problema, categorías OWASP, CWE, confianza, severidad,
estado, fragmento de evidencia y recomendación. Los reportes JSON/HTML/Markdown se
suben como artefacto `vulnminer-pr-reports`.

## Requisitos en el repositorio personal

1. Copie el proyecto `VULNMINER/` al repositorio personal, por ejemplo como
   `VULNMINER/`, o instálelo desde su propia fuente.
2. Copie `VULNMINER/.github/workflows/vulnminer-pr.yml` a
   `.github/workflows/vulnminer-pr.yml` en la raíz del repositorio personal.
3. Ajuste `TOOL_DIR` en el workflow:
   - `TOOL_DIR: VULNMINER` si el proyecto está en `VULNMINER/`;
   - `TOOL_DIR: .` si copió el contenido de `VULNMINER/` en la raíz.
4. Confirme que el modelo está versionado en
   `$TOOL_DIR/models/vulnminer.joblib` (o ajuste `--model`).
5. Verifique que el repositorio permita a GitHub Actions escribir comentarios.
   El bloque `permissions: pull-requests: write` del workflow lo declara, pero la
   configuración del repositorio puede restringirlo.
6. Haga commit y abra un PR. El primer comentario se crea; los siguientes pushes
   actualizan el mismo comentario gracias al marcador `<!-- vulnminer-pr-comment -->`.

## Ejecución local equivalente

```bash
pip install -e VULNMINER
vulnminer scan . \
  --changed-only \
  --base-ref origin/main \
  --standards owasp2025,api2023 \
  --format json,html,markdown \
  --output reports/pr \
  --author tu-usuario \
  --pr-number 123 \
  --pr-title "Mi cambio"
```

`--changed-only` usa `git diff --relative --name-only --diff-filter=ACMRT <base>...HEAD`
en el directorio objetivo indicado a `vulnminer scan`. Si solo quiere comprobar
archivos concretos, use `--files ruta/a.py ruta/b.ts`.

## Seguridad y límites

- **PRs desde forks:** el token de `pull_request` es de solo lectura; el paso de
  comentario se omite (`if: ...head.repo.full_name == github.repository`). El
  artefacto se sube igualmente. No cambie a `pull_request_target` haciendo checkout
  del código del PR con permisos de escritura: eso permitiría ejecutar código no
  confiable con un token de escritura. Si necesita comentar en forks, use un flujo
  `workflow_run` posterior y mantenga el escaneo sin escritura.
- **Título del PR:** se pasa como variable de entorno y se interpola con comillas
  en el shell; no se inyecta directamente en el script del workflow.
- **Instalación:** `pip install -e "$TOOL_DIR"` ejecuta el build del paquete. En PRs
  del mismo repositorio es aceptable; en forks, trate el código como no confiable.
- **Escaneo estático:** no se ejecuta el proyecto analizado. Solo se leen archivos.
- **Archivos borrados:** `--diff-filter=ACMRT` omite borrados; no se intenta leer
  archivos que ya no existen.
- **Extensiones no soportadas:** se omiten hasta que el scanner las reconozca.
- **Modelo:** debe ser compatible con la versión de scikit-learn del runner. Si
  reentrena en Colab, actualice el modelo del repositorio antes de la PR.
- **Comentarios largos:** el Markdown se trunca a 60.000 caracteres y muestra como
  máximo 20 hallazgos; el JSON/HTML adjunto conserva el resto.

## Ejemplo de comentario

```markdown
<!-- vulnminer-pr-comment -->
# VULNMINER — análisis de seguridad del PR

La solicitud/PR de @alice ha sido analizada. (#12) — Endurecer autenticación

| Métrica | Valor |
|---|---:|
| Microservicios | 2 |
| Archivos analizados | 2 |
| Hallazgos potenciales | 3 |
| OWASP 2025 demostradas | 2/10 |
| API 2023 demostradas | 2/10 |

### 1. `api-gateway` — `api-gateway/src/proxy.js:3`
- **Problema:** Posible falsificación de solicitudes del lado del servidor...
- **OWASP Top 10:2025:** A01:2025
- **OWASP API 2023:** API7:2023
- **CWE:** CWE-918
...
~~~text
const response = await fetch(req.query.target);
~~~
```

El comentario es un triaje: los hallazgos siguen marcados como
`requires_manual_review` o `unclassified_review_required`.
