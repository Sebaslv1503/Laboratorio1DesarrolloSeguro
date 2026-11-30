# Validación sobre un proyecto externo

El laboratorio exige probar la herramienta sobre proyectos que no se usaron
durante el entrenamiento y analizar los errores. Esta validación es independiente
de las métricas del corpus: mide si el modelo y las señales localizan hallazgos
útiles en código real, y cuántos son falsos positivos.

## Protocolo

1. Elegir un repositorio público de microservicios en un lenguaje soportado
   (Java/Spring, Python/FastAPI/Flask, JavaScript/Express o TypeScript/NestJS).
2. Fijar un commit y clonarlo en un directorio temporal.
3. Ejecutar:

```bash
vulnminer scan /ruta/al/proyecto \
  --standards owasp2025,api2023 \
  --format json,html \
  --output ./reportes
```

4. Revisar manualmente cada hallazgo y clasificarlo como:
   - `tp`: la evidencia respalda el problema y la categoría;
   - `fp`: la evidencia no respalda el problema o la categoría;
   - `uncertain`: requiere contexto, ejecución o revisión experta.
5. Registrar la revisión en un CSV:

```csv
finding_id,verdict,notes
40D97215299F,tp,SSRF confirmado: el destino viene de req.query
854CA848FAB5,uncertain,Asignación masiva: falta verificar autorización
```

6. Generar el resumen:

```bash
python scripts/external_validation.py \
  --project /ruta/al/proyecto \
  --name spring-petclinic \
  --commit <sha> \
  --review-csv revision.csv
```

El resultado se escribe en `reports/external_validation.json` y
`reports/external_validation/<nombre>/analysis.{json,html}`. El informe técnico
lo incorpora automáticamente.

## Criterios de revisión

- **Evidencia:** la línea citada debe contener el patrón y la ruta de datos debe
  ser plausible. Una coincidencia léxica sin contexto no es un TP.
- **Categoría:** debe existir una relación defendible entre la evidencia/CWE y la
  categoría OWASP asignada. El filtro de consistencia CWE–OWASP reduce etiquetas
  cruzadas, pero no sustituye la revisión.
- **Severidad:** no se usa para confirmar el hallazgo; es una estimación.
- **Ubicación:** los hallazgos sin línea localizada no deben presentarse como
  evidencia precisa.

## Riesgos observados que la validación debe medir

- **Falsos positivos léxicos:** palabras de comentarios, textos localizados o
  documentación que coinciden con un patrón. El scanner omite archivos
  `messages*.properties`, pero pueden existir otros casos.
- **Fallback a nivel de archivo:** si no se aísla una señal, el modelo puede
  reportar un archivo completo sin línea. Estos hallazgos se marcan como
  `unclassified_review_required` y severidad baja; aun así deben revisarse.
- **Sobre-asignación multietiqueta:** el modelo puede predecir más de una
  categoría. El filtro CWE–OWASP limita las categorías sin relación documentada,
  pero la revisión manual sigue siendo necesaria.
- **Distribución distinta:** los benchmarks OWASP y Semgrep son más regulares que
  un repositorio productivo; la caída de rendimiento es esperable.

## Resultado de la ejecución de referencia

El snapshot de la ejecución local se completa después de reentrenar el modelo y
ejecutar el comando anterior. No se debe afirmar generalización sin este resultado.

## Resultados de la ejecución de referencia

| Proyecto | Commit | Archivos | Candidatos | Revisados | TP | FP | Pendientes |
|---|---|---:|---:|---:|---:|---:|---:|
| Spring PetClinic Microservices | `388d37d5d3cce226533390f700ccbfde332b4abe` | 175 | 3 | 3 | 0 | 3 | 0 |
| OWASP crAPI | `b5fc307f3e5f875809b095b771108ef342a33724` | 424 | 87 | 12 | 6 | 6 | 75 |

Modelo evaluado: `sha256 499d2629ab6f8fcb1be43a4710d98c01226939c72a54c61684ce5abf92e20c7e`
(generado `2026-11-30T22:30:34Z`).

Los repositorios usados son
[spring-petclinic-microservices](https://github.com/spring-petclinic/spring-petclinic-microservices)
y [OWASP/crAPI](https://github.com/OWASP/crAPI). Los detalles completos están en
`reports/external_validation.json`, `reports/external_validation_crapi.json` y los
reportes HTML/JSON de `reports/external_validation/`. Las revisiones manuales
están en `reports/reviews/`.

> Este snapshot está ligado al hash de modelo indicado. Si reentrena, vuelva a
> ejecutar el escaneo y actualice la revisión; el informe marca la sección como
> obsoleta cuando el hash no coincide.

### Spring PetClinic (control seguro)

El proyecto es Java/Spring Boot y no está pensado como aplicación vulnerable. El
escaneo produjo tres candidatos: dos referencias de dependencias en Helm/Kubernetes
(CWE-829, sin categoría OWASP asignada) y un `fetch(url)` en el cliente web del API
gateway (A01/API7). La revisión marcó los tres como falsos positivos: las
plantillas no son código explotable en ese contexto y la URL la construye el
cliente. El resultado es útil como control de ruido: no debe inventar decenas de
hallazgos en un proyecto sin vulnerabilidades evidentes.

### OWASP crAPI (proyecto deliberadamente vulnerable)

crAPI es una API intencionalmente vulnerable. El escaneo produjo 87 candidatos. Se
revisó una muestra de 12, elegida para cubrir las señales más frecuentes:

- **Verdaderos positivos (6):** cinco usos de `httpx` con `verify=False` en el
  servicio de chatbot (A04/API10) y la carga de un JWK desde una URL JKU no
  validada en `JwtProvider` (A01/API7).
- **Falsos positivos (6):** referencias de dependencias en Compose, un import de
  agente, una constante de mensaje y endpoints/constantes de la web (A07/API2 y
  A01/API7). La causa es la coincidencia léxica de `token`, `password`, `fetch` o
  `http` sin contexto de secreto o de flujo de datos.

La muestra no permite calcular la precisión global de los 87 candidatos; los 75
restantes quedan pendientes. Sí muestra dos lecciones: (1) el modelo recupera
debilidades reales cuando la evidencia es localizada; (2) las señales estáticas
siguen produciendo falsos positivos en constantes, endpoints y archivos de
configuración, por lo que el hallazgo debe presentarse como candidato y no como
confirmación.

### Uso en el informe y en la demostración

El informe técnico (`docs/INFORME_TECNICO.md`) incorpora esta tabla. En la
demostración se debe explicar que el proyecto de control no sustituye a la
validación sobre un proyecto vulnerable: ambos aportan evidencia distinta. No se
debe afirmar que la herramienta "detecta todas las vulnerabilidades" ni que la
muestra de crAPI equivale a una auditoría completa.
