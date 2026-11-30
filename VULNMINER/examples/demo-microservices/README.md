# Demo de microservicios

Fixtures intencionalmente vulnerables para la demostración de VULNMINER. No se
ejecutan; solo se analizan como texto.

```bash
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

Categorías que la demostración debe cubrir:

- OWASP Top 10:2025: A01 (SSRF), A02 (contenedor/raíz), A04 (MD5/TLS), A05 (SQLi),
  A07 (JWT), A08 (deserialización).
- OWASP API Security 2023: API2 (JWT), API7 (SSRF), API8 (contenedor),
  API10 (consumo con TLS deshabilitado).

Cada hallazgo sigue siendo potencial: la evidencia y la revisión manual son
obligatorias.
