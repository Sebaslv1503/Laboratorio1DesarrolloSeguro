# Ablación: modelo frente a señales estáticas

Línea base: presencia de señales estáticas sobre el mismo fragmento, con las categorías derivadas de la tabla CWE–OWASP. El modelo usa la misma partición de prueba persistida; las métricas multietiqueta se calculan sobre filas vulnerables.

| Tarea | Método | F1 micro / macro | Recall / macro activo |
|---|---|---|---|
| Binario | Modelo | 0.8816 | 0.9114 |
| Binario | Señales | 0.4536 | 0.1784 |
| OWASP 2025 | Modelo | 0.9128 | 0.8577 |
| OWASP 2025 | Señales | 0.2968 | 0.3127 |
| API 2023 | Modelo | 0.8194 | 0.7521 |
| API 2023 | Señales | 0.3611 | 0.2093 |

## Interpretación

En binario, el modelo aporta +0.4279 de F1 macro y +0.7330 de recall vulnerable frente a la línea base. En multietiqueta, la comparación debe leerse por categoría: las señales aciertan las categorías mapeadas desde el CWE, mientras que el modelo puede recuperar patrones que la tabla no cubre y cometer errores propios. Un delta positivo no demuestra por sí solo generalización; por eso se complementa con la validación externa.

Los valores completos y las métricas por categoría están en `reports/ablation.json`.
