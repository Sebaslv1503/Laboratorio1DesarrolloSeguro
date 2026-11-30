# Ablación: modelo frente a señales estáticas

Línea base: presencia de señales estáticas sobre el mismo fragmento, con las categorías derivadas de la tabla CWE–OWASP. El modelo usa la misma partición de prueba persistida; las métricas multietiqueta se calculan sobre filas vulnerables.

| Tarea | Método | F1 micro / macro | Recall / macro activo |
|---|---|---|---|
| Binario | Modelo | 0.8657 | 0.8660 |
| Binario | Señales | 0.4487 | 0.1834 |
| OWASP 2025 | Modelo | 0.9106 | 0.8441 |
| OWASP 2025 | Señales | 0.2861 | 0.2828 |
| API 2023 | Modelo | 0.7258 | 0.6786 |
| API 2023 | Señales | 0.1408 | 0.1471 |

## Interpretación

En binario, el modelo aporta +0.4170 de F1 macro y +0.6825 de recall vulnerable frente a la línea base. En multietiqueta, la comparación debe leerse por categoría: las señales aciertan las categorías mapeadas desde el CWE, mientras que el modelo puede recuperar patrones que la tabla no cubre y cometer errores propios. Un delta positivo no demuestra por sí solo generalización; por eso se complementa con la validación externa.

Los valores completos y las métricas por categoría están en `reports/ablation.json`.
