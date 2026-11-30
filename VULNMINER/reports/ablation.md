# Ablación: modelo frente a señales estáticas

Línea base: presencia de señales estáticas sobre el mismo fragmento, con las categorías derivadas de la tabla CWE–OWASP. El modelo usa la misma partición de prueba persistida; las métricas multietiqueta se calculan sobre filas vulnerables.

| Tarea | Método | F1 micro / macro | Recall / macro activo |
|---|---|---|---|
| Binario | Modelo | 0.8467 | 0.8564 |
| Binario | Señales | 0.4657 | 0.2255 |
| OWASP 2025 | Modelo | 0.8896 | 0.8397 |
| OWASP 2025 | Señales | 0.3446 | 0.3669 |
| API 2023 | Modelo | 0.7500 | 0.6543 |
| API 2023 | Señales | 0.3867 | 0.2316 |

## Interpretación

En binario, el modelo aporta +0.3810 de F1 macro y +0.6309 de recall vulnerable frente a la línea base. En multietiqueta, la comparación debe leerse por categoría: las señales aciertan las categorías mapeadas desde el CWE, mientras que el modelo puede recuperar patrones que la tabla no cubre y cometer errores propios. Un delta positivo no demuestra por sí solo generalización; por eso se complementa con la validación externa.

Los valores completos y las métricas por categoría están en `reports/ablation.json`.
