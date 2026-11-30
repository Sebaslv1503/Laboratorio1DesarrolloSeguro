# Análisis de errores (SEMMA Assess)

Generado por `scripts/analyze_errors.py` a partir de `reports/assessment.json` y `reports/classification_errors.csv`.

## Resumen

| Métrica | Valor |
|---|---|
| Registros de prueba | 1041 |
| Exactitud | 0.8665 |
| F1 macro | 0.8657 |
| Recall vulnerable | 0.8660 |
| Errores | 139 |
| Falsos positivos | 63 |
| Falsos negativos | 76 |
| Tasa de error | 0.1335 |

## Errores por lenguaje

| Lenguaje | Soporte | F1 macro | FP | FN | Tasa de error |
|---|---|---|---|---|---|
| Configuration | 30 | 0.6652 | 2 | 8 | 0.3333 |
| JavaScript | 105 | 0.6483 | 15 | 20 | 0.3333 |
| TypeScript | 3 | 0.4000 | 0 | 1 | 0.3333 |
| Python | 406 | 0.8517 | 29 | 31 | 0.1478 |
| Java | 497 | 0.9334 | 17 | 16 | 0.0664 |

## Errores por procedencia

| Procedencia | Soporte | F1 macro | FP | FN | Tasa de error |
|---|---|---|---|---|---|
| Semgrep Community Rules | 449 | 0.7235 | 53 | 62 | 0.2561 |
| OWASP Benchmark Python 0.1 | 183 | 0.9165 | 6 | 8 | 0.0765 |
| OWASP Benchmark Java 1.2 | 409 | 0.9755 | 4 | 6 | 0.0244 |

## CWE con más errores

| CWE | Errores | FP | FN |
|---|---|---|---|
| CWE-79 | 26 | 14 | 12 |
| CWE-89 | 23 | 13 | 10 |
| CWE-327 | 8 | 6 | 2 |
| CWE-614 | 8 | 4 | 4 |
| CWE-78 | 7 | 3 | 4 |
| CWE-611 | 6 | 2 | 4 |
| CWE-502 | 5 | 1 | 4 |
| CWE-915 | 5 | 2 | 3 |
| CWE-522 | 4 | 2 | 2 |
| CWE-326 | 4 | 1 | 3 |

## Ejemplos

### Falsos positivos

**semgrep:java/lang/security/audit/xxe/saxparserfactory-disallow-doctype-decl-missing.java:L61** · Java · CWE-611 · probabilidad 0.5029

```
private static SAXParserFactory spf = SAXParserFactory.newInstance();

    static {
        spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        spf.newSAXParser();
...
```

**BenchmarkTest00618** · Java · CWE-327 · probabilidad 0.5153

```
import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
...
```

**semgrep:python/pyramid/security/sqlalchemy-sql-injection.py:L72** · Python · CWE-89 · probabilidad 0.5238

```
@view_config(route_name='home_ok1', renderer='my_app:templates/mytemplate.jinja2')
def my_ok_home1(request):
    try:
        query = request.dbsession.query(models.MyModel)
        one = query.filter(models.MyModel.name == 'one').one()
...
```

**semgrep:javascript/angular/security/detect-angular-element-taint.js:L7** · JavaScript · CWE-79 · probabilidad 0.5275

```
angular.element('div').html(a)
    let b = $sanitize(unescape(window.location.href))
    angular.element('div').html(b)
    let b = window.location.href
```

### Falsos negativos

**semgrep:javascript/audit/detect-replaceall-sanitization.ts:L3** · TypeScript · CWE-79 · probabilidad 0.4945

```
function encodeProductDescription (tableData: any[]) {
  for (let i = 0; i < tableData.length; i++) {
    tableData[i].description = tableData[i].description.replaceAll('<', '&lt;').replaceAll('>', '&gt;')

    // ok
...
```

**semgrep:javascript/aws-lambda/security/tainted-eval.js:L5** · JavaScript · CWE-95 · probabilidad 0.4931

```
eval('alert')

    eval(event['smth'])
```

**BenchmarkTest01781** · Java · CWE-330 · probabilidad 0.4914

```
import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
...
```

**semgrep:javascript/jsonwebtoken/security/audit/jwt-decode-without-verify.jsx:L4** · JavaScript · CWE-345 · probabilidad 0.4896

```
const jwt = require('jsonwebtoken');

const bad = (token) => {
  if (jwt.decode(token, true).param === true) {
    console.log('token is valid');
...
```


## Interpretación

Los falsos negativos concentran el riesgo operativo (vulnerabilidades no reportadas); los falsos positivos afectan la confianza y deben revisarse. La brecha entre OWASP Benchmark y Semgrep (0.98 vs 0.75 F1 macro en la ejecución de referencia) muestra que el rendimiento depende de la familia de datos; por eso se exige la validación externa.

Los falsos positivos y negativos se calcularon sobre la partición de prueba persistida en `data/splits.csv`; no se usaron para seleccionar hiperparámetros.
