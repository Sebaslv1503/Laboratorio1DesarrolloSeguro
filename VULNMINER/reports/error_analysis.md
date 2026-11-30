# Análisis de errores (SEMMA Assess)

Generado por `scripts/analyze_errors.py` a partir de `reports/assessment.json` y `reports/classification_errors.csv`.

## Resumen

| Métrica | Valor |
|---|---|
| Registros de prueba | 1306 |
| Exactitud | 0.8492 |
| F1 macro | 0.8467 |
| Recall vulnerable | 0.8564 |
| Errores | 197 |
| Falsos positivos | 90 |
| Falsos negativos | 107 |
| Tasa de error | 0.1508 |

## Errores por lenguaje

| Lenguaje | Soporte | F1 macro | FP | FN | Tasa de error |
|---|---|---|---|---|---|
| Scala | 12 | 0.5804 | 3 | 2 | 0.4167 |
| Configuration | 30 | 0.5971 | 6 | 5 | 0.3667 |
| TypeScript | 3 | 0.4000 | 0 | 1 | 0.3333 |
| PHP | 36 | 0.7243 | 6 | 3 | 0.2500 |
| JavaScript | 105 | 0.7437 | 12 | 13 | 0.2381 |
| C# | 17 | 0.7167 | 3 | 1 | 0.2353 |
| Ruby | 86 | 0.7790 | 12 | 7 | 0.2209 |
| Go | 70 | 0.6559 | 13 | 2 | 0.2143 |
| Python | 406 | 0.8325 | 23 | 45 | 0.1675 |
| Terraform | 41 | 0.6095 | 1 | 4 | 0.1220 |
| Java | 497 | 0.9294 | 11 | 24 | 0.0704 |
| Kotlin | 3 | 1.0000 | 0 | 0 | 0.0000 |

## Errores por procedencia

| Procedencia | Soporte | F1 macro | FP | FN | Tasa de error |
|---|---|---|---|---|---|
| Semgrep Community Rules | 714 | 0.7402 | 80 | 89 | 0.2367 |
| OWASP Benchmark Python 0.1 | 183 | 0.9039 | 6 | 10 | 0.0874 |
| OWASP Benchmark Java 1.2 | 409 | 0.9706 | 4 | 8 | 0.0293 |

## CWE con más errores

| CWE | Errores | FP | FN |
|---|---|---|---|
| CWE-79 | 25 | 13 | 12 |
| CWE-89 | 24 | 6 | 18 |
| CWE-327 | 18 | 13 | 5 |
| CWE-611 | 14 | 3 | 11 |
| CWE-94 | 14 | 10 | 4 |
| CWE-22 | 9 | 5 | 4 |
| CWE-502 | 8 | 2 | 6 |
| CWE-614 | 8 | 4 | 4 |
| CWE-250 | 6 | 3 | 3 |
| CWE-522 | 5 | 4 | 1 |

## Ejemplos

### Falsos positivos

**BenchmarkTest00618** · Java · CWE-327 · probabilidad 0.5013

```
import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
...
```

**BenchmarkTest00349** · Python · CWE-502 · probabilidad 0.5080

```
from flask import redirect, url_for, request, make_response, render_template
from helpers.utils import escape_for_html

def init(app):

...
```

**semgrep:go/lang/security/audit/xss/no-fprintf-to-responsewriter.go:L30** · Go · CWE-79 · probabilidad 0.5142

```
func dirList(w http.ResponseWriter, r *http.Request, f http.File) {
	dirs, err := f.Readdir(-1)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "Error reading directory")
...
```

**semgrep:javascript/jsonwebtoken/security/audit/jwt-decode-without-verify.js:L19** · JavaScript · CWE-345 · probabilidad 0.5273

```
}
}

const ok2 = (token, key) => {
  const value = jwt.decode(token, key).param;
...
```

### Falsos negativos

**semgrep:go/aws-lambda/security/tainted-sql-string.go:L57** · Go · CWE-89 · probabilidad 0.4915

```
if err != nil {
		log.Fatal(err)
	}
	defer results.Close()
	_, err = db.Exec(` 
...
```

**BenchmarkTest01041** · Python · CWE-330 · probabilidad 0.4894

```
from flask import redirect, url_for, request, make_response, render_template
from helpers.utils import escape_for_html

def init(app):

...
```

**semgrep:yaml/kubernetes/security/env/flask-debugging-enabled.test.yaml:L21** · Configuration · CWE-489 · probabilidad 0.4893

```
valueFrom:
                secretKeyRef:
                  name: backend-secrets
                  key: SQLALCHEMY_DATABASE_URI
            - name: FLASK_ENV
...
```

**BenchmarkTest01781** · Java · CWE-330 · probabilidad 0.4882

```
import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
...
```


## Interpretación

Los falsos negativos concentran el riesgo operativo (vulnerabilidades no reportadas); los falsos positivos afectan la confianza y deben revisarse. La brecha entre OWASP Benchmark y Semgrep (0.98 vs 0.75 F1 macro en la ejecución de referencia) muestra que el rendimiento depende de la familia de datos; por eso se exige la validación externa.

Los falsos positivos y negativos se calcularon sobre la partición de prueba persistida en `data/splits.csv`; no se usaron para seleccionar hiperparámetros.
