# Análisis de errores (SEMMA Assess)

Generado por `scripts/analyze_errors.py` a partir de `reports/assessment.json` y `reports/classification_errors.csv`.

## Resumen

| Métrica | Valor |
|---|---|
| Registros de prueba | 1534 |
| Exactitud | 0.8827 |
| F1 macro | 0.8816 |
| Recall vulnerable | 0.9114 |
| Errores | 180 |
| Falsos positivos | 107 |
| Falsos negativos | 73 |
| Tasa de error | 0.1173 |

## Errores por lenguaje

| Lenguaje | Soporte | F1 macro | FP | FN | Tasa de error |
|---|---|---|---|---|---|
| Scala | 12 | 0.5556 | 4 | 1 | 0.4167 |
| TypeScript | 3 | 0.4000 | 0 | 1 | 0.3333 |
| JavaScript | 105 | 0.6701 | 20 | 12 | 0.3048 |
| Configuration | 30 | 0.6827 | 5 | 4 | 0.3000 |
| PHP | 36 | 0.7500 | 6 | 2 | 0.2222 |
| Ruby | 86 | 0.8021 | 11 | 6 | 0.1977 |
| C# | 17 | 0.7733 | 3 | 0 | 0.1765 |
| Go | 70 | 0.6764 | 11 | 1 | 0.1714 |
| Python | 406 | 0.8539 | 28 | 31 | 0.1453 |
| Terraform | 41 | 0.7230 | 1 | 3 | 0.0976 |
| Java | 497 | 0.9436 | 16 | 12 | 0.0563 |
| C | 173 | 0.9873 | 2 | 0 | 0.0116 |
| C++ | 54 | 1.0000 | 0 | 0 | 0.0000 |
| Kotlin | 3 | 1.0000 | 0 | 0 | 0.0000 |
| Rust | 1 | 1.0000 | 0 | 0 | 0.0000 |

## Errores por procedencia

| Procedencia | Soporte | F1 macro | FP | FN | Tasa de error |
|---|---|---|---|---|---|
| Semgrep Community Rules | 715 | 0.7588 | 87 | 69 | 0.2182 |
| OWASP Benchmark Python 0.1 | 183 | 0.9190 | 11 | 3 | 0.0765 |
| OWASP Benchmark Java 1.2 | 409 | 0.9804 | 7 | 1 | 0.0196 |
| Juliet Test Suite 1.3 | 227 | 0.9908 | 2 | 0 | 0.0088 |

## CWE con más errores

| CWE | Errores | FP | FN |
|---|---|---|---|
| CWE-79 | 34 | 19 | 15 |
| CWE-89 | 27 | 17 | 10 |
| CWE-611 | 13 | 4 | 9 |
| CWE-327 | 12 | 9 | 3 |
| CWE-614 | 8 | 8 | 0 |
| CWE-22 | 7 | 5 | 2 |
| CWE-78 | 7 | 5 | 2 |
| CWE-522 | 7 | 5 | 2 |
| CWE-352 | 6 | 5 | 1 |
| CWE-94 | 6 | 4 | 2 |

## Ejemplos

### Falsos positivos

**semgrep:java/lang/security/audit/tainted-xpath-from-http-request.java:L236** · Java · CWE-643 · probabilidad 0.5014

```
javax.xml.xpath.XPathFactory xpf = javax.xml.xpath.XPathFactory.newInstance();
            javax.xml.xpath.XPath xp = xpf.newXPath();

            String expression = "/Employees/Employee[@emplid='1234']";
            String result = xp.evaluate(expression, xmlDocument);
...
```

**BenchmarkTest02049** · Java · CWE-79 · probabilidad 0.5027

```
import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
...
```

**BenchmarkTest00352** · Python · CWE-22 · probabilidad 0.5068

```
from flask import redirect, url_for, request, make_response, render_template
from helpers.utils import escape_for_html

def init(app):

...
```

**BenchmarkTest01018** · Python · CWE-79 · probabilidad 0.5128

```
from flask import redirect, url_for, request, make_response, render_template
from helpers.utils import escape_for_html

def init(app):

...
```

### Falsos negativos

**semgrep:php/doctrine/security/audit/doctrine-orm-dangerous-query.php:L24** · PHP · CWE-89 · probabilidad 0.4997

```
->select('id', 'name')
        ->from('users')
        ->where('email = ?')
        ->setParameter(0, $email)
        ->andWhere(sprintf('user = %s', $input))
...
```

**semgrep:python/django/security/injection/sql/sql-injection-using-db-cursor-execute.py:L10** · Python · CWE-89 · probabilidad 0.4977

```
cursor.execute("SELECT foo FROM bar WHERE baz = %s" % request.data.get('baz'))
      cursor.execute("SELECT foo FROM bar WHERE baz = %s".format(request.data.get('baz')))
      row = cursor.fetchone()
  return row

...
```

**semgrep:ruby/rails/security/brakeman/check-redirect-to.rb:L28** · Ruby · CWE-601 · probabilidad 0.4976

```
redirect_to params
  end

  def wrong_redirect_only_path
    redirect_to(params.bla.merge(:only_path => true, :display => nil))
...
```

**BenchmarkTest00107** · Python · CWE-643 · probabilidad 0.4943

```
from flask import redirect, url_for, request, make_response, render_template
from helpers.utils import escape_for_html

def init(app):

...
```


## Interpretación

Los falsos negativos concentran el riesgo operativo (vulnerabilidades no reportadas); los falsos positivos afectan la confianza y deben revisarse. La brecha entre OWASP Benchmark y Semgrep (0.98 vs 0.75 F1 macro en la ejecución de referencia) muestra que el rendimiento depende de la familia de datos; por eso se exige la validación externa.

Los falsos positivos y negativos se calcularon sobre la partición de prueba persistida en `data/splits.csv`; no se usaron para seleccionar hiperparámetros.
