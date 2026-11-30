# Matriz de frameworks

Cuatro servicios mínimos para comprobar que el scanner descubre y analiza los
frameworks usados en el laboratorio: Next.js, Flask, Spring Boot y FastAPI. No
forman parte del entrenamiento; sirven como fixture de reconocimiento y
validación cualitativa.

```bash
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```
