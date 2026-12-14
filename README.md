# Modelo de Seguridad (`modelo-seguridad`)

**Análisis estático políglota de vulnerabilidades en microservicios mediante minería de datos supervisada (SEMMA) · Versión 2.1.0**

`modelo-seguridad` es una herramienta CLI local y portable (sin dependencia de LLMs ni envío de código a la nube en su modo base) que descubre microservicios, analiza código fuente, rutas/bloques AST, manifiestos y archivos de configuración, y clasifica vulnerabilidades potenciales bajo **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**.

---

## Características principales (v2.1.0)

* **100 % local y supervisado (SEMMA):** inferencia en Python puro (`modelo_seguridad/semma/modelo.json`, ~1.7 MB) entrenada con **50,915 registros únicos** (código realista políglota, bloques multilínea, configuraciones y *hard negatives*) sin fugas entre particiones (`train`/`validation`/`test` separados por proyecto y familia).
* **Análisis híbrido línea + bloques AST/sintácticos:** detecta tanto *sinks* peligrosos en una línea (SQLi, inyección de comandos/código, secretos hardcodeados, cripto débil, deserialización insegura, dependencias `*`/`latest`, CORS inseguro) como **ausencia de controles** en bloques completos (BOLA/IDOR, BFLA, endpoints sin autenticación, listados sin paginación, *fail-open* en guards o `catch`, Dockerfiles sin `USER` no privilegiado).
* **Cobertura políglota (12 lenguajes y formatos):** Python, TypeScript, JavaScript, Java, Kotlin, Go, PHP, C#, Ruby, Shell, YAML/Compose/K8s, Dockerfile, JSON, Properties, INI, TOML y `.env*`.
* **Cobertura OWASP completa (31 patrones):** las **10 categorías de OWASP Web 2025 (`A01`–`A10`)** y las **10 categorías de OWASP API Security 2023 (`API1`–`API10`)**, con severidades (`critica`, `alta`, `media`, `baja`), CWE, evidencia redactada de secretos, remediación y explicabilidad de señales.
* **Descubrimiento automático de microservicios:** identifica servicios por `docker-compose.yml`/`compose.yml`, manifiestos (`package.json`, `pyproject.toml`, `requirements*.txt`, `Dockerfile*`, `pom.xml`, `build.gradle*`, `go.mod`, `composer.json`, `*.csproj`, `Gemfile`, `Cargo.toml`), estructura de monorepo (`services/*`, `microservices/*`, `apps/*`, `ms-*`, `*-service`, `*-api`) o servicio único en raíz.

---

## Instalación rápida (cualquier PC: Windows, Linux o macOS)

Requisitos: **Python 3.10 o superior**. La CLI de análisis no requiere librerías externas de Machine Learning para ejecutarse.

### Windows (PowerShell)
```powershell
git clone <URL-DEL-REPOSITORIO>
cd modeloSeguridad

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .
```

### Linux / macOS (Bash / Zsh)
```bash
git clone <URL-DEL-REPOSITORIO>
cd modeloSeguridad

python3 -m venv .venv
./.venv/bin/python -m pip install --upgrade pip
./.venv/bin/python -m pip install -e .
```

---

## Cómo usar el modelo sobre tus propios proyectos

Sustituye `<RUTA_PROYECTO>` por cualquier carpeta o repositorio local de tu computadora y `<CARPETA_SALIDA>` por una ruta nueva donde quieras guardar `analisis.html` y `analisis.json`.

### Windows (PowerShell)
```powershell
.\.venv\Scripts\modelo-seguridad scan "<RUTA_PROYECTO>" --standards owasp2025,api2023 --format json,html --output "<CARPETA_SALIDA>"
```

### Linux / macOS
```bash
./.venv/bin/modelo-seguridad scan "<RUTA_PROYECTO>" --standards owasp2025,api2023 --format json,html --output "<CARPETA_SALIDA>"
```

### Alternativa universal sin activar el binario CLI
```bash
python -m modelo_seguridad scan "<RUTA_PROYECTO>" --output "<CARPETA_SALIDA>"
```

> **Notas prácticas:**
> * El directorio `--output` debe estar separado de la raíz del proyecto analizado y no sobrescribe reportes existentes (usa un nombre nuevo por corrida, ej. `reportes/mi-repo-v1`).
> * Al finalizar, abre `<CARPETA_SALIDA>/analisis.html` en cualquier navegador para filtrar por microservicio, severidad o categoría OWASP, o inspecciona `<CARPETA_SALIDA>/analisis.json` para integración automatizada.

### Ejemplo rápido con el benchmark incluido
```powershell
.\.venv\Scripts\modelo-seguridad scan .\demostracion\proyecto-realista-vuln --output reportes\demo-v2
```

---

## Reproducir entrenamiento SEMMA y pruebas

Para regenerar el corpus, comparar algoritmos (`regresion_logistica`, `svm_lineal`, `random_forest`, `extra_trees`), calibrar umbrales por patrón y ejecutar pruebas:

```bash
pip install -r investigacion/requirements.txt

# 1. Regenerar el corpus etiquetado (data/semma/dataset.csv)
python -m investigacion.corpus_v2

# 2. Entrenar, seleccionar el mejor modelo y actualizar modelo.json + evidencias/evaluacion.json
python -m investigacion.experimento

# 3. (Opcional) Regenerar los 5 notebooks SEMMA con salidas ejecutadas
python -m investigacion.notebooks

# 4. Ejecutar las pruebas unitarias y de regresión
python -m unittest -v test_modelo.py
```

---

## Estructura del repositorio

| Ruta | Contenido |
| --- | --- |
| `modelo_seguridad/semma/` | Motor de inferencia portable (`model.py`), parser AST/bloques (`parser.py`), extractor híbrido (`features.py`), escáner (`scanner.py`), catálogo OWASP (`catalog.py`), reportes (`reports.py`), CLI (`cli.py`) y artefacto serializado (`modelo.json`). |
| `data/semma/` | Corpus etiquetado (`dataset.csv`), diccionario de datos (`README.md`) y mapa CWE–OWASP (`cwe_owasp.csv`). |
| `investigacion/` | Generador políglota (`corpus_v2.py`, `corpus_packs.py`), normalizador (`corpus.py`), entrenamiento y evaluación (`experimento.py`) y generador de notebooks (`notebooks.py`). |
| `notebooks/` | Notebooks de las 5 fases SEMMA (`01_Sample` a `05_Assess`). |
| `demostracion/` | Proyectos reservados y benchmark políglota realista (`proyecto-realista-vuln`) para validación independiente. |
| `evidencias/` | Métricas de evaluación (`evaluacion.json`), muestra de matriz TF-IDF (`matriz-caracteristicas.csv`) e informes de referencia. |
| `test_modelo.py` | Pruebas unitarias, de contrato CLI y de regresión políglota. |

---

## Comparación opcional con Microsoft HVE Core (`--hve`)

Si deseas contrastar los hallazgos web (`OWASP Top 10:2025`) del modelo local con la revisión estática opcional de [Microsoft HVE Core](https://github.com/microsoft/hve-core/tree/5e9d0dbb195cdbf4390c1d2d879756145f547d64/.github/skills/security/owasp-top-10) mediante GitHub Copilot CLI (requiere `copilot login`):

```bash
python -m modelo_seguridad scan "<RUTA_PROYECTO>" --hve --output "<CARPETA_SALIDA>"
```

* `--hve` es **completamente opcional** y excluye archivos de credenciales y líneas con secretos evidentes antes de enviar lotes a Copilot. Para análisis 100 % local y confidencial, ejecuta `scan` **sin** `--hve`.

---

## Seguridad e higiene del repositorio

El archivo `.gitignore` bloquea explícitamente entornos virtuales (`.venv/`), reportes locales (`/reportes/`), herramientas auxiliares (`/codex-skills-starter/`), variables de entorno (`.env`, `.env.*`), llaves/certificados (`*.pem`, `*.key`, `*.crt`, `*.p12`, `*.pfx`) y bases de datos locales (`*.sqlite`, `*.db`). Nunca subas secretos reales ni archivos `.env` al repositorio.
