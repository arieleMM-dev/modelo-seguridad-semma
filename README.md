# Modelo de Seguridad (`modelo-seguridad`) — Pipeline DevSecOps SEMMA

**Análisis estático políglota de vulnerabilidades en microservicios mediante minería de datos supervisada (SEMMA) e integración continua DevSecOps (GitHub Actions + Telegram Bot API) · Versión 2.2.0**

`modelo-seguridad` es una herramienta CLI local, portable y sin dependencias externas de ML en tiempo de ejecución (sin LLMs en su motor base). Descubre microservicios en **cualquier repositorio**, analiza cambios incrementales vía `git diff` o repositorios completos, clasifica hallazgos bajo **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**, aplica políticas de bloqueo (`0/1/2`), valida el flujo obligatorio de ramas (`feature/* -> dev -> test -> main`) y envía notificaciones seguras mediante Telegram Bot API.

---

## Características principales (v2.2.0 DevSecOps)

* **Motor ML supervisado 100 % local (SEMMA):** inferencia en Python puro ([modelo.json](modelo_seguridad/semma/modelo.json), ~1.7 MB) entrenada con **50,547 registros únicos** (`regresion_logistica`, `4,570` características, `OWASP Macro F1 = 1.0000` en validación y prueba, `0` fugas entre particiones y `0` literales bloqueados por GitHub Push Protection).
* **Análisis híbrido línea + bloques AST/sintácticos:** detecta vulnerabilidades puntuales y **ausencia de controles** en bloques completos (BOLA/IDOR, BFLA, endpoints sin autenticación, listados sin paginación, *fail-open*, Dockerfiles sin `USER` no privilegiado) en **12 lenguajes y formatos** (Python, TypeScript, JavaScript, Java, Kotlin, Go, PHP, C#, Ruby, Shell, YAML/Compose/K8s, Dockerfile, JSON, Properties, INI, TOML y `.env*`).
* **Cobertura OWASP completa (31 patrones):** las **10 categorías de OWASP Web 2025 (`A01`–`A10`)** y las **10 categorías de OWASP API Security 2023 (`API1`–`API10`)**, con severidades (`critica`, `alta`, `media`, `baja`), CWE, remediación y explicabilidad.
* **Integración DevSecOps para cualquier repositorio (`init-pipeline`):** instala con un solo comando `.github/workflows/devsecops-pipeline.yml`, `.github/CODEOWNERS`, `.github/devsecops/stages.json` y scripts de protección de ramas (`dev`, `test`, `main`) en cualquier proyecto de microservicios.
* **Códigos de salida deterministas (Tabla 1):** `0` (aprobado), `1` (vulnerabilidades bloqueantes según `--fail-on`, por defecto `critica,alta`), `2` (error de ejecución / bloqueo preventivo *fail-closed*).
* **Notificaciones seguras por Telegram (`notify-telegram`):** mensaje estructurado con los 10 campos obligatorios, exclusivo por HTTPS, credenciales únicamente desde GitHub Secrets (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) en un job aislado sin `actions/checkout` del PR, sin fragmentos de código fuente y tolerante a fallos (`--soft-fail`).

---

## Instalación rápida (Windows, Linux o macOS)

Requisitos: **Python 3.10 o superior**.

### Windows (PowerShell)
```powershell
git clone https://github.com/arieleMM-dev/modelo-seguridad-semma.git
cd modelo-seguridad-semma

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .
```

### Linux / macOS (Bash / Zsh)
```bash
git clone https://github.com/arieleMM-dev/modelo-seguridad-semma.git
cd modelo-seguridad-semma

python3 -m venv .venv
./.venv/bin/python -m pip install --upgrade pip
./.venv/bin/python -m pip install -e .
```

---

## Comandos principales de la CLI

### 1. Escaneo completo o incremental por `git diff` (`scan`)
```powershell
# Escaneo completo de cualquier repositorio local
modelo-seguridad scan "<RUTA_PROYECTO>" --standards owasp2025,api2023 --format json,html --output "<CARPETA_SALIDA>"

# Escaneo incremental en Pull Request (mantiene contexto completo de microservicios)
modelo-seguridad scan "<RUTA_PROYECTO>" --base origin/dev --head HEAD --fail-on critica,alta --output .devsecops-report --replace
```

| Código de salida | Estado | Significado en el pipeline |
| :---: | :--- | :--- |
| `0` | **Exitoso** | No se detectaron vulnerabilidades bloqueantes. |
| `1` | **Vulnerabilidades** | Se detectaron vulnerabilidades bloqueantes (`--fail-on`). El merge se bloquea. |
| `2` | **Error de ejecución** | El modelo o `git diff` no pudo completarse. Bloqueo preventivo (*fail-closed*). |

### 2. Instalar el pipeline DevSecOps en cualquier proyecto (`init-pipeline`)
```powershell
modelo-seguridad init-pipeline "<RUTA_PROYECTO_MICROSERVICIOS>" --codeowners "@integrante1 @integrante2"
```

### 3. Validar flujo obligatorio de ramas (`check-branch`)
```powershell
modelo-seguridad check-branch --source feature/login --target dev   # Exit 0 (Permitido)
modelo-seguridad check-branch --source feature/login --target main  # Exit 1 (Bloqueado)
```

### 4. Ejecutar controles progresivos por etapa (`run-stage`)
```powershell
modelo-seguridad run-stage --stage dev  "<RUTA_PROYECTO>"
modelo-seguridad run-stage --stage test "<RUTA_PROYECTO>"
modelo-seguridad run-stage --stage main "<RUTA_PROYECTO>" --report .devsecops-report-final/analisis.json
```

### 5. Notificar vulnerabilidades por Telegram (`notify-telegram`)
```powershell
# Requiere variables de entorno TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID
modelo-seguridad notify-telegram --report reportes/analisis.json --meta reportes/meta.json --soft-fail
```

---

## Documentación técnica y guías DevSecOps

* **Diagramas de arquitectura del sistema y seguridad:** [docs/arquitectura_devsecops.md](docs/arquitectura_devsecops.md)
* **Guía paso a paso de despliegue, Telegram, Branch Protection y escenarios `E01`–`E12`:** [docs/GUIA_PIPELINE_DEVSECOPS.md](docs/GUIA_PIPELINE_DEVSECOPS.md)
* **Checklist vivo de cumplimiento del Proyecto Integrador Parcial II:** [CHECKLIST_PARCIAL_II.md](CHECKLIST_PARCIAL_II.md)

---

## Reproducir entrenamiento SEMMA y pruebas

```bash
pip install -r investigacion/requirements.txt

# 1. Regenerar el corpus etiquetado (data/semma/dataset.csv)
python -m investigacion.corpus_v2

# 2. Entrenar, seleccionar el mejor modelo y actualizar modelo.json + evidencias/evaluacion.json
python -m investigacion.experimento

# 3. (Opcional) Regenerar los 5 notebooks SEMMA con salidas ejecutadas
python -m investigacion.notebooks

# 4. Ejecutar la suite completa de pruebas unitarias, CLI, git diff, ramas, etapas y Telegram
python -m unittest -v test_modelo.py
```

---

## Estructura del repositorio

| Ruta | Contenido |
| --- | --- |
| `modelo_seguridad/semma/` | Motor portable (`model.py`), parser AST/bloques (`parser.py`), extractor híbrido (`features.py`), escáner (`scanner.py`), `git_diff.py`, `branch_policy.py`, `stage_runner.py`, `telegram.py`, `pipeline_kit.py`, catálogo OWASP (`catalog.py`), reportes (`reports.py`), CLI (`cli.py`) y `modelo.json`. |
| `data/semma/` | Corpus etiquetado (`dataset.csv`), diccionario de datos (`README.md`) y mapa CWE–OWASP (`cwe_owasp.csv`). |
| `investigacion/` | Generador políglota (`corpus_v2.py`, `corpus_packs.py`), normalizador (`corpus.py`), entrenamiento (`experimento.py`) y notebooks (`notebooks.py`). |
| `docs/` | Diagramas de arquitectura DevSecOps, guía de despliegue/`E01`–`E12` e informes técnicos. |
| `demostracion/` | Proyectos reservados y benchmark políglota realista (`proyecto-realista-vuln`). |
| `evidencias/` | Métricas de evaluación (`evaluacion.json`), matriz TF-IDF e informes de referencia. |
| `test_modelo.py` | Suite de 14 pruebas automatizadas (SEMMA, CLI `0/1/2`, `git diff`, ramas, etapas, `init-pipeline` y Telegram). |

---

## Seguridad e higiene del repositorio

El archivo `.gitignore` excluye entornos virtuales (`.venv/`), reportes locales (`/reportes/`), variables de entorno (`.env`, `.env.*`), certificados/llaves (`*.pem`, `*.key`, `*.crt`, `*.p12`, `*.pfx`) y bases de datos locales. Todas las credenciales de Telegram deben almacenarse exclusivamente en **GitHub Secrets** (`TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID`).
