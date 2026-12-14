# Checklist de Cumplimiento — Proyecto Integrador Parcial II (DevSecOps)

> **Fuente oficial analizada:** `modeloSeguridad/proyecto_integrador_segundo_parciall (1).pdf` (páginas 1–17)  
> **Institución:** Universidad de las Fuerzas Armadas ESPE — Ingeniería en Software — Desarrollo de Software Seguro  
> **Docente:** Prof. Geovanny Cudco  
> **Tema:** *Implementación de un pipeline DevSecOps para la detección automatizada de vulnerabilidades mediante minería de datos y GitHub Actions en arquitecturas de microservicios.*  
> **Fecha de entrega:** `15/12/2026` (durante el horario de clases)  
> **Calificación:** `20 puntos` (`10 pts` entrega grupal + `10 pts` defensa técnica individual)

---

## 1. Estado Actual Verificado del Workspace

### A. Modelo de Minería de Datos (`modeloSeguridad/`)
- **Repositorio Git:** `https://github.com/arieleMM-dev/modelo-seguridad-semma.git` (`origin/main` sincronizado en commit `4f56cfc` — **v2.2.0 DevSecOps**).
- **Versión del paquete:** `2.2.0` (`pyproject.toml`, sin dependencias externas en tiempo de ejecución).
- **Artefacto entrenado (`modelo_seguridad/semma/modelo.json`):**
  - Versión interna: `4` (`feature_version: 4`), algoritmo seleccionado: `regresion_logistica`.
  - `31` clasificadores/patrones entrenados y `4,570` características (`50,547` registros sin literales bloqueados por GitHub Push Protection).
  - Cobertura verificada: **OWASP Top 10:2025** (`A01`–`A10`) y **OWASP API Security Top 10:2023** (`API1`–`API10`).
  - CLI DevSecOps (`modelo_seguridad/semma/cli.py`):
    - `modelo-seguridad scan` con soporte de `--base`/`--head` (`git diff`), `--files`/`--files-from`, `--commit`, `--fail-on` (por defecto `critica,alta`), `--model-path`, `--replace`, reportes JSON/HTML (`version_reporte: 4`) y códigos de salida exactos de Tabla 1 (`0` aprobado, `1` vulnerabilidades bloqueantes, `2` error de ejecución / bloqueo preventivo).
    - `modelo-seguridad check-branch` (`branch_policy.py`): valida estrictamente `feature/* -> dev -> test -> main` y bloquea saltos.
    - `modelo-seguridad run-stage` (`stage_runner.py`): ejecuta controles políglotas progresivos (`dev`, `test`, `main`) sobre cualquier repositorio de microservicios (Python, Node/NestJS/Express, Go, Java, Docker Compose, OpenAPI) con hooks opcionales en `.github/devsecops/stages.json`.
    - `modelo-seguridad notify-telegram` (`telegram.py`): alerta estructurada con los 10 campos obligatorios de la Figura 9, solo HTTPS, lectura exclusiva por variables de entorno (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`), sin fragmentos de código ni fuga de tokens en logs y soporte `--meta` y `--soft-fail` (escenario `E12`).
    - `modelo-seguridad init-pipeline` (`pipeline_kit.py`): instala en **cualquier** repositorio `.github/workflows/devsecops-pipeline.yml`, `.github/CODEOWNERS`, `.github/devsecops/stages.json` y los scripts `setup_branch_protection.ps1` / `.sh`.
    - Documentación y diagramas: `docs/arquitectura_devsecops.md`, `docs/GUIA_PIPELINE_DEVSECOPS.md`, `README.md` v2.2.0.
    - Suite verificada: `python -m unittest -v test_modelo.py` → **14/14 pruebas OK**.

### B. Repositorios y Proyectos de Microservicios en `SSeguro/`
- **Repositorio raíz (`SSeguro/`):** `https://github.com/arieleMM-dev/SecureShop_Lugma-a_Morillo_Villacres.git` — únicamente tiene rama `main` (`ahead 2`), **sin** ramas `dev` ni `test`, y **sin** `.github/workflows/` en la raíz.
- **Proyectos de microservicios existentes localmente:**
  1. `App/` — Microservicios `ms-users` (NestJS/TypeScript) y `ms-stego` (FastAPI/Python), con `docker-compose.yml`, contratos OpenAPI y pruebas existentes (`App/tests/integration.py`, `App/ms-users/src/app.controller.spec.ts`, `App/ms-users/test/validation.spec.ts`, `App/ms-users/test/integration.cjs`, `App/ms-stego/tests/`).
  2. `SShop_FastAPI/` — `user-service-fast-api`, `product-service-fast-api`, `order-service-fast-api`, `gateway/`, y `scripts/smoke.py`.
  3. **`ProyectoPruebaModelo/` (Repositorio oficial de prueba DevSecOps — EN GITHUB):** `https://github.com/arieleMM-dev/proyecto-devsecops-microservicios.git` con ramas `main`, `test` y `dev` publicadas, kit DevSecOps instalado (`.github/workflows/devsecops-pipeline.yml`, `.github/CODEOWNERS`, `.github/devsecops/stages.json` con pruebas `DEV`/`TEST` y scripts de protección). Arquitectura políglota de **3 microservicios** (`auth-service` Python, `catalog-service` Node.js, `orders-service` Python + SQLite), `docker-compose.yml`, `docs/openapi.json` y **10 pruebas automatizadas** pasando (`10/10 OK`, SEMMA base `exit 0`). Pendiente: configurar Secrets de Telegram, activar Branch Protection en GitHub y ejecutar `E01`–`E12`.

---

## 2. Resumen Ejecutivo de Progreso

| Bloque de la Consigna | Peso Entrega | Estado Actual | Resumen |
| :--- | :---: | :---: | :--- |
| **4.1** Arquitectura y organización del repositorio | 5 % (1.00 pt) | 🟢 Kit universal listo (falta aplicar en repo destino) | Kit portable `init-pipeline` funciona en cualquier proyecto de microservicios + diagramas en `docs/arquitectura_devsecops.md`. Falta ejecutarlo en el repo elegido para la demo en vivo. |
| **4.2** Gestión, protección y validación de ramas | 10 % (2.00 pts) | 🟡 Automatizado (falta aplicar en GitHub) | `check-branch`, `CODEOWNERS` y scripts `setup_branch_protection.ps1/.sh` implementados y probados. Falta crear `dev`/`test` y ejecutar la protección en el repo destino de GitHub. |
| **4.3** Integración del modelo ML y clasificación | 10 % (2.00 pts) | ✅ Implementado y verificado | Motor SEMMA v2.2.0 con `--base`/`git diff`, JSON v4 (`commit` + `resultado_general` + `politica_bloqueo`), códigos `0/1/2` y carga de artefactos en el workflow YAML (`14/14` tests). |
| **4.4** Pipeline automatizado en GitHub Actions | 10 % (2.00 pts) | 🟢 Workflow listo (falta corrida en vivo) | Workflow políglota de 7 jobs (`devsecops-pipeline.yml`) validado con PyYAML + `run-stage` para `DEV`/`TEST`/`MAIN` y `Veredicto DevSecOps`. Falta instalarlo y correrlo en el repo destino. |
| **4.5** Sistema de notificaciones Telegram | 5 % (1.00 pt) | 🟢 Código + Job aislado listos (falta Bot + Secrets) | `notify-telegram` + job aislado sin `actions/checkout` implementados y probados (`10 campos`, HTTPS, token redactado, `E12`). Falta crear bot en `@BotFather` y cargar los 2 GitHub Secrets. |
| **4.6** Validación integral (Escenarios `E01`–`E12`) | 5 % (1.00 pt) | 🟡 Unit tests listos (faltan corridas en vivo) | Lógica de `E01`–`E12` verificada en pruebas unitarias y documentada en `docs/GUIA_PIPELINE_DEVSECOPS.md`. Faltan ejecuciones reales y evidencias en GitHub/Telegram. |
| **6** Entregables y documentación técnica | 5 % (1.00 pt) | 🟢 Base completa (faltan evidencias en vivo) | `README.md` v2.2.0, `docs/arquitectura_devsecops.md` y `docs/GUIA_PIPELINE_DEVSECOPS.md` listos. Faltan evidencias reales de PRs, reportes de Actions y capturas de Telegram. |

> **Leyenda:** ✅ Implementado / Verificado · 🟡 Parcial / Requiere adaptación · ❌ Falta implementar

---

## 3. Checklist Detallado: Qué Tenemos vs. Qué Falta Implementar

### Sección 4.1 — Arquitectura del Proyecto (7 requerimientos)

| Estado | # | Requerimiento de la consigna | Qué tenemos hoy | Qué falta implementar |
| :---: | :---: | :--- | :--- | :--- |
| ✅ | 1 | Utilizar un proyecto de software basado en arquitectura de microservicios | `ProyectoPruebaModelo/` creado con 3 microservicios reales (`auth-service`, `catalog-service`, `orders-service`), `docker-compose.yml`, OpenAPI y 10 pruebas pasando (0 bloqueantes SEMMA) | — |
| ✅ | 2 | Utilizar GitHub como plataforma de gestión y almacenamiento | Repositorios publicados: `arieleMM-dev/modelo-seguridad-semma` (modelo v2.2.0) y `arieleMM-dev/proyecto-devsecops-microservicios` (3 microservicios + kit DevSecOps en `main`, `test`, `dev`) | — |
| ✅ | 3 | Integrar el modelo de minería de datos desarrollado previamente | `devsecops-pipeline.yml` ejecutado en vivo en GitHub Actions (`E01`, commit `75052fd`: SEMMA ✅ + artefacto generado) | — |
| ✅ | 4 | Utilizar GitHub Actions como herramienta de automatización del pipeline | `.github/workflows/devsecops-pipeline.yml` verificado en vivo (4 jobs exitosos + 3 omitidos según etapa `DEV`) | — |
| ❌ | 5 | Utilizar Telegram Bot API como mecanismo de notificación | No implementado | Crear bot con `@BotFather`, grupo de Telegram, GitHub Secrets y script HTTPS de alertas |
| ❌ | 6 | Garantizar comunicación e integración entre componentes | Componentes aún desconectados | Conectar PR → GitHub Actions → `git diff` → CLI SEMMA → Reporte JSON/HTML → Pruebas → Telegram Bot API |
| ❌ | 7 | Mantener trazabilidad de cambios, resultados de análisis y decisiones | Solo reportes locales manuales | Asociar cada ejecución a PR, `commit_sha`, artefactos en Actions y estado del check obligatorio |

---

### Sección 4.2 — Gestión y Protección de Ramas

#### Ramas obligatorias
- [x] `main` — Rama estable y validada creada y publicada en `proyecto-devsecops-microservicios` (falta activar Branch Protection).
- [x] `dev` — Rama de integración creada y publicada en `proyecto-devsecops-microservicios` (falta activar Branch Protection).
- [x] `test` — Rama de validación creada y publicada en `proyecto-devsecops-microservicios` (falta activar Branch Protection).
- [x] `feature/*` — Primera rama temporal (`feature/e01-cambio-limpio`) creada desde `dev` y validada mediante PR en vivo (`E01`, commit `75052fd`). Falta añadir PRs de los demás integrantes del equipo.

#### Políticas de protección (9 puntos obligatorios)
- [ ] **4.2.1** Prohibir `push` directo a `dev`, `test` y `main` (script `setup_branch_protection.ps1/.sh` listo; falta aplicarlo en el repo destino de GitHub).
- [ ] **4.2.2** Exigir Pull Request para toda integración hacia `dev`, `test` y `main` (script listo; falta aplicar en GitHub).
- [ ] **4.2.3** Exigir ejecución exitosa de los controles automatizados de seguridad antes de habilitar el merge (checks definidos en script; falta aplicar en GitHub).
- [x] **4.2.4** Validar automáticamente en GitHub Actions la rama de origen (`head_ref`) y destino (`base_ref`) de cada PR (`branch_policy.py` + job `validar-ramas` en `pipeline_kit.py`, validado en `test_modelo.py`).
- [x] **4.2.5** Impedir salto de etapas en el pipeline (`feature/* -> dev`, `dev -> test`, `test -> main` permitidos; `feature/* -> test`, `feature/* -> main`, `dev -> main` bloqueados en `check-branch`).
- [ ] **4.2.6** Impedir que usuarios no autorizados omitan controles obligatorios (`enforce_admins: true` listo en `setup_branch_protection.ps1/.sh`; falta aplicar en GitHub).
- [ ] **4.2.7** Configurar los jobs de GitHub Actions como *Required Status Checks* en `dev`, `test` y `main` (script listo; falta aplicar en GitHub).
- [x] **4.2.8** Re-ejecutar los controles automáticamente al incorporar nuevos commits a una PR (`pull_request: types: [opened, synchronize, reopened]` en `devsecops-pipeline.yml` + `dismiss_stale_reviews: true` en script de protección).
- [x] **4.2.9** Proteger `.github/workflows/*` y archivos del modelo de minería de datos contra modificaciones no autorizadas (plantilla `.github/CODEOWNERS` generada por `init-pipeline` + `require_code_owner_reviews: true`; falta aplicar en repo destino).

---

### Sección 4.3 y Tabla 1 — Integración del Modelo de Minería de Datos

#### Requerimientos funcionales del modelo (10 puntos)
- [x] **4.3.1** Identificar archivos modificados en cada PR — **Implementado** en `git_diff.py` y `cli.py` (`--base`, `--head`, `--files`, `--files-from`).
- [x] **4.3.2** Obtener cambios mediante `git diff` (`git diff --name-only` y líneas modificadas `git diff -U0`) — **Implementado** en `modelo_seguridad/semma/git_diff.py`.
- [x] **4.3.3** Ejecutar el modelo mediante CLI (`modelo-seguridad scan` / `python -m modelo_seguridad scan`) — **Implementado** en `modelo_seguridad/semma/cli.py`.
- [x] **4.3.4** Analizar archivos modificados **manteniendo el contexto del proyecto** (descubrimiento completo de microservicios y frameworks en `root`, evaluando solo el alcance modificado) — **Implementado** en `scanner.py` y validado en `test_git_diff_mode_preserves_microservice_context_and_remediation_cycle`.
- [x] **4.3.5** Reutilizar preparación, transformación y procesamiento SEMMA (`parser.py`, `features.py`, `model.py`, `modelo.json` v4) — **Implementado**.
- [x] **4.3.6** Clasificar vulnerabilidades según **OWASP Top 10:2025** (`A01`–`A10`) y **OWASP API Security Top 10:2023** (`API1`–`API10`) — **Implementado** (31 patrones, cobertura 10/10 + 10/10).
- [x] **4.3.7** Reporte estructurado en formato JSON (`version_reporte: 4`) con todos los campos mínimos exigidos:
  - [x] **Identificador del commit** (`commit`) — **Implementado** (`--commit`, `$GITHUB_SHA` o `git rev-parse HEAD`).
  - [x] **Identificación del microservicio** (`hallazgos[].microservicio`, `resumen.microservicios_afectados`) — **Implementado**.
  - [x] **Archivo y ubicación del hallazgo** (`hallazgos[].archivo`, `hallazgos[].linea`, `hallazgos[].en_diff`) — **Implementado**.
  - [x] **Categoría de la vulnerabilidad** (`categorias_owasp`, `owasp_2025`, `owasp_api_2023`) — **Implementado**.
  - [x] **Nivel de severidad estimado** (`severidad.nivel`, `severidad.justificacion`, `bloqueante`) — **Implementado**.
  - [x] **Descripción de la vulnerabilidad** (`descripcion`) — **Implementado**.
  - [x] **Nivel de confianza del modelo** (`confianza`) — **Implementado**.
  - [x] **Recomendación de mitigación** (`remediacion`) — **Implementado**.
  - [x] **Resultado general del análisis** (`resultado_general`, `politica_bloqueo`, `resumen.hallazgos_bloqueantes`, `resumen.por_severidad`) — **Implementado**.
- [x] **4.3.8** Retornar códigos de salida exactos de la **Tabla 1** (`cli.py` + validado en `test_modelo.py`):
  - [x] `0` (**Exitoso**): No se detectaron vulnerabilidades bloqueantes → control exitoso.
  - [x] `1` (**Vulnerabilidades**): Se detectaron vulnerabilidades bloqueantes (`--fail-on`, defecto `critica,alta`) → bloquear merge.
  - [x] `2` (**Error de ejecución**): Fallo de modelo, `git diff` inválido o excepción inesperada → bloquear merge preventivamente.
- [x] **4.3.9** Bloquear integración ante fallo del análisis (fail-closed código `2` en `cli.py` y job `analisis-seguridad-semma` + `veredicto-devsecops`).
- [x] **4.3.10** Almacenar los reportes JSON y HTML como artefactos de GitHub Actions (`actions/upload-artifact@v4` con `if: always()` configurado en `pipeline_kit.py`).

> **Mejoras de calidad aplicadas en el modelo v2.2.0:**
> - [x] Consolidar hallazgos duplicados cuando un bloque hijo y padre disparan el mismo patrón en el mismo archivo (`_deduplicate_file_findings` en `scanner.py`).
> - [x] Mantener legibles especificaciones inocuas de dependencias (`"@nestjs/mapped-types": "*"`) en `evidence()` sin exponer secretos reales (`features.py`).

---

### Sección 4.4 y Tabla 2 — Automatización mediante GitHub Actions

#### Actividades del flujo de trabajo (13 puntos de la Sección 4.4 — Implementado en `pipeline_kit.py` → `devsecops-pipeline.yml`)
- [x] **1.** Identificación del evento disparador (`pull_request` `opened`/`synchronize`/`reopened` hacia `dev`, `test`, `main` + `push` post-merge en `dev`/`test`/`main`).
- [x] **2.** Validación estricta de ramas origen y destino (`validar-ramas` → `modelo-seguridad check-branch`).
- [x] **3.** Descarga del código fuente con historial completo para `git diff` (`actions/checkout@v4` con `fetch-depth: 0`).
- [x] **4.** Configuración de entornos de ejecución (Python 3.12 + Node.js 22 en runners Ubuntu).
- [x] **5.** Instalación reproducible de dependencias (`pip install` de `modelo-seguridad` + autodetección en `run-stage`).
- [x] **6.** Identificación de cambios realizados en el commit/PR mediante `git diff` (`--base origin/$BASE_REF --head HEAD`).
- [x] **7.** Ejecución del CLI del modelo SEMMA sobre los cambios (y escaneo total en `validacion-final-main`).
- [x] **8.** Evaluación del código de salida (`0`, `1`, `2`) y política de severidades bloqueantes (`critica,alta`).
- [x] **9.** Ejecución condicional de pruebas progresivas según la rama destino (`controles-dev`, `controles-test`, `validacion-final-main`).
- [x] **10.** Generación y carga de reportes (`analisis.json`, `analisis.html`, `meta.json`) como artefactos de GitHub Actions.
- [x] **11.** Envío de notificación estructurada a Telegram en job aislado `notificar-telegram` (sin `actions/checkout` de la PR).
- [x] **12.** Registro de estado de verificaciones obligatorias (`Veredicto DevSecOps (Check obligatorio)` + `$GITHUB_STEP_SUMMARY`).
- [x] **13.** Bloqueo preventivo (*fail-closed*) si cualquier control obligatorio falla, se cancela o se omite.

#### Matriz de controles progresivos por etapa (Tabla 2)

| Control obligatorio (Tabla 2) | `DEV` (`feature/* -> dev`) | `TEST` (`dev -> test`) | `MAIN` (`test -> main`) | Estado actual |
| :--- | :---: | :---: | :---: | :---: |
| Validación de ramas | ✓ | ✓ | ✓ | ✅ Implementado (`check-branch` + `validar-ramas`) |
| Compilación del código fuente | ✓ | ✓ | ✓ | ✅ Implementado (`run-stage --stage dev`) |
| Modelo de minería de datos (SEMMA) | ✓ | ✓ | ✓ | ✅ Implementado (`analisis-seguridad-semma`) |
| Pruebas unitarias | ✓ | ✓ | ✓ | ✅ Implementado (`run-stage --stage dev`, políglota) |
| Pruebas de integración | ✓ | ✓ | ✓ | ✅ Implementado (`run-stage --stage dev` + hooks `stages.json`) |
| Pruebas funcionales | – | ✓ | ✓ | ✅ Implementado (`run-stage --stage test` + hooks `stages.json`) |
| Pruebas de API (endpoints) | – | ✓ | ✓ | ✅ Implementado (`run-stage --stage test` + validación OpenAPI) |
| Pruebas de autenticación y autorización | – | ✓ | ✓ | ✅ Implementado (`run-stage --stage test` + hooks `stages.json`) |
| Validación final de seguridad (escaneo total + procedencia `test` + artefactos) | – | – | ✓ | ✅ Implementado (`validacion-final-main`) |
| Generación de reportes (JSON/HTML + artefactos) | ✓ | ✓ | ✓ | ✅ Implementado (`upload-artifact@v4`) |
| Notificación de vulnerabilidades (Telegram) | ✓ | ✓ | ✓ | 🟢 Implementado en YAML (falta Bot + Secrets en repo destino) |

---

### Sección 4.5, 4.5.1 y 4.5.2 — Sistema de Notificaciones mediante Telegram

#### Contenido mínimo obligatorio del mensaje (10 campos — Sección 4.5 y Figura 9)
*(Implementado y probado en `modelo_seguridad/semma/telegram.py` → `modelo-seguridad notify-telegram`; falta prueba en vivo con bot real)*
- [x] Nombre del repositorio.
- [x] Nombre del desarrollador o usuario de GitHub.
- [x] Identificador del commit (`SHA`).
- [x] Número de la solicitud de integración (`PR #`).
- [x] Rama de origen y rama de destino (ej. `feature/login -> dev`).
- [x] Microservicios afectados.
- [x] Número de vulnerabilidades detectadas.
- [x] Categorías (OWASP Web 2025 / API 2023) y niveles de severidad.
- [x] Estado de la solicitud de integración (`Integración rechazada` / merge bloqueado).
- [x] Enlace directo al resultado de la ejecución en GitHub Actions.

#### Seguridad y protección de credenciales (11 controles — Sección 4.5.2)
- [x] Guardar token en GitHub Secret exactamente llamado `TELEGRAM_BOT_TOKEN` (configurado en `proyecto-devsecops-microservicios`).
- [x] Guardar chat/grupo en GitHub Secret exactamente llamado `TELEGRAM_CHAT_ID` (configurado en `proyecto-devsecops-microservicios`).
- [x] Acceder a las credenciales exclusivamente en el paso/componente autorizado de notificaciones (inyectadas solo en el paso `notify-telegram` del job aislado `notificar-telegram`).
- [x] Usar exclusivamente **HTTPS** contra `https://api.telegram.org/bot<TOKEN>/sendMessage` (validado con bloqueo estricto de HTTP en `telegram.py` y `test_modelo.py`).
- [x] Evitar exposición de tokens, contraseñas o credenciales en logs del pipeline (`_sanitize_error` redacta el token en errores y nunca lo acepta por flag CLI).
- [ ] Limitar permisos del bot en el grupo únicamente al envío de mensajes (configuración en Telegram).
- [x] **No enviar fragmentos de código fuente con información sensible** en el mensaje de Telegram (`format_alert` omite `evidencia.fragmento`, verificado en test).
- [x] Restringir acceso a los reportes generados (`permissions: contents: read` y `retention-days: 14` en `devsecops-pipeline.yml`).
- [x] **Aislar credenciales ante código no confiable de PRs** (`notificar-telegram` no ejecuta `actions/checkout` de la PR y `analisis-seguridad-semma` no recibe secrets; validado en `test_modelo.py`).
- [x] Registrar errores de comunicación con Telegram sin alterar el veredicto del control de seguridad (`--soft-fail` + manejo de excepciones en `telegram.py` / `cli.py`).
- [x] Garantizar en GitHub Actions que el bloqueo del merge sea independiente del éxito o fallo del envío a Telegram (`analisis-seguridad-semma` y `veredicto-devsecops` permanecen fallidos aunque Telegram falle — escenario `E12`).

---

### Sección 4.6 y Tabla 3 — Escenarios Mínimos de Validación (`E01`–`E12`)

| ID | Escenario | Resultado esperado | Estado |
| :---: | :--- | :--- | :---: |
| **E01** | PR `feature/* -> dev` sin hallazgos bloqueantes | Controles exitosos y merge habilitado | ✅ Verificado en vivo (`feature/e01-cambio-limpio -> dev`, commit `75052fd`) |
| **E02** | PR `feature/* -> dev` con vulnerabilidades bloqueantes | Merge bloqueado (código `1`) y notificación Telegram enviada | ❌ Pendiente |
| **E03** | PR `feature/* -> test` | Integración bloqueada por política de ramas | ❌ Pendiente |
| **E04** | PR `feature/* -> main` | Integración bloqueada por política de ramas | ✅ Verificado en vivo (PR #2 `feature/e01-cambio-limpio -> main` bloqueado por `1. Validar flujo de ramas` y `Veredicto DevSecOps`) |
| **E05** | PR `dev -> main` | Integración bloqueada por política de ramas | ❌ Pendiente |
| **E06** | PR `dev -> test` con controles exitosos | Promoción habilitada (incl. funcionales, API, auth/authz) | ❌ Pendiente |
| **E07** | PR `test -> main` con controles exitosos | Integración final habilitada (validación final + versión estable) | ❌ Pendiente |
| **E08** | Fallo durante la ejecución del modelo (código `2`) | Bloqueo preventivo del merge | ❌ Pendiente |
| **E09** | Fallo durante pruebas automatizadas | Integración bloqueada | ❌ Pendiente |
| **E10** | Corrección de vulnerabilidades + nuevo commit en la PR | Pipeline se re-ejecuta automáticamente y aprueba | ❌ Pendiente |
| **E11** | Intento de `push` directo a una rama protegida (`dev`/`test`/`main`) | Operación rechazada por GitHub | ❌ Pendiente |
| **E12** | Fallo en el envío de notificación por Telegram | Error registrado en logs **sin** modificar el bloqueo del merge | ❌ Pendiente |

---

### Sección 6 — Entregables Obligatorios (9 ítems)

- [x] **6.1** Enlace al repositorio de GitHub con el código fuente completo del proyecto de microservicios + pipeline instalado (`https://github.com/arieleMM-dev/proyecto-devsecops-microservicios.git`).
- [x] **6.2** Código fuente y archivos necesarios para la ejecución del modelo de minería de datos (`modeloSeguridad` v2.2.0 + `modelo.json`).
- [x] **6.3** Archivos YAML correspondientes a los flujos de trabajo de GitHub Actions (`pipeline_kit.py` → `.github/workflows/devsecops-pipeline.yml`, validado con PyYAML).
- [ ] **6.4** Configuración aplicada de las políticas de protección de las ramas (scripts `setup_branch_protection.ps1/.sh` y guía listos; falta aplicar en GitHub y capturar evidencia).
- [x] **6.5** Diagrama de arquitectura de la solución implementada (`docs/arquitectura_devsecops.md` con diagramas Mermaid de arquitectura general, ramas, modelo SEMMA y aislamiento Telegram).
- [x] **6.6** Documentación técnica mediante `README.md` y guía operativa (`README.md` v2.2.0 + `docs/GUIA_PIPELINE_DEVSECOPS.md`).
- [ ] **6.7** Reportes generados por el modelo de minería de datos en corridas reales de GitHub Actions (artefactos JSON/HTML).
- [ ] **6.8** Evidencias de notificaciones generadas mediante Telegram (capturas reales del grupo + logs sanitizados).
- [ ] **6.9** Evidencias documentadas de los escenarios (`E01`–`E12`) ejecutados en vivo en GitHub.

---

### Sección 7.4 — Preparación para la Defensa Técnica Individual (50 % = 10 pts)

- [ ] Participación evidenciada de **todos los integrantes** mediante commits y PRs propios desde ramas `feature/*` en GitHub.
- [ ] Demostración funcional **en vivo** lista (la consigna advierte explícitamente que capturas de pantalla sin demo funcional no son suficientes).
- [ ] Cada integrante puede explicar y modificar en vivo:
  1. Conceptos DevSecOps / Shift Left / Secure by Design (1 pt).
  2. Arquitectura y reglas del flujo `feature/* -> dev -> test -> main` (2 pts).
  3. Modelo SEMMA (`modeloSeguridad` v2.1, características, OWASP 2025/API 2023, códigos `0/1/2`) (2 pts).
  4. Workflows YAML de GitHub Actions y controles por etapa (2 pts).
  5. Demostración en vivo de integración exitosa, bloqueo por vulnerabilidad, fallo del modelo y salto de rama (2 pts).
  6. Argumentación y resolución de incidencias (1 pt).

---

## 4. Ruta Crítica Sugerida (Orden Óptimo de Implementación)

1. **✅ Fase A — Adaptar CLI de `modeloSeguridad` (v2.1 → v2.2 DevSecOps) — COMPLETADA:**
   - Implementado `--base`/`--head` (`git diff`), `--files`/`--files-from`, `--commit`, `--fail-on critica,alta`, `--model-path`, `--replace`.
   - Agregados `commit`, `alcance_analisis`, `resultado_general` y `politica_bloqueo` al JSON (`version_reporte: 4`) y encabezado HTML.
   - Implementados códigos de salida exactos `0 / 1 / 2` (Tabla 1), módulo seguro `notify-telegram` (10 campos + HTTPS + `E12`) y pruebas unitarias (`11/11 OK`).
2. **✅ Fase B y C — Kit DevSecOps Universal (`init-pipeline`), Workflows de GitHub Actions, Notificador Telegram y Documentación — COMPLETADAS:**
   - Implementados `branch_policy.py` (`check-branch`), `stage_runner.py` (`run-stage` políglota `DEV`/`TEST`/`MAIN`), `pipeline_kit.py` (`init-pipeline` con `.github/workflows/devsecops-pipeline.yml`, `CODEOWNERS`, `stages.json` y scripts `setup_branch_protection.ps1/.sh`), `docs/arquitectura_devsecops.md`, `docs/GUIA_PIPELINE_DEVSECOPS.md` y `README.md` v2.2.0 (`14/14` pruebas OK, YAML validado con PyYAML).
3. **🟡 Fase D — Desplegar en GitHub (CASI LISTA):**
   - ✅ `modeloSeguridad` v2.2.0 subido a `modelo-seguridad-semma` (`4f56cfc`).
   - ✅ `ProyectoPruebaModelo/` con `init-pipeline` y `stages.json` subido a `arieleMM-dev/proyecto-devsecops-microservicios` con ramas `main`, `test` y `dev`.
   - 🔜 Crear bot de Telegram + cargar `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID` en GitHub Secrets + activar Branch Protection en `dev`, `test` y `main`.
4. **🔜 Fase E — Ejecutar y Documentar en vivo `E01`–`E12`:**
   - Ejecutar los 12 escenarios con commits/PRs de todos los integrantes del equipo siguiendo `docs/GUIA_PIPELINE_DEVSECOPS.md` y guardar los reportes JSON/HTML, enlaces de Actions y capturas de Telegram.

---

## 5. Decisiones Necesarias Antes de Comenzar la Implementación

1. **Repositorio y microservicios destino:** ¿Trabajaremos el pipeline sobre `App/` (`ms-users` NestJS + `ms-stego` FastAPI dentro de `SecureShop_Lugma-a_Morillo_Villacres`), sobre `SShop_FastAPI/`, o en un repositorio nuevo dedicado al Parcial II?
2. **Política de bloqueo del modelo:** ¿Qué severidades bloquean el merge con código de salida `1`? *(Recomendado: `critica` y `alta` bloquean; `media`/`baja` quedan reportadas — o bloquear desde `media` según prefieran).*
3. **Telegram Bot:** ¿Ya tienen creado el bot y el grupo con `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID`, o desean la guía rápida para crearlo ahora?
